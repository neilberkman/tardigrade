# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Process-tree RSS sampling and cgroup v2 memory telemetry."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import math
import os
import signal
import sys
import threading
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple, Union

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

_proc_listchildpids = None
if sys.platform == "darwin":
    try:
        import ctypes

        _proc_listchildpids = ctypes.CDLL(None).proc_listchildpids
        _proc_listchildpids.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_int)
        _proc_listchildpids.restype = ctypes.c_int
    except (ImportError, AttributeError, OSError):
        _proc_listchildpids = None


CGROUP_DIR_ENV = "TARDIGRADE_CGROUP_DIR"
DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")
DEFAULT_SAMPLE_INTERVAL_S = 0.05
DEFAULT_MEMORY_HEADROOM = 0.85
DEFAULT_MEMORY_GROWTH_FACTOR = 1.0
MAX_MEMORY_GROWTH_FACTOR = 16.0
MAX_WORKERS = 64

_ACTIVE_TRACKERS = threading.local()


def _tracker_stack() -> list["RunMemoryTracker"]:
    stack = getattr(_ACTIVE_TRACKERS, "stack", None)
    if stack is None:
        stack = []
        _ACTIVE_TRACKERS.stack = stack
    return stack


def get_active_memory_tracker() -> Optional["RunMemoryTracker"]:
    """Return the innermost active RunMemoryTracker on this thread, if any."""
    stack = _tracker_stack()
    return stack[-1] if stack else None


def _worker_sort_key(worker_id: str) -> tuple[int, Any]:
    text = str(worker_id)
    if text.isdigit():
        return (0, int(text))
    return (1, text)


def _rss_sampling_available() -> bool:
    return psutil is not None or Path("/proc").is_dir()


def _proc_pid_rss_bytes(pid: int) -> int:
    status_path = Path("/proc/{}/status".format(pid))
    try:
        text = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    kib = int(parts[1], 10)
                    return kib * 1024 if kib > 0 else 0
                except ValueError:
                    return 0
    return 0


def _proc_children_pids(pid: int) -> list[int]:
    children: list[int] = []
    task_dir = Path("/proc/{}/task".format(pid))
    saw_children_file = False
    try:
        for tid_entry in task_dir.iterdir():
            ch_file = tid_entry / "children"
            try:
                raw = ch_file.read_text(encoding="utf-8", errors="replace")
                saw_children_file = True
            except OSError:
                continue
            for token in raw.split():
                try:
                    child = int(token, 10)
                    if child > 0:
                        children.append(child)
                except ValueError:
                    continue
    except OSError:
        pass
    if saw_children_file:
        return children
    try:
        for entry in Path("/proc").iterdir():
            name = entry.name
            if not name.isdigit():
                continue
            try:
                stat_text = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rparen = stat_text.rfind(")")
            if rparen < 0:
                continue
            fields = stat_text[rparen + 2:].split()
            if len(fields) >= 2:
                try:
                    if int(fields[1], 10) == pid:
                        children.append(int(name, 10))
                except ValueError:
                    continue
    except OSError:
        pass
    return children


def _proc_tree_rss_bytes(root_pid: int) -> int:
    if root_pid <= 0 or not Path("/proc").is_dir():
        return 0
    if not Path("/proc/{}".format(root_pid)).is_dir():
        return 0
    total = 0
    seen: set[int] = set()
    queue = [root_pid]
    while queue:
        pid = queue.pop()
        if pid in seen:
            continue
        seen.add(pid)
        total += _proc_pid_rss_bytes(pid)
        for child in _proc_children_pids(pid):
            if child not in seen:
                queue.append(child)
    return total


def _descendants(process: Any) -> Iterator[Any]:
    # On macOS psutil builds a parent map by querying every PID on the host
    # for each sample. Ask the kernel for just the children of each process.
    if _proc_listchildpids is None:
        yield from process.children(recursive=True)
        return

    pending = [process]
    seen = {process.pid}
    pids = (ctypes.c_int * 16)()
    while pending:
        parent = pending.pop()
        # The buffer size is in bytes, but the result counts PIDs. A full
        # buffer may have truncated the list, so retry with more room.
        while True:
            count = _proc_listchildpids(parent.pid, pids, ctypes.sizeof(pids))
            if count < len(pids):
                break
            pids = (ctypes.c_int * (2 * len(pids)))()
        if count < 0:
            yield from parent.children(recursive=True)
            continue
        if not count or not parent.is_running():
            continue
        for pid in pids[:count]:
            if pid in seen:
                continue
            try:
                child = psutil.Process(pid)
                if child.ppid() != parent.pid:
                    continue
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            seen.add(pid)
            pending.append(child)
            yield child


def tree_rss_bytes(target: Union[int, Any]) -> int:
    """Return total RSS in bytes for a process and all its live descendants.

    Accepts either an integer PID or a ``psutil.Process`` instance. Uses
    ``psutil`` when installed and falls back to Linux ``/proc`` traversal when
    ``psutil`` is absent. Returns 0 when unavailable or the process has exited.
    """
    if target is None:
        return 0
    if psutil is None:
        pid = target if isinstance(target, int) else getattr(target, "pid", None)
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            return _proc_tree_rss_bytes(pid)
        return 0
    if isinstance(target, int):
        if target <= 0:
            return 0
        try:
            process = psutil.Process(target)
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            return 0
    else:
        process = target

    total = 0
    processes = [process]
    try:
        processes.extend(_descendants(process))
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    seen = set()
    for item in processes:
        pid = getattr(item, "pid", None)
        if pid is None or pid in seen:
            continue
        seen.add(pid)
        try:
            total += int(item.memory_info().rss)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return total


def _explicit_cgroup_dir(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[Path]:
    if cgroup_dir is not None:
        text = str(cgroup_dir).strip()
        return Path(text) if text else None
    env_dir = str(os.environ.get(CGROUP_DIR_ENV, "") or "").strip()
    if env_dir:
        return Path(env_dir)
    return None


def _proc_self_cgroup_v2_relpath() -> Optional[str]:
    proc_cgroup = Path("/proc/self/cgroup")
    if not proc_cgroup.is_file():
        return None
    try:
        content = proc_cgroup.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
            rel = parts[2].strip().lstrip("/")
            return rel
    return None


def resolve_cgroup_dir(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[Path]:
    """Resolve the active cgroup v2 directory, or None if unavailable."""
    explicit = _explicit_cgroup_dir(cgroup_dir)
    if explicit is not None:
        return explicit
    if not DEFAULT_CGROUP_ROOT.is_dir():
        return None
    rel = _proc_self_cgroup_v2_relpath()
    if rel:
        candidate = DEFAULT_CGROUP_ROOT / rel
        if candidate.is_dir():
            return candidate
    return DEFAULT_CGROUP_ROOT


def read_cgroup_file(
    filename: str,
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[str]:
    """Read a cgroup v2 control file.

    When an explicit ``cgroup_dir`` or ``TARDIGRADE_CGROUP_DIR`` is provided,
    reads strictly from that directory without falling back to the host cgroup.
    Otherwise checks the resolved cgroup v2 directory and walks up to
    ``/sys/fs/cgroup`` if needed (for containers using cgroup namespaces).
    """
    explicit = _explicit_cgroup_dir(cgroup_dir)
    if explicit is not None:
        path = explicit / filename
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    resolved = resolve_cgroup_dir(None)
    if resolved is None:
        return None
    current = resolved
    root = DEFAULT_CGROUP_ROOT.resolve()
    while True:
        path = current / filename
        if path.is_file():
            try:
                return path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        try:
            if current.resolve() == root:
                break
        except OSError:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent
    return None


def read_cgroup_memory_peak(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[int]:
    """Return cgroup v2 ``memory.peak`` in bytes when readable, else None."""
    raw = read_cgroup_file("memory.peak", cgroup_dir=cgroup_dir)
    if raw is None:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        value = int(text, 10)
    except ValueError:
        return None
    return value if value >= 0 else None


def _parse_positive_memory_max(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    text = raw.strip().lower()
    if not text or text == "max":
        return None
    try:
        value = int(text, 10)
    except ValueError:
        return None
    return value if value > 0 else None


def _read_cgroup_memory_max_with_source(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Tuple[Optional[int], Optional[str]]:
    """Return ``(limit_bytes, source)`` from cgroup v2 ``memory.max``.

    When an explicit ``cgroup_dir`` or ``TARDIGRADE_CGROUP_DIR`` is provided,
    reads strictly that directory's ``memory.max``. Otherwise walks from the
    process's own cgroup up through every ancestor to ``DEFAULT_CGROUP_ROOT``
    and returns the smallest bounded ``memory.max`` found. When a strict
    ancestor supplies the tightest bound, ``source`` is
    ``cgroup_memory_max_ancestor:<relpath>``.
    """
    explicit = _explicit_cgroup_dir(cgroup_dir)
    if explicit is not None:
        try:
            raw = (explicit / "memory.max").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None, None
        val = _parse_positive_memory_max(raw)
        return (val, "cgroup_memory_max") if val is not None else (None, None)

    resolved = resolve_cgroup_dir(None)
    if resolved is None:
        return None, None
    try:
        resolved_real = resolved.resolve()
        root_real = DEFAULT_CGROUP_ROOT.resolve()
    except OSError:
        return None, None

    best_val: Optional[int] = None
    best_dir: Optional[Path] = None
    current = resolved_real
    while True:
        path = current / "memory.max"
        if path.is_file():
            try:
                raw = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw = None
            val = _parse_positive_memory_max(raw)
            if val is not None and (best_val is None or val < best_val):
                best_val = val
                best_dir = current
        if current == root_real:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent

    if best_val is None or best_dir is None:
        return None, None
    if best_dir == resolved_real:
        return best_val, "cgroup_memory_max"
    try:
        rel = best_dir.relative_to(root_real).as_posix()
    except ValueError:
        rel = str(best_dir)
    if not rel or rel == ".":
        rel = "/"
    return best_val, "cgroup_memory_max_ancestor:{}".format(rel)


def read_cgroup_memory_max(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[int]:
    """Return the tightest cgroup v2 ``memory.max`` in bytes when bounded, else None.

    Returns None when unreadable or set to ``max`` (unbounded) at every visible level.
    """
    val, _source = _read_cgroup_memory_max_with_source(cgroup_dir=cgroup_dir)
    return val


def read_cgroup_oom_kill_count(
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Optional[int]:
    """Return the cgroup v2 ``memory.events`` ``oom_kill`` counter when readable."""
    raw = read_cgroup_file("memory.events", cgroup_dir=cgroup_dir)
    if raw is None:
        return None
    for raw_line in raw.splitlines():
        parts = raw_line.strip().split()
        if len(parts) == 2 and parts[0] == "oom_kill":
            try:
                value = int(parts[1], 10)
            except ValueError:
                return None
            return value if value >= 0 else None
    return None


def is_sigkill_returncode(returncode: Optional[int]) -> bool:
    """Return whether a process exit code represents SIGKILL (-9 or 137)."""
    if not isinstance(returncode, int) or isinstance(returncode, bool):
        return False
    sigkill = int(getattr(signal, "SIGKILL", 9))
    return returncode in (-sigkill, 128 + sigkill)


def detect_cgroup_oom_kill(
    returncode: Optional[int],
    oom_kill_before: Optional[int],
    *,
    cgroup_dir: Optional[Union[str, Path]] = None,
) -> Tuple[bool, int]:
    """Return ``(detected, delta)`` for a SIGKILL accompanied by a cgroup ``oom_kill`` rise."""
    if not is_sigkill_returncode(returncode):
        return False, 0
    if not isinstance(oom_kill_before, int) or isinstance(oom_kill_before, bool):
        return False, 0
    oom_after = read_cgroup_oom_kill_count(cgroup_dir=cgroup_dir)
    if oom_after is None or oom_after <= oom_kill_before:
        return False, 0
    return True, int(oom_after - oom_kill_before)


def format_oom_kill_error(
    *,
    context: str,
    returncode: int,
    oom_kill_delta: int,
    num_workers: Optional[int] = None,
    worker_id: Optional[int] = None,
    tail_logs: str = "",
) -> str:
    """Build an infrastructure-failure diagnostic naming the OOM kill and worker count."""
    subject = (
        "worker {}".format(worker_id) if worker_id is not None else "worker process"
    )
    worker_clause = (
        " while running with {} worker(s)".format(int(num_workers))
        if isinstance(num_workers, int) and num_workers > 0
        else ""
    )
    message = (
        "{} was killed by an OOM kill (SIGKILL, rc={}, cgroup memory.events "
        "oom_kill +{}) {}{}"
    ).format(subject, returncode, int(oom_kill_delta), context, worker_clause)
    if tail_logs:
        return "{}\n{}".format(message, tail_logs)
    return message


def read_host_available_memory_bytes() -> Optional[int]:
    """Return currently available host RAM in bytes, or None if unreadable."""
    if psutil is not None:
        try:
            avail = int(psutil.virtual_memory().available)
            if avail > 0:
                return avail
        except Exception:
            pass
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        kib = int(parts[1], 10)
                        if kib > 0:
                            return kib * 1024
        except (OSError, ValueError):
            pass
    return None


def resolve_memory_limit(
    cgroup_dir: Optional[Union[str, Path]] = None,
    *,
    available_memory_bytes: Optional[int] = None,
) -> Tuple[Optional[int], str]:
    """Return ``(limit_bytes, source)`` from cgroup ``memory.max`` or available host RAM."""
    cgroup_max, cgroup_source = _read_cgroup_memory_max_with_source(cgroup_dir=cgroup_dir)
    if cgroup_max is not None and cgroup_source is not None:
        return cgroup_max, cgroup_source
    if (
        isinstance(available_memory_bytes, int)
        and not isinstance(available_memory_bytes, bool)
        and available_memory_bytes > 0
    ):
        return int(available_memory_bytes), "host_available"
    host_avail = read_host_available_memory_bytes()
    if host_avail is not None:
        return host_avail, "host_available"
    return None, "unavailable"


def effective_cpu_count(
    cgroup_dir: Optional[Union[str, Path]] = None,
    *,
    max_workers: int = MAX_WORKERS,
) -> int:
    """Return usable CPU count (respecting affinity and cgroup v2 cpu.max)."""
    host_cpus: Optional[int] = None
    if hasattr(os, "sched_getaffinity"):
        try:
            host_cpus = len(os.sched_getaffinity(0))
        except OSError:
            host_cpus = None
    if not host_cpus or host_cpus < 1:
        host_cpus = int(os.cpu_count() or 1)
    cpus = max(1, host_cpus)

    raw_cpu_max = read_cgroup_file("cpu.max", cgroup_dir=cgroup_dir)
    if raw_cpu_max is not None:
        parts = raw_cpu_max.strip().split()
        if len(parts) >= 2 and parts[0].lower() != "max":
            try:
                quota = int(parts[0], 10)
                period = int(parts[1], 10)
                if quota > 0 and period > 0:
                    quota_cpus = max(1, int(math.floor(quota / float(period))))
                    cpus = min(cpus, quota_cpus)
            except ValueError:
                pass
    return max(1, min(int(max_workers), cpus))


def format_bytes_gib(num_bytes: int) -> str:
    """Format a byte count in GiB with two decimal places."""
    return "{:.2f} GiB".format(float(num_bytes) / float(1024 ** 3))


@dataclasses.dataclass(frozen=True)
class WorkerSizingDecision:
    mode: str
    requested_workers: Optional[int]
    base_workers: int
    effective_workers: int
    cpu_count: int
    headroom: float
    memory_limit_bytes: Optional[int]
    memory_limit_source: str
    per_worker_peak_bytes: Optional[int]
    memory_cap_workers: Optional[int]
    capped_by_memory: bool
    projected_peak_bytes: Optional[int]
    projected_overrun: bool
    warning: Optional[str] = None
    profile_max_workers: Optional[int] = None
    growth_factor: float = DEFAULT_MEMORY_GROWTH_FACTOR
    adjusted_per_worker_peak_bytes: Optional[int] = None
    reused_worker_resident_bytes: Optional[int] = None
    fallback_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "mode": self.mode,
            "requested_workers": self.requested_workers,
            "profile_max_workers": self.profile_max_workers,
            "base_workers": self.base_workers,
            "effective_workers": self.effective_workers,
            "cpu_count": self.cpu_count,
            "headroom": self.headroom,
            "growth_factor": self.growth_factor,
            "memory_limit_bytes": self.memory_limit_bytes,
            "memory_limit_source": self.memory_limit_source,
            "per_worker_peak_bytes": self.per_worker_peak_bytes,
            "adjusted_per_worker_peak_bytes": self.adjusted_per_worker_peak_bytes,
            "memory_cap_workers": self.memory_cap_workers,
            "capped_by_memory": self.capped_by_memory,
            "projected_peak_bytes": self.projected_peak_bytes,
            "projected_overrun": self.projected_overrun,
            "warning": self.warning,
        }
        if self.reused_worker_resident_bytes is not None:
            out["reused_worker_resident_bytes"] = self.reused_worker_resident_bytes
        if self.fallback_reason is not None:
            out["fallback_reason"] = self.fallback_reason
        return out


def resolve_worker_count(
    *,
    mode: str,
    requested_workers: Optional[int] = None,
    profile_max_workers: Optional[int] = None,
    per_worker_peak_bytes: Optional[int] = None,
    headroom: float = DEFAULT_MEMORY_HEADROOM,
    growth_factor: float = DEFAULT_MEMORY_GROWTH_FACTOR,
    cgroup_dir: Optional[Union[str, Path]] = None,
    cpu_count: Optional[int] = None,
    available_memory_bytes: Optional[int] = None,
    reused_worker_resident_bytes: Optional[int] = None,
    missing_calibration_peak: bool = False,
    max_workers: int = MAX_WORKERS,
) -> WorkerSizingDecision:
    """Resolve effective worker count with memory-aware capping or overrun warning.

    - ``mode="auto"`` runs ``min(base, floor(limit * headroom / adjusted_peak))``
      clamped to ``>= 1``, where ``base`` starts at ``requested_workers`` (when
      given) or the CPU-based count and is bounded above by
      ``profile_max_workers`` when set, and
      ``adjusted_peak = ceil(per_worker_peak * growth_factor)``. Emits a warning
      naming both counts and memory figures whenever the memory cap lowers the
      count.
    - ``mode="explicit"`` preserves ``requested_workers`` unchanged, and emits a
      warning with the projected memory usage when ``N * adjusted_peak``
      exceeds the memory limit (or usable headroom budget).
    - When the active memory limit comes from ``host_available`` (no bounded
      cgroup ``memory.max``) and ``reused_worker_resident_bytes`` is provided
      for an open calibration session that will be reused as worker 0, that
      resident footprint is added to ``limit_bytes`` before computing the cap
      or projection so worker 0 is budgeted once rather than twice.
    """
    norm_mode = str(mode or "explicit").strip().lower()
    if norm_mode not in ("auto", "explicit"):
        raise ValueError("worker sizing mode must be 'auto' or 'explicit'")
    if not math.isfinite(headroom) or not (0.0 < float(headroom) <= 1.0):
        raise ValueError("headroom must be in (0, 1]")
    if (
        isinstance(growth_factor, bool)
        or not isinstance(growth_factor, (int, float))
        or not math.isfinite(float(growth_factor))
        or not (1.0 <= float(growth_factor) <= float(MAX_MEMORY_GROWTH_FACTOR))
    ):
        raise ValueError(
            "growth_factor must be in [1.0, {}]".format(MAX_MEMORY_GROWTH_FACTOR)
        )
    norm_growth = float(growth_factor)
    headroom_frac = Fraction(str(float(headroom)))
    growth_frac = Fraction(str(norm_growth))

    detected_cpus = (
        max(1, min(max_workers, int(cpu_count)))
        if cpu_count is not None
        else effective_cpu_count(cgroup_dir=cgroup_dir, max_workers=max_workers)
    )
    limit_bytes, limit_source = resolve_memory_limit(
        cgroup_dir=cgroup_dir,
        available_memory_bytes=available_memory_bytes,
    )
    added_reused_bytes: Optional[int] = None
    if (
        limit_source == "host_available"
        and limit_bytes is not None
        and isinstance(reused_worker_resident_bytes, int)
        and not isinstance(reused_worker_resident_bytes, bool)
        and reused_worker_resident_bytes > 0
    ):
        added_reused_bytes = int(reused_worker_resident_bytes)
        limit_bytes = int(limit_bytes) + added_reused_bytes

    peak = (
        int(per_worker_peak_bytes)
        if (
            isinstance(per_worker_peak_bytes, int)
            and not isinstance(per_worker_peak_bytes, bool)
            and per_worker_peak_bytes > 0
        )
        else None
    )
    adjusted_peak = (
        (peak * growth_frac.numerator + growth_frac.denominator - 1)
        // growth_frac.denominator
        if peak is not None
        else None
    )
    memory_cap: Optional[int] = None
    if limit_bytes is not None and adjusted_peak is not None:
        raw_cap = (int(limit_bytes) * headroom_frac.numerator) // (
            adjusted_peak * headroom_frac.denominator
        )
        memory_cap = max(1, min(max_workers, raw_cap))

    req_int = (
        max(1, min(max_workers, int(requested_workers)))
        if requested_workers is not None
        else None
    )
    prof_max_int: Optional[int] = None
    if profile_max_workers is not None:
        if (
            isinstance(profile_max_workers, bool)
            or not isinstance(profile_max_workers, int)
            or profile_max_workers < 1
            or profile_max_workers > max_workers
        ):
            raise ValueError(
                "profile_max_workers must be an integer between 1 and {}".format(
                    max_workers
                )
            )
        prof_max_int = int(profile_max_workers)

    def _peak_label() -> str:
        assert peak is not None and adjusted_peak is not None
        if norm_growth > 1.0:
            return (
                "calibrated per-worker peak {} x {:.2f}x growth factor ({})".format(
                    format_bytes_gib(peak),
                    norm_growth,
                    format_bytes_gib(adjusted_peak),
                )
            )
        return "calibrated per-worker peak {}".format(format_bytes_gib(peak))

    def _limit_source_label() -> str:
        if added_reused_bytes is not None:
            return "{}, including {} reused worker 0 resident memory".format(
                limit_source,
                format_bytes_gib(added_reused_bytes),
            )
        return limit_source

    warning: Optional[str] = None
    capped_by_memory = False
    projected_overrun = False
    fallback_reason: Optional[str] = None

    if norm_mode == "auto":
        base = req_int if req_int is not None else detected_cpus
        if prof_max_int is not None:
            base = min(base, prof_max_int)
        if memory_cap is not None:
            effective = max(1, min(base, memory_cap))
        elif missing_calibration_peak and limit_bytes is not None:
            effective = 1
            memory_cap = 1
            fallback_reason = "missing_calibration_peak"
        else:
            effective = base
        capped_by_memory = memory_cap is not None and effective < base
        projected = effective * adjusted_peak if adjusted_peak is not None else None
        if fallback_reason == "missing_calibration_peak" and limit_bytes is not None:
            warning = (
                "WARNING: sizing workers to 1 (from {}) because the reused calibration "
                "cache has no peak_rss_bytes measurement under memory limit {} ({})."
            ).format(
                base,
                format_bytes_gib(limit_bytes),
                _limit_source_label(),
            )
        elif capped_by_memory and limit_bytes is not None and adjusted_peak is not None:
            warning = (
                "WARNING: capping workers from {} to {} based on memory limit {} "
                "({}) with {:.0%} headroom and {}."
            ).format(
                base,
                effective,
                format_bytes_gib(limit_bytes),
                _limit_source_label(),
                float(headroom),
                _peak_label(),
            )
    else:
        base = req_int if req_int is not None else 1
        effective = base
        projected = effective * adjusted_peak if adjusted_peak is not None else None
        if limit_bytes is not None and projected is not None and adjusted_peak is not None:
            usable_budget_bytes = (
                int(limit_bytes) * headroom_frac.numerator
            ) // headroom_frac.denominator
            if projected > limit_bytes:
                projected_overrun = True
                warning = (
                    "WARNING: keeping explicit workers={}, but projected peak memory {} "
                    "({} x {}/worker) exceeds memory limit {} ({})."
                ).format(
                    effective,
                    format_bytes_gib(projected),
                    effective,
                    format_bytes_gib(adjusted_peak),
                    format_bytes_gib(limit_bytes),
                    _limit_source_label(),
                )
            elif (
                projected * headroom_frac.denominator
                > int(limit_bytes) * headroom_frac.numerator
            ):
                projected_overrun = True
                warning = (
                    "WARNING: keeping explicit workers={}, but projected peak memory {} "
                    "({} x {}/worker) exceeds {:.0%} headroom budget ({}) of memory limit {} ({})."
                ).format(
                    effective,
                    format_bytes_gib(projected),
                    effective,
                    format_bytes_gib(adjusted_peak),
                    float(headroom),
                    format_bytes_gib(usable_budget_bytes),
                    format_bytes_gib(limit_bytes),
                    _limit_source_label(),
                )

    return WorkerSizingDecision(
        mode=norm_mode,
        requested_workers=req_int,
        base_workers=base,
        effective_workers=effective,
        cpu_count=detected_cpus,
        headroom=float(headroom),
        memory_limit_bytes=limit_bytes,
        memory_limit_source=limit_source,
        per_worker_peak_bytes=peak,
        memory_cap_workers=memory_cap,
        capped_by_memory=capped_by_memory,
        projected_peak_bytes=projected,
        projected_overrun=projected_overrun,
        warning=warning,
        profile_max_workers=prof_max_int,
        growth_factor=norm_growth,
        adjusted_per_worker_peak_bytes=adjusted_peak,
        reused_worker_resident_bytes=added_reused_bytes,
        fallback_reason=fallback_reason,
    )


class ProcessTreeSampler:
    """Background daemon sampler tracking peak RSS of one process tree."""

    def __init__(
        self,
        pid: Optional[int],
        *,
        sample_interval_s: float = DEFAULT_SAMPLE_INTERVAL_S,
    ) -> None:
        self.pid = int(pid) if isinstance(pid, int) and pid > 0 else None
        self.sample_interval_s = max(0.005, float(sample_interval_s))
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._peak_rss_bytes = 0
        self._samples = 0

    @property
    def peak_rss_bytes(self) -> int:
        with self._lock:
            return int(self._peak_rss_bytes)

    @property
    def samples(self) -> int:
        with self._lock:
            return int(self._samples)

    def sample_once(self) -> int:
        if self.pid is None or not _rss_sampling_available():
            return 0
        rss = tree_rss_bytes(self.pid)
        with self._lock:
            self._samples += 1
            if rss > self._peak_rss_bytes:
                self._peak_rss_bytes = rss
        return rss

    def _run(self) -> None:
        while not self._stop_event.wait(self.sample_interval_s):
            self.sample_once()

    def start(self) -> "ProcessTreeSampler":
        if self.pid is None or not _rss_sampling_available():
            return self
        self.sample_once()
        if self._thread is None:
            self._stop_event.clear()
            thread = threading.Thread(
                target=self._run,
                name="tardigrade-rss-sampler-{}".format(self.pid),
                daemon=True,
            )
            self._thread = thread
            thread.start()
        return self

    def stop(self) -> int:
        self.sample_once()
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)
        return self.peak_rss_bytes

    def __enter__(self) -> "ProcessTreeSampler":
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()


class RunMemoryTracker:
    """Sample per-worker and whole-run peak process-tree RSS for a run."""

    def __init__(
        self,
        *,
        root_pid: Optional[int] = None,
        sample_interval_s: float = DEFAULT_SAMPLE_INTERVAL_S,
        default_worker_id: Optional[str] = None,
    ) -> None:
        self.root_pid = int(root_pid) if root_pid is not None else os.getpid()
        self.sample_interval_s = max(0.005, float(sample_interval_s))
        self.default_worker_id = (
            str(default_worker_id) if default_worker_id is not None else None
        )
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._active_workers: Dict[str, int] = {}
        self._worker_peaks: Dict[str, int] = {}
        self._run_peak_rss_bytes = 0
        self._samples = 0

    @property
    def run_peak_rss_bytes(self) -> int:
        with self._lock:
            return int(self._run_peak_rss_bytes)

    def register_worker(self, worker_id: Union[int, str], pid: Optional[int]) -> None:
        if not isinstance(pid, int) or pid <= 0:
            return
        wid = str(worker_id)
        rss = tree_rss_bytes(pid)
        with self._lock:
            self._active_workers[wid] = pid
            if rss > self._worker_peaks.get(wid, 0):
                self._worker_peaks[wid] = rss
            if rss > self._run_peak_rss_bytes:
                self._run_peak_rss_bytes = rss

    def unregister_worker(self, worker_id: Union[int, str]) -> None:
        wid = str(worker_id)
        with self._lock:
            pid = self._active_workers.pop(wid, None)
        if isinstance(pid, int) and pid > 0:
            rss = tree_rss_bytes(pid)
            with self._lock:
                if rss > self._worker_peaks.get(wid, 0):
                    self._worker_peaks[wid] = rss
                if rss > self._run_peak_rss_bytes:
                    self._run_peak_rss_bytes = rss

    def record_worker_peak(
        self,
        worker_id: Union[int, str],
        rss_bytes: Optional[int],
    ) -> None:
        if not isinstance(rss_bytes, int) or isinstance(rss_bytes, bool) or rss_bytes <= 0:
            return
        wid = str(worker_id)
        with self._lock:
            if rss_bytes > self._worker_peaks.get(wid, 0):
                self._worker_peaks[wid] = rss_bytes
            if rss_bytes > self._run_peak_rss_bytes:
                self._run_peak_rss_bytes = rss_bytes

    def record_run_peak(self, rss_bytes: Optional[int]) -> None:
        if not isinstance(rss_bytes, int) or isinstance(rss_bytes, bool) or rss_bytes <= 0:
            return
        with self._lock:
            if rss_bytes > self._run_peak_rss_bytes:
                self._run_peak_rss_bytes = rss_bytes

    def record_subprocess_peak(self, rss_bytes: Optional[int]) -> None:
        if not isinstance(rss_bytes, int) or isinstance(rss_bytes, bool) or rss_bytes <= 0:
            return
        with self._lock:
            if rss_bytes > self._run_peak_rss_bytes:
                self._run_peak_rss_bytes = rss_bytes
            if self.default_worker_id is not None:
                wid = self.default_worker_id
                if rss_bytes > self._worker_peaks.get(wid, 0):
                    self._worker_peaks[wid] = rss_bytes

    def merge_snapshot(self, memory_snapshot: Optional[Dict[str, Any]]) -> None:
        if not isinstance(memory_snapshot, dict):
            return
        run_peak = memory_snapshot.get("run_peak_rss_bytes")
        if isinstance(run_peak, int) and not isinstance(run_peak, bool) and run_peak > 0:
            self.record_run_peak(run_peak)
        worker_peaks = memory_snapshot.get("worker_peak_rss_bytes")
        if isinstance(worker_peaks, dict):
            for wid, peak in worker_peaks.items():
                if isinstance(peak, int) and not isinstance(peak, bool) and peak > 0:
                    self.record_worker_peak(str(wid), peak)

    def sample_once(self) -> int:
        if not _rss_sampling_available():
            return 0
        with self._lock:
            active_items = list(self._active_workers.items())
        root_rss = tree_rss_bytes(self.root_pid)
        worker_rss_sum = 0
        observed_workers: Dict[str, int] = {}
        for wid, pid in active_items:
            w_rss = tree_rss_bytes(pid)
            if w_rss > 0:
                observed_workers[wid] = w_rss
                worker_rss_sum += w_rss
        combined_run_rss = max(root_rss, worker_rss_sum)
        with self._lock:
            self._samples += 1
            if combined_run_rss > self._run_peak_rss_bytes:
                self._run_peak_rss_bytes = combined_run_rss
            for wid, w_rss in observed_workers.items():
                if w_rss > self._worker_peaks.get(wid, 0):
                    self._worker_peaks[wid] = w_rss
        return combined_run_rss

    def _run(self) -> None:
        while not self._stop_event.wait(self.sample_interval_s):
            self.sample_once()

    def start(self) -> "RunMemoryTracker":
        if _rss_sampling_available():
            self.sample_once()
            if self._thread is None:
                self._stop_event.clear()
                thread = threading.Thread(
                    target=self._run,
                    name="tardigrade-run-memory-{}".format(self.root_pid),
                    daemon=True,
                )
                self._thread = thread
                thread.start()
        return self

    def stop(self) -> None:
        if _rss_sampling_available():
            self.sample_once()
        self._stop_event.set()
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)

    @contextlib.contextmanager
    def track(self) -> Iterator["RunMemoryTracker"]:
        stack = _tracker_stack()
        parent = stack[-1] if stack else None
        stack.append(self)
        self.start()
        try:
            yield self
        finally:
            self.stop()
            if stack and stack[-1] is self:
                stack.pop()
            elif self in stack:
                stack.remove(self)
            if parent is not None:
                parent.merge_snapshot(self.snapshot(include_cgroup=False))

    def snapshot(
        self,
        *,
        cgroup_dir: Optional[Union[str, Path]] = None,
        calibration_peak_rss_bytes: Optional[int] = None,
        include_cgroup: bool = True,
    ) -> Dict[str, Any]:
        if _rss_sampling_available():
            self.sample_once()
        with self._lock:
            run_peak = int(self._run_peak_rss_bytes)
            worker_peaks = {
                wid: int(self._worker_peaks[wid])
                for wid in sorted(self._worker_peaks, key=_worker_sort_key)
                if self._worker_peaks[wid] > 0
            }
            samples = int(self._samples)
        max_worker_peak = max(worker_peaks.values()) if worker_peaks else None
        if max_worker_peak is not None and max_worker_peak > run_peak:
            run_peak = max_worker_peak
        cgroup_peak = (
            read_cgroup_memory_peak(cgroup_dir=cgroup_dir) if include_cgroup else None
        )
        cal_peak = (
            int(calibration_peak_rss_bytes)
            if (
                isinstance(calibration_peak_rss_bytes, int)
                and not isinstance(calibration_peak_rss_bytes, bool)
                and calibration_peak_rss_bytes > 0
            )
            else None
        )
        return {
            "run_peak_rss_bytes": run_peak if run_peak > 0 else None,
            "worker_peak_rss_bytes": worker_peaks,
            "max_worker_peak_rss_bytes": max_worker_peak,
            "calibration_peak_rss_bytes": cal_peak,
            "cgroup_memory_peak_bytes": cgroup_peak,
            "rss_samples": samples,
        }


def merge_memory_snapshots(
    *snapshots: Optional[Dict[str, Any]],
    cgroup_dir: Optional[Union[str, Path]] = None,
    calibration_peak_rss_bytes: Optional[int] = None,
) -> Dict[str, Any]:
    """Merge multiple memory telemetry snapshots into one report dictionary."""
    run_peak = 0
    worker_peaks: Dict[str, int] = {}
    samples = 0
    cgroup_peak: Optional[int] = None
    cal_peak: Optional[int] = None

    for snap in snapshots:
        if not isinstance(snap, dict):
            continue
        rp = snap.get("run_peak_rss_bytes")
        if isinstance(rp, int) and not isinstance(rp, bool) and rp > run_peak:
            run_peak = rp
        wp = snap.get("worker_peak_rss_bytes")
        if isinstance(wp, dict):
            for wid, val in wp.items():
                if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                    key = str(wid)
                    if val > worker_peaks.get(key, 0):
                        worker_peaks[key] = val
        s_count = snap.get("rss_samples")
        if isinstance(s_count, int) and not isinstance(s_count, bool) and s_count > 0:
            samples += s_count
        cg = snap.get("cgroup_memory_peak_bytes")
        if isinstance(cg, int) and not isinstance(cg, bool) and cg >= 0:
            cgroup_peak = cg if cgroup_peak is None else max(cgroup_peak, cg)
        cp = snap.get("calibration_peak_rss_bytes")
        if isinstance(cp, int) and not isinstance(cp, bool) and cp > 0:
            cal_peak = cp if cal_peak is None else max(cal_peak, cp)

    if (
        isinstance(calibration_peak_rss_bytes, int)
        and not isinstance(calibration_peak_rss_bytes, bool)
        and calibration_peak_rss_bytes > 0
    ):
        cal_peak = calibration_peak_rss_bytes

    live_cg = read_cgroup_memory_peak(cgroup_dir=cgroup_dir)
    if live_cg is not None:
        cgroup_peak = live_cg if cgroup_peak is None else max(cgroup_peak, live_cg)

    sorted_workers = {
        wid: worker_peaks[wid]
        for wid in sorted(worker_peaks, key=_worker_sort_key)
    }
    max_worker_peak = max(sorted_workers.values()) if sorted_workers else None
    if max_worker_peak is not None and max_worker_peak > run_peak:
        run_peak = max_worker_peak

    return {
        "run_peak_rss_bytes": run_peak if run_peak > 0 else None,
        "worker_peak_rss_bytes": sorted_workers,
        "max_worker_peak_rss_bytes": max_worker_peak,
        "calibration_peak_rss_bytes": cal_peak,
        "cgroup_memory_peak_bytes": cgroup_peak,
        "rss_samples": samples,
    }


def write_worker_memory_peak(
    worker_dir: Union[str, Path],
    worker_id: Union[int, str],
    peak_rss_bytes: int,
) -> Path:
    """Persist one parallel worker's sampled peak RSS to its work directory."""
    dest = Path(worker_dir) / "memory_peak.json"
    payload = {
        "worker_id": str(worker_id),
        "peak_rss_bytes": int(max(0, peak_rss_bytes)),
    }
    tmp = dest.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    os.replace(tmp, dest)
    return dest


def read_worker_memory_peak(worker_dir: Union[str, Path]) -> Optional[int]:
    """Read a parallel worker's persisted peak RSS, if present."""
    src = Path(worker_dir) / "memory_peak.json"
    if not src.is_file():
        return None
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    peak = data.get("peak_rss_bytes") if isinstance(data, dict) else None
    if isinstance(peak, int) and not isinstance(peak, bool) and peak > 0:
        return peak
    return None
