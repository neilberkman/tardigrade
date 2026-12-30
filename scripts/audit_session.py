# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Single-process persistent Renode session for execute-mode audits.

Reuses one Renode process (and its compiled extra_peripherals, platform load,
and prepared multi-phase baseline snapshot) across calibration, clean control,
and fault sweep batches instead of launching separate processes per phase.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from memory_telemetry import (
    ProcessTreeSampler,
    detect_cgroup_oom_kill,
    format_oom_kill_error,
    get_active_memory_tracker,
    read_cgroup_oom_kill_count,
    tree_rss_bytes,
)
from process_cleanup import (
    format_robot_failure_summary,
    register_child_pgid,
    terminate_process_group,
    unregister_child_pgid,
)
from renode_runner import (
    CalibrationResult,
    RenodeCommandError,
    RenodeOomKillError,
    RenodeTimeoutError,
    attach_peripheral_compile_vars,
    batch_checkpoint_path,
    build_calibration_result,
    configured_renode_control_budget,
    configured_renode_point_budget,
    externalize_large_runtime_payloads,
    load_complete_batch_result_file,
    load_partial_batch_checkpoint,
    _read_runner_failure,
    runner_failure_path,
    merge_robot_vars,
    parse_renode_point_timeout,
    parse_renode_robot_timeout_minutes,
    prepare_renode_command,
    prepare_run_environment,
    profile_robot_timeout_minutes,
    instruction_skip_batch_budget_seconds,
    remaining_deadline_seconds,
    timed_suite_minutes,
    without_recovery_symbols,
)


_SESSION_BATCH_OVERRIDE_KEYS = frozenset((
    "INSTRUCTION_SKIP_CONTROL_B64",
    "STATE_SEARCH_CHECKPOINT",
    "STATE_SEARCH_PARTIAL_REPORT",
    "STATE_SEARCH_RESUME",
    "STATE_SEARCH_GUARD_TIMEOUT_S",
    "PHASE2_STATE_SEARCH_B64",
    "PHASE2_STATE_SEARCH_FILE",
    "CHAIN_CORPUS_FILE",
    "RECOVERY_SYMBOLS_B64",
    "RECOVERY_SYMBOLS_FILE",
    "RECOVERY_COVERAGE_B64",
    "RECOVERY_COVERAGE_FILE",
    "SETUP_ARGS_B64",
    "SETUP_ARGS_FILE",
    "STIMULUS_FRAMES_B64",
    "STIMULUS_FRAMES_FILE",
    "STATE_PROBE_CONFIG_B64",
    "STATE_PROBE_CONFIG_FILE",
    "TORN_WORD_POINT_MODES_B64",
    "TORN_WORD_POINT_MODES_FILE",
    "ELF_SYMBOLS_FILE",
    "REQUIRE_TRACE_REPLAY",
    "TRACE_REPLAY_CROSS_CHECK_EVERY",
    "TRACE_REPLAY_CROSS_CHECK_CUTS_B64",
    "HEURISTIC_TRACE_REQUIRED",
    "CALIBRATION_TRACE_REQUIRED",
    "EXPECTED_EXEC_SHA256",
    "POINT_BUDGET_S",
))


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    tmp = Path(str(path) + ".tmp." + str(os.getpid()))
    try:
        with tmp.open("w", encoding="utf-8") as stream:
            json.dump(payload, stream, separators=(",", ":"))
        os.replace(str(tmp), str(path))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _resolve_path_str(raw: Optional[str]) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    p = Path(text)
    if not p.is_absolute():
        return text
    try:
        if p.exists():
            return str(p.resolve())
        return str(p.parent.resolve() / p.name)
    except OSError:
        return text


def _attach_read_fault_sidecar(result_file: Path, target: Dict[str, Any]) -> None:
    sidecar = Path(str(result_file) + ".read_fault_summary.json")
    if not sidecar.is_file():
        return
    try:
        payload = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if isinstance(payload, dict):
        target.setdefault("read_fault_summary", payload)


def _extract_var_overrides(
    robot_vars: Sequence[str],
    keys: frozenset[str] = _SESSION_BATCH_OVERRIDE_KEYS,
) -> Dict[str, str]:
    overrides: Dict[str, str] = {}
    for item in robot_vars:
        if not isinstance(item, str) or ":" not in item:
            continue
        key, value = item.split(":", 1)
        upper = key.strip().upper()
        if upper in keys:
            if upper in (
                "STATE_SEARCH_CHECKPOINT",
                "STATE_SEARCH_PARTIAL_REPORT",
                "STATE_SEARCH_RESUME",
                "PHASE2_STATE_SEARCH_FILE",
                "CHAIN_CORPUS_FILE",
                "RECOVERY_COVERAGE_FILE",
                "SETUP_ARGS_FILE",
                "STIMULUS_FRAMES_FILE",
                "STATE_PROBE_CONFIG_FILE",
                "TORN_WORD_POINT_MODES_FILE",
                "ELF_SYMBOLS_FILE",
                "RECOVERY_SYMBOLS_FILE",
            ):
                overrides[upper.lower()] = _resolve_path_str(value)
            else:
                overrides[upper.lower()] = value
    return overrides


_ROBOT_VAR_RE = re.compile(r"^\$\{([A-Z0-9_]+)\}\s{2,}(.+?)\s*$")
_RESC_DEFAULT_RE = re.compile(r"^\$([a-zA-Z0-9_]+)\?=(.+?)\s*$")
_ROBOT_VAR_REF_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _default_robot_and_resc_vars(
    robot_suite: Path,
    repo_root: Path,
) -> Dict[str, str]:
    """Load canonical UPPER_CASE default variable values from the Robot suite and .resc."""
    defaults: Dict[str, str] = {}
    resc_path = repo_root / "scripts" / "run_runtime_fault_sweep.resc"
    if not resc_path.is_file():
        resc_path = Path(__file__).resolve().parent / "run_runtime_fault_sweep.resc"
    if resc_path.is_file():
        for line in resc_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = _RESC_DEFAULT_RE.match(line.strip())
            if not m:
                continue
            key = m.group(1).upper()
            raw_val = m.group(2).strip()
            if len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"':
                raw_val = raw_val[1:-1]
            defaults[key] = raw_val

    suite_path = Path(robot_suite)
    if not suite_path.is_file():
        suite_path = repo_root / "tests" / "ota_fault_point.robot"
    if not suite_path.is_file():
        suite_path = Path(__file__).resolve().parent.parent / "tests" / "ota_fault_point.robot"
    if suite_path.is_file():
        in_vars = False
        for raw_line in suite_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("***"):
                in_vars = stripped.lower().startswith("*** variables")
                continue
            if not in_vars or not stripped or stripped.startswith("#"):
                continue
            m = _ROBOT_VAR_RE.match(stripped)
            if not m:
                continue
            key = m.group(1).strip().upper()
            val = m.group(2).strip()
            if key in ("ROOT", "TEST_TIMEOUT"):
                continue
            if val == "${EMPTY}":
                val = ""
            defaults[key] = val

    defaults["ROOT"] = str(repo_root)
    return defaults


def _build_reconfigure_payload(
    *,
    profile: Any,
    robot_vars: Sequence[str],
    repo_root: Path,
    robot_suite: Path,
    session_dir: Path,
    result_file: Path,
    work_dir: Path,
    env: Dict[str, str],
) -> Tuple[Dict[str, Any], List[str]]:
    """Build a complete ``reconfigure`` IPC request for switching profiles in-session."""
    from elf_symbols import _variable_key

    elf_keys = {'bootloaderelf': 'BOOTLOADER_ELF', 'symbolself': 'SYMBOLS_ELF',
                'firmwareelf': 'FIRMWARE_ELF'}
    prepared_vars = attach_peripheral_compile_vars(
        without_recovery_symbols(robot_vars), profile, repo_root, work_dir, env=env
    )
    prepared_vars = externalize_large_runtime_payloads(prepared_vars, session_dir, input_root=repo_root)

    upper_vars = _default_robot_and_resc_vars(robot_suite, repo_root)
    tool_root = Path(__file__).resolve().parent.parent
    upper_vars["ROOT"] = str(tool_root)

    for entry in prepared_vars:
        if not isinstance(entry, str) or ":" not in entry:
            continue
        k, v = entry.split(":", 1)
        upper_key = elf_keys.get(_variable_key(k), k.strip().upper())
        if not upper_key or upper_key in ("TEST_TIMEOUT", "HOST_LAUNCH_EPOCH_S", "AUDIT_SESSION_DIR"):
            continue
        upper_vars[upper_key] = v

    # Fixed idle-session defaults matching PersistentAuditSession.__init__.
    upper_vars["REPO_ROOT"] = str(tool_root)
    upper_vars["AUDIT_SESSION_DIR"] = str(session_dir)
    upper_vars["RESULT_FILE"] = str(result_file)
    upper_vars["FAULT_POINTS_CSV"] = "0"
    upper_vars["FAULT_AT"] = "0"
    upper_vars["CALIBRATION_MODE"] = "false"
    upper_vars["TRACE_FILE"] = ""
    upper_vars["PROGRAM_TRACE_FILE"] = ""
    upper_vars["ERASE_TRACE_FILE"] = ""
    upper_vars["TRACE_FILE_BIN"] = ""
    upper_vars["ERASE_TRACE_FILE_BIN"] = ""
    upper_vars["FAULT_TYPES"] = "write"
    upper_vars["FAULT_TYPE_CSV"] = "w"
    upper_vars["HOST_LAUNCH_EPOCH_S"] = ""

    # Resolve ${VAR} references (such as ${ROOT} and ${SLOT_*_BASE}) in two passes.
    for _ in range(3):
        changed = False
        for k, v in list(upper_vars.items()):
            if "${" not in v:
                continue
            def _sub(match: re.Match[str]) -> str:
                ref = match.group(1)
                if ref == "EMPTY":
                    return ""
                return upper_vars.get(ref, match.group(0))
            new_v = _ROBOT_VAR_REF_RE.sub(_sub, v)
            if new_v != v:
                upper_vars[k] = new_v
                changed = True
        if not changed:
            break

    # Normalize filesystem paths for absolute paths so container/symlink paths match.
    path_keys = {
        "PLATFORM_REPL",
        "BOOTLOADER_ELF",
        "SYMBOLS_ELF",
        "FIRMWARE_ELF",
        "IMAGE_EXEC",
        "IMAGE_STAGING",
        "IMAGE_TERTIARY",
        "IMAGE_RECOVERY",
        "IMAGE_EXEC_PATH",
        "IMAGE_STAGING_PATH",
        "IMAGE_TERTIARY_PATH",
        "IMAGE_RECOVERY_PATH",
        "PRE_BOOT_STATE_BIN",
        "UPDATE_SEQUENCE_FILE",
        "SETUP_SCRIPT",
        "NOTICE_DIR",
        "PROFILE_REPO_ROOT",
        "BOOT_CYCLE_HOOK",
        "STATE_PROBE",
        "PERIPHERAL_CACHE_DIR",
        "AUDIT_SESSION_DIR",
        "RESULT_FILE",
        "REPO_ROOT",
        "PHASE2_STATE_SEARCH_FILE",
        "CHAIN_CORPUS_FILE",
        "RECOVERY_COVERAGE_FILE",
        "SETUP_ARGS_FILE",
        "STIMULUS_FRAMES_FILE",
        "STATE_PROBE_CONFIG_FILE",
        "TORN_WORD_POINT_MODES_FILE",
        "ELF_SYMBOLS_FILE",
        "RECOVERY_SYMBOLS_FILE",
        "SUCCESS_CRITERIA_OVERRIDES_FILE",
        "STATE_SEARCH_CHECKPOINT",
        "STATE_SEARCH_RESUME",
        "STATE_SEARCH_PARTIAL_REPORT",
        "NVS_REGION_SNAPSHOT",
        "RESIDUAL_IMAGE_PRIOR",
        "DEBUG_READY_FILE",
        "DEBUG_EXPECTED_STATE_FILE",
    }
    for pk in path_keys:
        if pk in upper_vars and upper_vars[pk]:
            value = upper_vars[pk]
            if pk in elf_keys.values() and not Path(value).is_absolute():
                value = str(repo_root / value)
            upper_vars[pk] = _resolve_path_str(value)

    raw_sources = upper_vars.get("PERIPHERAL_SOURCES", "").strip()
    peripheral_sources = [
        _resolve_path_str(p) for p in raw_sources.split(",") if p.strip()
    ]

    slot_images: List[List[Any]] = []
    for slot_name in ("exec", "staging", "tertiary", "recovery"):
        img_path = upper_vars.get("IMAGE_" + slot_name.upper(), "").strip()
        load_addr_raw = upper_vars.get("IMAGE_" + slot_name.upper() + "_LOAD_ADDR", "").strip()
        if img_path and load_addr_raw:
            try:
                load_addr = int(load_addr_raw, 0)
            except ValueError:
                continue
            slot_images.append([slot_name, img_path, load_addr])

    monitor_vars: Dict[str, str] = {}
    skip_monitor_keys = {
        "ROOT",
        "TEST_TIMEOUT",
        "RUNTIME_MODE",
        "IMAGE_EXEC",
        "IMAGE_STAGING",
        "IMAGE_TERTIARY",
        "IMAGE_RECOVERY",
        "EXTRA_PERIPHERALS",
        "PERIPHERAL_SOURCES",
        "PERIPHERAL_CACHE_DIR",
        "PERIPHERAL_CACHE_ENABLED",
        "PERIPHERAL_COMPILER_OPTIONS",
    }
    for k, v in upper_vars.items():
        if k in skip_monitor_keys:
            continue
        monitor_vars[k.lower()] = v

    cache_enabled_raw = upper_vars.get("PERIPHERAL_CACHE_ENABLED", "true").strip().lower()
    req: Dict[str, Any] = {
        "cmd": "reconfigure",
        "platform_repl": upper_vars.get("PLATFORM_REPL", ""),
        "watchdog_frequency": upper_vars.get("WATCHDOG_FREQUENCY", ""),
        "bootloader_elf": upper_vars.get("BOOTLOADER_ELF", ""),
        "slot_images": slot_images,
        "peripheral_sources": peripheral_sources,
        "peripheral_cache_dir": upper_vars.get("PERIPHERAL_CACHE_DIR", ""),
        "peripheral_cache_enabled": cache_enabled_raw not in ("false", "0", "no", "off"),
        "peripheral_compiler_options": upper_vars.get("PERIPHERAL_COMPILER_OPTIONS", ""),
        "monitor_vars": monitor_vars,
    }
    return req, prepared_vars


class PersistentAuditSession:
    """Manage a single long-lived Renode process across audit phases."""

    def __init__(
        self,
        *,
        repo_root: Path,
        renode_test: str,
        robot_suite: str,
        profile: Any,
        robot_vars: List[str],
        work_dir: Path,
        renode_remote_server_dir: str = "",
        mount_vars: Optional[Sequence[str]] = None,
        keep_run_artifacts: bool = False,
        startup_timeout_s: float = 180.0,
        num_workers: int = 1,
    ) -> None:
        self.repo_root = Path(repo_root)
        self.renode_test = str(renode_test)
        self.robot_suite = str(robot_suite)
        self.profile = profile
        self.work_dir = Path(work_dir).resolve()
        self.renode_remote_server_dir = str(renode_remote_server_dir or "")
        self.keep_run_artifacts = bool(keep_run_artifacts)
        self.startup_timeout_s = float(startup_timeout_s)

        self.session_dir = (self.work_dir / "audit_session").resolve()
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.rf_results = self.session_dir / "rf_results"
        self.rf_results.mkdir(parents=True, exist_ok=True)
        self.renode_config = self.session_dir / "renode.config"
        self.renode_config.write_text("[general]\n", encoding="utf-8")
        self.result_file = self.session_dir / "session_init.json"
        self.stdout_log = self.session_dir / "session_stdout.log"
        self.stderr_log = self.session_dir / "session_stderr.log"
        self.bundle_dir = Path(tempfile.mkdtemp(prefix="tardigrade-session-bundle-"))
        self.temp_root = self.session_dir / "tmp"
        self.temp_root.mkdir(parents=True, exist_ok=True)

        env = prepare_run_environment(os.environ.copy(), self.bundle_dir, self.temp_root)
        startup_vars = list(robot_vars)
        if mount_vars:
            startup_vars = merge_robot_vars(startup_vars, list(mount_vars))
        startup_vars = without_recovery_symbols(startup_vars)
        startup_vars = [
            v for v in startup_vars
            if not v.startswith(("AUDIT_SESSION_DIR:", "TEST_TIMEOUT:", "HOST_LAUNCH_EPOCH_S:"))
        ]
        startup_vars.append("AUDIT_SESSION_DIR:{}".format(self.session_dir))
        startup_vars = attach_peripheral_compile_vars(
            startup_vars, self.profile, self.repo_root, self.work_dir, env=env
        )
        startup_vars = externalize_large_runtime_payloads(startup_vars, self.session_dir, input_root=self.repo_root)

        cmd = [
            self.renode_test,
            "--renode-config", str(self.renode_config),
            self.robot_suite,
            "--results-dir", str(self.rf_results),
            "--variable", "FAULT_POINTS_CSV:0",
            "--variable", "FAULT_AT:0",
            "--variable", "RESULT_FILE:{}".format(self.result_file),
            "--variable", "CALIBRATION_MODE:false",
            "--variable", "TRACE_FILE:",
            "--variable", "PROGRAM_TRACE_FILE:",
            "--variable", "ERASE_TRACE_FILE:",
            "--variable", "TRACE_FILE_BIN:",
            "--variable", "ERASE_TRACE_FILE_BIN:",
            "--variable", "FAULT_TYPES:write",
            "--variable", "FAULT_TYPE_CSV:w",
            "--variable", "TEST_TIMEOUT:NONE",
            "--variable", "HOST_LAUNCH_EPOCH_S:{:.6f}".format(time.time()),
        ]
        if self.renode_remote_server_dir:
            cmd.extend([
                "--robot-framework-remote-server-full-directory",
                self.renode_remote_server_dir,
            ])
        for rv in startup_vars:
            cmd.extend(["--variable", rv])

        self._cmd = prepare_renode_command(self.renode_test, cmd, self.repo_root, env)
        self._env = env
        self._startup_vars = list(startup_vars)
        self._proc: Optional[subprocess.Popen] = None
        self._stdout_fp = None
        self._stderr_fp = None
        self._seq = 0
        self._closed = False
        self.startup_s: float = 0.0
        self.commands_run: List[str] = []
        self.reconfigure_count: int = 0
        self.platform_reloads: int = 0
        self.num_workers: int = max(1, int(num_workers))
        self._oom_kill_baseline: Optional[int] = None
        self._memory_sampler: Optional[ProcessTreeSampler] = None
        self._peak_rss_bytes: int = 0

    @property
    def peak_rss_bytes(self) -> int:
        sampler = self._memory_sampler
        sampled = sampler.peak_rss_bytes if sampler is not None else 0
        return max(int(self._peak_rss_bytes), int(sampled))

    def _stop_memory_sampler(self) -> int:
        sampler = self._memory_sampler
        self._memory_sampler = None
        if sampler is not None:
            sampled = sampler.stop()
            if sampled > self._peak_rss_bytes:
                self._peak_rss_bytes = sampled
        active_tracker = get_active_memory_tracker()
        if active_tracker is not None:
            active_tracker.unregister_worker("0")
            if self._peak_rss_bytes > 0:
                active_tracker.record_worker_peak("0", self._peak_rss_bytes)
        return self._peak_rss_bytes

    @property
    def is_alive(self) -> bool:
        return (
            not self._closed
            and self._proc is not None
            and self._proc.poll() is None
        )

    def current_rss_bytes(self) -> int:
        """Return current process-tree resident memory (RSS) in bytes."""
        if not self.is_alive:
            return 0
        proc = self._proc
        pid = getattr(proc, "pid", None)
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            return 0
        return int(tree_rss_bytes(pid))

    def __enter__(self) -> "PersistentAuditSession":
        self.start()
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def _read_tail_logs(self) -> str:
        snippets = []
        for label, path in (("STDOUT", self.stdout_log), ("STDERR", self.stderr_log)):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                if text.strip():
                    snippets.append("{}:\n{}".format(label, text[-1500:]))
            except OSError:
                pass
        return "\n".join(snippets)

    def _terminate_proc(self, *, graceful: bool = False) -> None:
        self._stop_memory_sampler()
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.poll() is None:
                if graceful:
                    terminate_process_group(proc.pid, grace_s=2.0)
                else:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                try:
                    proc.wait(timeout=5.0)
                except Exception:
                    pass
        finally:
            unregister_child_pgid(proc.pid)

    def _raise_exit_error(self, context: str) -> None:
        rc = self._proc.returncode if self._proc is not None else -1
        tail = self._read_tail_logs()
        rf_dir = getattr(self, "rf_results", None)
        rf_summary = format_robot_failure_summary(rf_dir) if rf_dir is not None else ""
        detail = "{}\n{}".format(rf_summary, tail) if rf_summary and tail else (rf_summary or tail)
        oom_killed, oom_delta = detect_cgroup_oom_kill(rc, self._oom_kill_baseline)
        if oom_killed:
            raise RenodeOomKillError(
                format_oom_kill_error(
                    context=context,
                    returncode=rc,
                    oom_kill_delta=oom_delta,
                    num_workers=self.num_workers,
                    tail_logs=detail,
                ),
                returncode=rc,
                oom_kill_delta=oom_delta,
                num_workers=self.num_workers,
            )
        failure = _read_runner_failure(self.result_file)
        error_class = (RenodeTimeoutError if failure and failure['kind'] == 'timeout'
                       else RenodeCommandError if failure
                       else RuntimeError)
        err_exc = error_class(
            "audit session exited {} (rc={})\n{}\n{}".format(
                context, rc, failure['error'] if failure else '', detail)
        )
        setattr(err_exc, "returncode", rc)
        raise err_exc

    def start(self) -> Dict[str, Any]:
        runner_failure_path(self.result_file).unlink(missing_ok=True)
        for pattern in ('ready.json', 'req_*.json', 'resp_*.json'):
            for path in self.session_dir.glob(pattern):
                path.unlink(missing_ok=True)
        launch_t = time.monotonic()
        self._stdout_fp = open(self.stdout_log, "w", encoding="utf-8")
        self._stderr_fp = open(self.stderr_log, "w", encoding="utf-8")
        self._oom_kill_baseline = read_cgroup_oom_kill_count()
        self._proc = subprocess.Popen(
            self._cmd,
            cwd=str(self.repo_root),
            env=self._env,
            stdout=self._stdout_fp,
            stderr=self._stderr_fp,
            start_new_session=True,
        )
        # Nothing else stops the child of a session that did not start: an
        # interrupt or any other error during startup stops it here.
        try:
            return self._wait_until_ready(launch_t)
        except BaseException:
            self._terminate_proc()
            raise

    def _wait_until_ready(self, launch_t: float) -> Dict[str, Any]:
        register_child_pgid(self._proc.pid)
        self._memory_sampler = ProcessTreeSampler(self._proc.pid).start()
        active_tracker = get_active_memory_tracker()
        if active_tracker is not None:
            active_tracker.register_worker("0", self._proc.pid)
        ready_path = self.session_dir / "ready.json"
        deadline = launch_t + self.startup_timeout_s
        while True:
            if ready_path.is_file():
                try:
                    info = json.loads(ready_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    self._terminate_proc()
                    raise RuntimeError(
                        "audit session wrote malformed ready.json: {}".format(exc)
                    ) from exc
                if not info.get("ok"):
                    self._terminate_proc()
                    raise RuntimeError(
                        "audit session startup failed: {}\n{}".format(
                            info.get("error", "unknown"), info.get("traceback", "")
                        )
                    )
                self.startup_s = max(
                    float(info.get("startup_s", 0.0) or 0.0),
                    max(0.0, time.monotonic() - launch_t),
                )
                return info
            if self._proc.poll() is not None:
                self._raise_exit_error("prematurely during startup")
            if time.monotonic() >= deadline:
                self._terminate_proc()
                raise RenodeTimeoutError(
                    "audit session timed out waiting for startup after {:.1f}s\n{}".format(
                        self.startup_timeout_s, self._read_tail_logs()
                    )
                )
            time.sleep(0.05)

    def _send_and_wait(
        self,
        payload: Dict[str, Any],
        *,
        timeout_s: float,
        progress_file: Optional[Path] = None,
    ) -> Dict[str, Any]:
        if self._proc is None or self._closed:
            raise RuntimeError("audit session is not running")
        self._seq += 1
        seq = self._seq
        req_path = self.session_dir / "req_{}.json".format(seq)
        resp_path = self.session_dir / "resp_{}.json".format(seq)
        if resp_path.exists():
            try:
                resp_path.unlink()
            except OSError:
                pass
        _atomic_write_json(req_path, payload)

        started = time.monotonic()
        last_progress_seq = None
        current_timeout_s = float(timeout_s)
        deadline = started + current_timeout_s

        while True:
            if resp_path.is_file():
                try:
                    resp = json.loads(resp_path.read_text(encoding="utf-8"))
                finally:
                    try:
                        resp_path.unlink()
                    except OSError:
                        pass
                if not resp.get("ok"):
                    raise RenodeCommandError(
                        "audit session {} failed: {}\n{}".format(
                            payload.get("cmd"),
                            resp.get("error", "unknown error"),
                            resp.get("traceback", ""),
                        )
                    )
                return resp

            if self._proc.poll() is not None:
                self._raise_exit_error(
                    "while running {}".format(payload.get("cmd"))
                )

            now = time.monotonic()
            if progress_file is not None and progress_file.is_file():
                try:
                    prog = json.loads(progress_file.read_text(encoding="utf-8"))
                    p_seq = prog.get("sequence")
                    p_allow = float(prog.get("timeout_s", 0.0) or 0.0)
                    if p_seq is not None and p_seq != last_progress_seq:
                        last_progress_seq = p_seq
                        if p_allow > 0.0:
                            current_timeout_s = p_allow
                        deadline = now + current_timeout_s
                except (OSError, ValueError, TypeError):
                    pass

            if now >= deadline:
                self._terminate_proc()
                raise RenodeTimeoutError(
                    "audit session timed out during {} after {:.1f}s\n{}".format(
                        payload.get("cmd"),
                        current_timeout_s,
                        self._read_tail_logs(),
                    )
                )
            time.sleep(0.05)

    def reconfigure(
        self,
        *,
        profile: Any,
        robot_vars: Sequence[str],
        repo_root: Optional[Path] = None,
        work_dir: Optional[Path] = None,
        timeout_s: float = 180.0,
    ) -> Dict[str, Any]:
        """Switch this running emulator session to a new profile without restarting Renode.

        The session recreates the machine from the profile's platform
        description, so the profile starts from the same machine state as in a
        session of its own. The Renode process and its compiled peripherals
        are kept.
        """
        target_repo = Path(repo_root) if repo_root is not None else self.repo_root
        target_work = Path(work_dir).resolve() if work_dir is not None else self.work_dir
        req, prepared_vars = _build_reconfigure_payload(
            profile=profile,
            robot_vars=robot_vars,
            repo_root=target_repo,
            robot_suite=Path(self.robot_suite),
            session_dir=self.session_dir,
            result_file=self.result_file,
            work_dir=target_work,
            env=self._env,
        )
        resp = self._send_and_wait(req, timeout_s=float(timeout_s))
        self.profile = profile
        self.repo_root = target_repo
        self._startup_vars = list(prepared_vars)
        self.commands_run.append("reconfigure")
        self.reconfigure_count += 1
        if resp.get("platform_reloaded"):
            self.platform_reloads += 1
        return resp

    def run_calibration(
        self,
        *,
        profile: Any,
        robot_vars: Optional[Sequence[str]] = None,
        timeout_s: Optional[float] = None,
    ) -> CalibrationResult:
        cal_result_file = self.session_dir / "calibration_result.json"
        if cal_result_file.exists():
            try:
                cal_result_file.unlink()
            except OSError:
                pass
        overrides = _extract_var_overrides(
            robot_vars or (),
            keys=frozenset(("CALIBRATION_TRACE_REQUIRED", "HEURISTIC_TRACE_REQUIRED")),
        )
        if timeout_s is None:
            effective_timeout_s = 1800.0
            profile_m = profile_robot_timeout_minutes(profile)
            if profile_m is not None:
                effective_timeout_s = max(effective_timeout_s, float(profile_m) * 60.0)
            override_m = parse_renode_robot_timeout_minutes(self._env)
            if override_m is not None:
                effective_timeout_s = max(effective_timeout_s, float(override_m) * 60.0)
            timeout_s = effective_timeout_s
        cal_sampler = (
            ProcessTreeSampler(self._proc.pid).start()
            if self._proc is not None
            else None
        )
        try:
            self._send_and_wait(
                {
                    "cmd": "calibrate",
                    "result_file": str(cal_result_file),
                    "var_overrides": overrides,
                },
                timeout_s=float(timeout_s),
            )
        finally:
            cal_scoped_peak = cal_sampler.stop() if cal_sampler is not None else 0
        self.commands_run.append("calibrate")
        data = json.loads(cal_result_file.read_text(encoding="utf-8"))
        cal_peak = max(int(cal_scoped_peak), self.peak_rss_bytes)
        return build_calibration_result(
            profile,
            data,
            peak_rss_bytes=cal_peak if cal_peak > 0 else None,
        )

    def run_control(
        self,
        *,
        fault_at: int = -1,
        expected_exec_sha256: Optional[str] = None,
        timeout_s: Optional[float] = None,
        control_budget_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        ctrl_result_file = self.session_dir / "control_result.json"
        for p in (ctrl_result_file, Path(str(ctrl_result_file) + ".read_fault_summary.json")):
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass
        if timeout_s is None:
            effective_timeout_s = 600.0
            profile_m = profile_robot_timeout_minutes(self.profile)
            phase_count = 1 + int(
                getattr(getattr(self.profile, "fault_sweep", None), "boot_cycles", 1) or 1
            )
            wear = getattr(getattr(self.profile, "memory", None), "flash_wear", None)
            if wear and wear.get("cycles", 1) > 1:
                phase_count = 2 * int(wear["cycles"])
                profile_m = 2 + phase_count * max(2, profile_m or 0)
            timed_m = timed_suite_minutes(self._startup_vars, phase_count)
            profile_m = max(profile_m or 0, timed_m) or None
            if profile_m is not None:
                effective_timeout_s = max(effective_timeout_s, float(profile_m) * 60.0)
            override_m = parse_renode_robot_timeout_minutes(self._env)
            if override_m is not None:
                effective_timeout_s = max(effective_timeout_s, float(override_m) * 60.0)
            per_point = parse_renode_point_timeout(self._env)
            if per_point is not None:
                effective_timeout_s = max(effective_timeout_s, float(per_point))
            timeout_s = effective_timeout_s
        req: Dict[str, Any] = {
            "cmd": "control",
            "fault_at": -1,
            "result_file": str(ctrl_result_file),
        }
        effective_control_budget = (
            float(control_budget_s)
            if control_budget_s is not None
            else configured_renode_control_budget(self._env)
        )
        if effective_control_budget is not None:
            req["var_overrides"] = {
                "point_budget_s": str(effective_control_budget),
                "point_budget_label": "control_budget",
            }
            timeout_s = max(float(timeout_s), float(effective_control_budget) + 60.0)
        if expected_exec_sha256:
            req["expected_exec_sha256"] = str(expected_exec_sha256).strip()
        self._send_and_wait(req, timeout_s=float(timeout_s))
        self.commands_run.append("control")
        result = json.loads(ctrl_result_file.read_text(encoding="utf-8"))
        _attach_read_fault_sidecar(ctrl_result_file, result)
        return result

    def run_batch(
        self,
        *,
        fault_points: Sequence[int],
        fault_types: Optional[Sequence[str]],
        robot_vars: Sequence[str],
        trace_file: Optional[str] = None,
        program_trace_file: Optional[str] = None,
        erase_trace_file: Optional[str] = None,
        trace_file_bin: Optional[str] = None,
        erase_trace_file_bin: Optional[str] = None,
        hash_bypass: bool = True,
        timeout_s: Optional[float] = None,
        deadline_monotonic: Optional[float] = None,
        deadline_reserve_s: float = 0.0,
        max_timeout_s: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        batch_result_file = self.session_dir / "batch_result_{}.json".format(self._seq + 1)
        for p in (
            batch_result_file,
            batch_checkpoint_path(batch_result_file),
            Path(str(batch_result_file) + ".read_fault_summary.json"),
            Path(str(batch_result_file) + ".read_fault_summary.json.tmp"),
        ):
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass

        normalized_fault_types = (
            [str(x) for x in fault_types]
            if fault_types is not None
            else ["w"] * len(fault_points)
        )
        prepared_vars = externalize_large_runtime_payloads(list(robot_vars), self.session_dir, input_root=self.repo_root)
        is_state_search = normalized_fault_types == ["rs"]
        explicit_point_budget = configured_renode_point_budget(self._env)
        if (
            explicit_point_budget is not None
            and not any(str(v).startswith("POINT_BUDGET_S:") for v in prepared_vars)
        ):
            prepared_vars = merge_robot_vars(
                prepared_vars,
                ["POINT_BUDGET_S:{}".format(explicit_point_budget)],
            )
        progress_file: Optional[Path] = None
        if timeout_s is None:
            per_point = parse_renode_point_timeout(self._env)
            override_m = parse_renode_robot_timeout_minutes(self._env)
            if is_state_search:
                guard_s = max(180.0, float((override_m or 3) * 60))
                if per_point is not None:
                    guard_s = max(guard_s, float(per_point) * 2.0)
                timeout_s = guard_s
            else:
                effective_timeout_s = max(
                    600.0, float(per_point or 120.0) * max(1, len(fault_points))
                )
                effective_timeout_s = max(
                    effective_timeout_s,
                    120.0 + instruction_skip_batch_budget_seconds(self.profile, normalized_fault_types),
                )
                profile_m = profile_robot_timeout_minutes(
                    self.profile, include_state_search=False
                )
                phase_count = max(1, len(fault_points)) * (
                    2 + int(getattr(getattr(self.profile, "fault_sweep", None), "boot_cycles", 1) or 1)
                )
                timed_m = timed_suite_minutes(prepared_vars, phase_count)
                profile_m = max(profile_m or 0, timed_m) or None
                if profile_m is not None:
                    effective_timeout_s = max(effective_timeout_s, float(profile_m) * 60.0)
                if override_m is not None:
                    effective_timeout_s = max(effective_timeout_s, float(override_m) * 60.0)
                timeout_s = effective_timeout_s

        deadline_rem_s = remaining_deadline_seconds(
            deadline_monotonic, reserve_s=deadline_reserve_s
        )
        for cap_s in (max_timeout_s, deadline_rem_s):
            if cap_s is not None:
                cap_val = float(cap_s)
                if cap_val <= 0.0:
                    raise RenodeTimeoutError(
                        "shared sweep wall-clock deadline exhausted before starting "
                        "persistent session batch ({} point(s))".format(len(fault_points))
                    )
                timeout_s = min(float(timeout_s), cap_val) if timeout_s is not None else cap_val

        if is_state_search:
            prepared_vars = merge_robot_vars(
                prepared_vars,
                ["STATE_SEARCH_GUARD_TIMEOUT_S:{}".format(float(timeout_s))],
            )
            progress_file = self.session_dir / "state_search_progress.json"
            if progress_file.exists():
                try:
                    progress_file.unlink()
                except OSError:
                    pass

        overrides = _extract_var_overrides(prepared_vars)
        expected_hash = overrides.pop("expected_exec_sha256", "")
        req: Dict[str, Any] = {
            "cmd": "batch",
            "result_file": str(batch_result_file),
            "fault_points": [int(x) for x in fault_points],
            "fault_types": normalized_fault_types,
            "trace_file": _resolve_path_str(trace_file),
            "program_trace_file": _resolve_path_str(program_trace_file),
            "erase_trace_file": _resolve_path_str(erase_trace_file),
            "trace_file_bin": _resolve_path_str(trace_file_bin),
            "erase_trace_file_bin": _resolve_path_str(erase_trace_file_bin),
            "hash_bypass": bool(hash_bypass),
            "var_overrides": overrides,
        }
        if expected_hash:
            req["expected_exec_sha256"] = expected_hash

        try:
            self._send_and_wait(
                req, timeout_s=float(timeout_s), progress_file=progress_file
            )
        except (RenodeTimeoutError, RenodeCommandError) as exc:
            complete_rows = load_complete_batch_result_file(
                batch_result_file,
                [int(x) for x in fault_points],
                expected_fault_types=normalized_fault_types,
            )
            if complete_rows is not None and isinstance(exc, RenodeTimeoutError):
                self.commands_run.append("batch")
                return complete_rows
            partial_rows = load_partial_batch_checkpoint(
                batch_result_file,
                [int(x) for x in fault_points],
                expected_fault_types=normalized_fault_types,
            )
            if complete_rows or partial_rows:
                exc.partial_results = complete_rows or partial_rows
            raise
        self.commands_run.append("batch")
        rows = json.loads(batch_result_file.read_text(encoding="utf-8"))
        if isinstance(rows, list) and rows and isinstance(rows[0], dict):
            _attach_read_fault_sidecar(batch_result_file, rows[0])
        return rows

    def enter_rs_worker(
        self,
        *,
        worker_dir: Path,
        robot_vars: Sequence[str],
        trace_file: Optional[str] = None,
        program_trace_file: Optional[str] = None,
        erase_trace_file: Optional[str] = None,
        trace_file_bin: Optional[str] = None,
        erase_trace_file_bin: Optional[str] = None,
        hash_bypass: bool = True,
    ) -> int:
        """Transition this warm session into ``rs_worker`` IPC mode asynchronously."""
        if self._proc is None or self._closed:
            raise RuntimeError("audit session is not running")
        worker_dir = Path(worker_dir).resolve()
        worker_dir.mkdir(parents=True, exist_ok=True)
        prepared_vars = externalize_large_runtime_payloads(
            list(robot_vars), self.session_dir, input_root=self.repo_root
        )
        explicit_point_budget = configured_renode_point_budget(self._env)
        if (
            explicit_point_budget is not None
            and not any(str(v).startswith("POINT_BUDGET_S:") for v in prepared_vars)
        ):
            prepared_vars = merge_robot_vars(
                prepared_vars,
                ["POINT_BUDGET_S:{}".format(explicit_point_budget)],
            )
        overrides = _extract_var_overrides(prepared_vars)
        expected_hash = overrides.pop("expected_exec_sha256", "")
        self._seq += 1
        seq = self._seq
        req_path = self.session_dir / "req_{}.json".format(seq)
        resp_path = self.session_dir / "resp_{}.json".format(seq)
        if resp_path.exists():
            try:
                resp_path.unlink()
            except OSError:
                pass
        req: Dict[str, Any] = {
            "cmd": "rs_worker",
            "result_file": str(worker_dir / "session_worker_result.json"),
            "worker_dir": str(worker_dir),
            "trace_file": _resolve_path_str(trace_file),
            "program_trace_file": _resolve_path_str(program_trace_file),
            "erase_trace_file": _resolve_path_str(erase_trace_file),
            "trace_file_bin": _resolve_path_str(trace_file_bin),
            "erase_trace_file_bin": _resolve_path_str(erase_trace_file_bin),
            "hash_bypass": bool(hash_bypass),
            "var_overrides": overrides,
        }
        if expected_hash:
            req["expected_exec_sha256"] = expected_hash
        _atomic_write_json(req_path, req)
        self.commands_run.append("rs_worker")
        return seq

    def finish_rs_worker(self, seq: int, *, timeout_s: float = 30.0) -> None:
        """Wait for the ``rs_worker`` session command to return after worker shutdown."""
        if self._proc is None or self._closed:
            return
        resp_path = self.session_dir / "resp_{}.json".format(int(seq))
        deadline = time.monotonic() + float(timeout_s)
        while time.monotonic() < deadline:
            if resp_path.is_file():
                try:
                    resp = json.loads(resp_path.read_text(encoding="utf-8"))
                finally:
                    try:
                        resp_path.unlink()
                    except OSError:
                        pass
                if not resp.get("ok"):
                    raise RuntimeError(
                        "audit session rs_worker failed: {}\n{}".format(
                            resp.get("error", "unknown error"),
                            resp.get("traceback", ""),
                        )
                    )
                return
            if self._proc.poll() is not None:
                return
            time.sleep(0.02)

    def close(self, *, force: bool = False) -> bool:
        if self._closed:
            return False
        self._closed = True
        stopped_live = False
        try:
            self._stop_memory_sampler()
            if self._proc is not None and self._proc.poll() is None:
                stopped_live = True
                if force:
                    self._terminate_proc(graceful=True)
                else:
                    try:
                        self._seq += 1
                        req_path = self.session_dir / "req_{}.json".format(self._seq)
                        _atomic_write_json(req_path, {"cmd": "shutdown"})
                        self._proc.wait(timeout=15.0)
                    except BaseException:
                        self._terminate_proc(graceful=True)
            if self._proc is not None:
                unregister_child_pgid(self._proc.pid)
        finally:
            for fp in (self._stdout_fp, self._stderr_fp):
                if fp is not None:
                    try:
                        fp.close()
                    except OSError:
                        pass
            self._stdout_fp = None
            self._stderr_fp = None
            shutil.rmtree(self.bundle_dir, ignore_errors=True)
            shutil.rmtree(self.temp_root, ignore_errors=True)
        return stopped_live
