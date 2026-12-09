#!/usr/bin/env python3
"""Child process-group tracking and Robot Framework failure extraction helpers."""

from __future__ import annotations

import errno
import os
import signal
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Set

PGID_REGISTRY_ENV = "TARDIGRADE_PGID_REGISTRY_DIR"

_LOCK = threading.Lock()
_ACTIVE_PGIDS: Set[int] = set()


def _registry_dir(explicit: Optional[Path] = None) -> Optional[Path]:
    if explicit is not None:
        return Path(explicit)
    raw = os.environ.get(PGID_REGISTRY_ENV, "").strip()
    return Path(raw) if raw else None


def register_child_pgid(pgid: int, *, registry_dir: Optional[Path] = None) -> None:
    """Record a launched child process group so interrupt/timeout handlers can stop it."""
    if not isinstance(pgid, int) or pgid <= 0:
        return
    with _LOCK:
        _ACTIVE_PGIDS.add(pgid)
    rdir = _registry_dir(registry_dir)
    if rdir is not None:
        try:
            rdir.mkdir(parents=True, exist_ok=True)
            (rdir / f"{pgid}.pgid").write_text(f"{pgid}\n", encoding="utf-8")
        except OSError:
            pass


def unregister_child_pgid(pgid: int, *, registry_dir: Optional[Path] = None) -> None:
    """Remove a child process group once it has exited."""
    if not isinstance(pgid, int) or pgid <= 0:
        return
    with _LOCK:
        _ACTIVE_PGIDS.discard(pgid)
    rdir = _registry_dir(registry_dir)
    if rdir is not None:
        try:
            (rdir / f"{pgid}.pgid").unlink(missing_ok=True)
        except OSError:
            pass


def _pgid_alive(pgid: int) -> bool:
    if pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return False
    except OSError as exc:
        return exc.errno != errno.ESRCH


def _safe_killpg(pgid: int, sig: int) -> bool:
    if pgid <= 0:
        return False
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError, OSError):
        return False


def terminate_process_group(pgid: int, *, grace_s: float = 2.0) -> bool:
    """Send SIGTERM, wait up to ``grace_s``, then SIGKILL if still alive.

    Returns True if a live process group was signaled.
    """
    if not _pgid_alive(pgid):
        return False
    if not _safe_killpg(pgid, signal.SIGTERM):
        return False
    deadline = time.monotonic() + max(0.0, float(grace_s))
    while time.monotonic() < deadline:
        if not _pgid_alive(pgid):
            return True
        time.sleep(0.05)
    if _pgid_alive(pgid):
        _safe_killpg(pgid, signal.SIGKILL)
        kill_deadline = time.monotonic() + 0.5
        while time.monotonic() < kill_deadline and _pgid_alive(pgid):
            time.sleep(0.02)
    return True


def terminate_registered_process_groups(
    registry_dir: Optional[Path] = None,
    *,
    grace_s: float = 2.0,
) -> int:
    """Terminate all registered child process groups (SIGTERM -> grace -> SIGKILL).

    Returns the count of live process groups that were stopped.
    """
    pgids: Set[int] = set()
    with _LOCK:
        pgids.update(_ACTIVE_PGIDS)
        _ACTIVE_PGIDS.clear()
    rdir = _registry_dir(registry_dir)
    if rdir is not None and rdir.is_dir():
        for entry in list(rdir.glob("*.pgid")):
            try:
                pgids.add(int(entry.stem))
            except ValueError:
                pass
            try:
                entry.unlink(missing_ok=True)
            except OSError:
                pass

    own_pgid = 0
    try:
        own_pgid = os.getpgrp()
    except OSError:
        own_pgid = 0
    pgids.discard(own_pgid)

    live: List[int] = []
    for pgid in sorted(pgids):
        if _pgid_alive(pgid) and _safe_killpg(pgid, signal.SIGTERM):
            live.append(pgid)

    if not live:
        return 0

    deadline = time.monotonic() + max(0.0, float(grace_s))
    remaining = list(live)
    while remaining and time.monotonic() < deadline:
        remaining = [pgid for pgid in remaining if _pgid_alive(pgid)]
        if remaining:
            time.sleep(0.05)

    for pgid in remaining:
        _safe_killpg(pgid, signal.SIGKILL)
    if remaining:
        kill_deadline = time.monotonic() + 0.5
        while time.monotonic() < kill_deadline:
            remaining = [pgid for pgid in remaining if _pgid_alive(pgid)]
            if not remaining:
                break
            time.sleep(0.02)
    return len(live)


def extract_robot_failure_messages(
    rf_results: Path,
    *,
    max_messages: int = 5,
    max_lines_per_message: int = 8,
) -> List[str]:
    """Extract concise FAIL messages from Robot Framework ``robot_output.xml`` / ``output.xml``."""
    results_dir = Path(rf_results)
    if not results_dir.is_dir():
        return []
    xml_path: Optional[Path] = None
    for candidate in ("robot_output.xml", "output.xml"):
        p = results_dir / candidate
        if p.is_file():
            xml_path = p
            break
    if xml_path is None:
        return []
    try:
        tree = ET.parse(xml_path)
    except (ET.ParseError, OSError):
        return []
    root = tree.getroot()

    raw_texts: List[str] = []
    for msg in root.iter("msg"):
        if str(msg.attrib.get("level", "")).upper() == "FAIL":
            text = (msg.text or "").strip()
            if text:
                raw_texts.append(text)

    if not raw_texts:
        for tag in ("test", "kw"):
            for elem in root.iter(tag):
                status = elem.find("status")
                if status is not None and str(status.attrib.get("status", "")).upper() == "FAIL":
                    text = (status.text or "").strip()
                    if text:
                        raw_texts.append(text)

    seen: Set[str] = set()
    formatted: List[str] = []
    for text in raw_texts:
        lines = [line.rstrip() for line in text.splitlines() if line.strip()]
        if not lines:
            continue
        clipped = "\n".join(lines[:max_lines_per_message])
        if clipped in seen:
            continue
        seen.add(clipped)
        formatted.append(clipped)
        if len(formatted) >= max_messages:
            break
    return formatted


def format_robot_failure_summary(rf_results: Path) -> str:
    """Return a formatted multi-line Robot failure excerpt, or empty string if none."""
    messages = extract_robot_failure_messages(rf_results)
    if not messages:
        return ""
    blocks = []
    for msg in messages:
        indented = "\n".join("  " + line for line in msg.splitlines())
        blocks.append(indented)
    return "Robot failure:\n" + "\n".join(blocks)
