# -*- coding: utf-8 -*-
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Selective batch compilation and disk caching of Renode C# peripherals.

Compatible with both IronPython 2.7 (inside Renode Monitor) and CPython 3
(for unit testing cache key derivation and reuse logic).
"""

import errno
import hashlib
import os
import shutil
import time


DEFAULT_COMPILER_OPTIONS = "AdHocCompiler:batch_v1"
LOG_PREFIX = "[tardigrade-peripherals]"


def parse_source_csv(raw_csv):
    """Split a comma-separated list of peripheral source paths cleanly."""
    if not raw_csv:
        return []
    result = []
    seen = set()
    for part in str(raw_csv).split(","):
        item = part.strip()
        if not item or item in seen:
            continue
        seen.add(item)
        result.append(item)
    return result


def compute_peripheral_cache_key(
    source_paths,
    emulator_identity,
    compiler_options=DEFAULT_COMPILER_OPTIONS,
):
    """Return a SHA-256 hex digest over source contents, emulator build, and compiler options."""
    hasher = hashlib.sha256()
    hasher.update(b"tardigrade-peripheral-cache-v1\n")
    emu_bytes = str(emulator_identity or "unknown").encode("utf-8")
    opt_bytes = str(compiler_options or DEFAULT_COMPILER_OPTIONS).encode("utf-8")
    hasher.update(b"emulator:")
    hasher.update(str(len(emu_bytes)).encode("ascii"))
    hasher.update(b":")
    hasher.update(emu_bytes)
    hasher.update(b"\noptions:")
    hasher.update(str(len(opt_bytes)).encode("ascii"))
    hasher.update(b":")
    hasher.update(opt_bytes)
    hasher.update(b"\nsources:")
    hasher.update(str(len(source_paths)).encode("ascii"))
    hasher.update(b"\n")
    for index, raw_path in enumerate(source_paths):
        path = str(raw_path)
        name_bytes = os.path.basename(path).encode("utf-8")
        with open(path, "rb") as stream:
            content = stream.read()
        hasher.update(str(index).encode("ascii"))
        hasher.update(b":")
        hasher.update(str(len(name_bytes)).encode("ascii"))
        hasher.update(b":")
        hasher.update(name_bytes)
        hasher.update(b":")
        hasher.update(str(len(content)).encode("ascii"))
        hasher.update(b":")
        hasher.update(content)
        hasher.update(b"\n")
    return hasher.hexdigest()


def _ensure_dir(directory):
    if not directory:
        return
    try:
        os.makedirs(directory)
    except OSError as exc:
        if exc.errno != errno.EEXIST or not os.path.isdir(directory):
            raise


def _write_synced_copy(source_path, tmp_path):
    """Copy ``source_path`` to ``tmp_path`` and flush the copy to disk."""
    with open(source_path, "rb") as source:
        with open(tmp_path, "wb") as target:
            shutil.copyfileobj(source, target)
            target.flush()
            os.fsync(target.fileno())


def _replace_file(tmp_path, final_path):
    """Atomically move ``tmp_path`` to ``final_path``, replacing an existing file."""
    if hasattr(os, "replace"):
        os.replace(tmp_path, final_path)
        return
    try:
        from System.IO import File
    except ImportError:
        os.rename(tmp_path, final_path)
        return
    if os.path.isfile(final_path):
        File.Replace(tmp_path, final_path, None)
    else:
        File.Move(tmp_path, final_path)


def _publish_cached_assembly(compiled_dll, cache_path, replace_existing=False):
    """Store ``compiled_dll`` at ``cache_path``; return ``(path, adopted_existing)``.

    The copy is written and fsynced under a temporary name before it becomes
    visible at ``cache_path``, so a file under the cache name is never a
    partial write. A file another session published first is kept and
    returned with ``adopted_existing`` set, so concurrent sessions load one
    assembly. ``replace_existing`` atomically replaces the file instead; the
    caller sets it when the file under the cache name failed to load.
    """
    cache_dir = os.path.dirname(cache_path)
    _ensure_dir(cache_dir)
    tmp_name = ".{}.{}.{}.tmp".format(
        os.path.basename(cache_path),
        os.getpid(),
        int(time.time() * 1000000),
    )
    tmp_path = os.path.join(cache_dir, tmp_name)
    try:
        _write_synced_copy(compiled_dll, tmp_path)
        if not replace_existing and hasattr(os, "link"):
            try:
                os.link(tmp_path, cache_path)
                return cache_path, False
            except OSError as exc:
                if exc.errno == errno.EEXIST and os.path.isfile(cache_path):
                    return cache_path, True
                # Fallback for filesystems that do not support hard links.
        _replace_file(tmp_path, cache_path)
        return cache_path, False
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _assembly_loads(scan_fn, dll_path):
    """Return True when ``scan_fn`` loads ``dll_path``; a raising scan is a failed load."""
    try:
        return bool(scan_fn(dll_path))
    except Exception:
        return False


def load_or_compile_peripherals(
    source_paths,
    cache_dir="",
    cache_enabled=True,
    emulator_identity="unknown",
    compiler_options=DEFAULT_COMPILER_OPTIONS,
    compile_fn=None,
    scan_fn=None,
    time_fn=None,
):
    """Load a cached peripheral assembly or compile all sources in one batch.

    Returns a dict describing the action (`cache_hit`, `key`, `assembly_path`,
    `compile_s`, `load_s`, `files`, `message`).
    """
    paths = [str(p) for p in source_paths if str(p).strip()]
    if not paths:
        msg = "{} skipped: sources=0".format(LOG_PREFIX)
        return {
            "cache_hit": False,
            "key": "",
            "assembly_path": "",
            "compile_s": 0.0,
            "load_s": 0.0,
            "files": [],
            "message": msg,
        }
    now = time_fn or time.time
    effective_options = str(compiler_options or DEFAULT_COMPILER_OPTIONS)
    digest = compute_peripheral_cache_key(
        paths,
        emulator_identity=emulator_identity,
        compiler_options=effective_options,
    )
    short_key = digest[:16]
    basenames = [os.path.basename(p) for p in paths]
    files_str = ",".join(basenames)
    cache_path = ""
    if cache_enabled and cache_dir:
        cache_path = os.path.join(
            str(cache_dir), "peripherals-{}.dll".format(digest[:32])
        )

    cache_unloadable = False
    if cache_path and os.path.isfile(cache_path):
        t0 = now()
        loaded = _assembly_loads(scan_fn, cache_path)
        load_s = max(0.0, now() - t0)
        cache_unloadable = not loaded
        if loaded:
            msg = (
                "{} cache hit: key={} sources={} load_s={:.3f} assembly={} files={}"
            ).format(
                LOG_PREFIX,
                short_key,
                len(paths),
                load_s,
                cache_path,
                files_str,
            )
            return {
                "cache_hit": True,
                "key": digest,
                "assembly_path": cache_path,
                "compile_s": 0.0,
                "load_s": load_s,
                "files": basenames,
                "message": msg,
            }

    t_compile = now()
    compiled_dll = str(compile_fn(paths))
    compile_s = max(0.0, now() - t_compile)

    cache_state = "disabled"
    target_dll = compiled_dll
    adopted_existing = False
    if cache_path:
        # A file under the cache name that failed to load is replaced by this
        # build. Otherwise a file another session published first is kept.
        try:
            target_dll, adopted_existing = _publish_cached_assembly(
                compiled_dll, cache_path, replace_existing=cache_unloadable
            )
            cache_state = "replaced" if cache_unloadable else "stored"
        except Exception:
            target_dll = compiled_dll
            cache_state = "store_failed"

    t_scan = now()
    ok = False
    if adopted_existing:
        ok = _assembly_loads(scan_fn, target_dll)
        if not ok:
            # The file another session left under the cache name does not
            # load: put this build in its place and load that.
            try:
                target_dll, _ = _publish_cached_assembly(
                    compiled_dll, cache_path, replace_existing=True
                )
                cache_state = "replaced"
            except Exception:
                target_dll = compiled_dll
                cache_state = "store_failed"
    if not ok:
        ok = bool(scan_fn(target_dll))
    load_s = max(0.0, now() - t_scan)
    if not ok:
        raise RuntimeError(
            "TypeManager.Instance.ScanFile failed for {}".format(target_dll)
        )

    msg = (
        "{} compiled: key={} sources={} compile_s={:.3f} load_s={:.3f} cache={} files={}"
    ).format(
        LOG_PREFIX,
        short_key,
        len(paths),
        compile_s,
        load_s,
        cache_state,
        files_str,
    )
    return {
        "cache_hit": False,
        "key": digest,
        "assembly_path": target_dll,
        "compile_s": compile_s,
        "load_s": load_s,
        "files": basenames,
        "message": msg,
    }


def _renode_emulator_identity():
    """Return a build-specific identity string for the running Renode emulator."""
    parts = []
    try:
        import clr
        import System

        clr.AddReference("Infrastructure")
        from Antmicro.Renode.Core import EmulationManager

        parts.append("version={}".format(EmulationManager.Instance.VersionString))
        for asm in System.AppDomain.CurrentDomain.GetAssemblies():
            try:
                name = asm.GetName().Name
                if name in ("Infrastructure", "Emulator"):
                    mvid = str(asm.ManifestModule.ModuleVersionId)
                    parts.append("{}={}".format(name, mvid))
            except Exception:
                pass
        parts.append("clr={}".format(System.Environment.Version))
        try:
            from System.Runtime.InteropServices import RuntimeInformation

            parts.append("arch={}".format(RuntimeInformation.ProcessArchitecture))
        except Exception:
            pass
    except Exception:
        parts.append("renode-unknown")
    return ";".join(sorted(parts))


def _monitor_var(name, default=""):
    try:
        value = monitor.GetVariable(name)
    except Exception:
        return default
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def _run_in_renode_monitor():
    import clr
    from System import Array

    clr.AddReference("Infrastructure")
    from Antmicro.Renode.Utilities import AdHocCompiler, TypeManager
    from Antmicro.Renode.Logging import Logger, LogLevel

    raw_sources = _monitor_var("peripheral_sources_csv", "")
    cache_dir = _monitor_var("peripheral_cache_dir", "")
    cache_enabled_raw = _monitor_var("peripheral_cache_enabled", "true").lower()
    cache_enabled = cache_enabled_raw not in ("false", "0", "no", "off")
    compiler_options = _monitor_var(
        "peripheral_compiler_options", DEFAULT_COMPILER_OPTIONS
    )

    source_paths = parse_source_csv(raw_sources)
    if not source_paths:
        print("{} skipped: sources=0".format(LOG_PREFIX))
        return

    def _compile_batch(paths):
        compiler = AdHocCompiler()
        return compiler.Compile(Array[str](paths))

    def _scan_assembly(dll_path):
        return TypeManager.Instance.ScanFile(str(dll_path), False)

    result = load_or_compile_peripherals(
        source_paths,
        cache_dir=cache_dir,
        cache_enabled=cache_enabled,
        emulator_identity=_renode_emulator_identity(),
        compiler_options=compiler_options,
        compile_fn=_compile_batch,
        scan_fn=_scan_assembly,
    )
    try:
        Logger.Log(LogLevel.Info, result["message"])
    except Exception:
        pass
    print(result["message"])


if "monitor" in globals():
    _run_in_renode_monitor()
