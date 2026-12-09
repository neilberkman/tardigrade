"""Acceptance tests for keyed on_reset / on_boot callbacks and handles (Item 214)."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from stimulus import CallbackHandle, StimulusAPI


def _make_api() -> StimulusAPI:
    return StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )


def test_keyed_on_reset_replaces_existing_callback():
    """Acceptance test 1: two registrations under key='requests' -> only second runs."""
    api = _make_api()
    calls = []

    h1 = api.on_reset(
        lambda boot, kind: calls.append(("first", boot, kind)),
        key="requests",
    )
    h2 = api.on_reset(
        lambda boot, kind: calls.append(("second", boot, kind)),
        key="requests",
    )
    assert isinstance(h1, CallbackHandle)
    assert isinstance(h2, CallbackHandle)
    assert h1.key == "requests"
    assert h2.key == "requests"

    api.begin_machine_reset("firmware_requested")
    assert calls == [("second", 0, "firmware_requested")]


def test_keyed_on_reset_preserves_first_registration_order():
    """Acceptance test 2: two distinct keys both run in first-registration order."""
    api = _make_api()
    calls = []

    api.on_reset(lambda boot, kind: calls.append(("a1", boot, kind)), key="alpha")
    api.on_reset(lambda boot, kind: calls.append(("b1", boot, kind)), key="beta")
    # Replacing alpha keeps alpha ahead of beta.
    api.on_reset(lambda boot, kind: calls.append(("a2", boot, kind)), key="alpha")

    api.begin_machine_reset("warm")
    assert calls == [("a2", 0, "warm"), ("b1", 0, "warm")]


def test_handle_remove_unregisters_callback():
    """Acceptance test 3: after handle.remove(), the callback does not run."""
    api = _make_api()
    calls = []

    h_first = api.on_reset(
        lambda boot, kind: calls.append(("first", boot, kind)),
        key="requests",
    )
    h_second = api.on_reset(
        lambda boot, kind: calls.append(("second", boot, kind)),
        key="requests",
    )
    h_keep = api.on_reset(
        lambda boot, kind: calls.append(("keep", boot, kind)),
        key="other",
    )
    h_unkeyed = api.on_reset(
        lambda boot, kind: calls.append(("unkeyed", boot, kind)),
    )

    # Removing the already-replaced first handle must not unregister h_second.
    assert h_first.remove() is False
    assert h_unkeyed.remove() is True
    assert h_unkeyed.remove() is False

    api.begin_machine_reset("warm")
    assert calls == [("second", 0, "warm"), ("keep", 0, "warm")]

    api.after_machine_reset()
    calls.clear()

    assert h_second.remove() is True
    assert h_keep.remove() is True
    api.begin_machine_reset("warm")
    assert calls == []


def test_keyed_on_reset_survives_snapshot_restore_and_can_be_replaced():
    """Acceptance test 4: keyed registration survives snapshot save/restore and replacement."""
    api = _make_api()
    calls = []

    api.on_reset(
        lambda boot, kind: calls.append(("before_snap", boot, kind)),
        key="requests",
    )
    saved = api.snapshot_state()

    # Mutate in a discarded branch after snapshot.
    h_discarded = api.on_reset(
        lambda boot, kind: calls.append(("discarded", boot, kind)),
        key="requests",
    )
    api.on_reset(
        lambda boot, kind: calls.append(("extra", boot, kind)),
        key="extra",
    )

    # Restore and verify original keyed registration survived.
    api.restore_state(saved)
    api.begin_machine_reset("firmware_requested")
    assert calls == [("before_snap", 0, "firmware_requested")]

    # Restore again, re-register under the same key, and verify replacement works
    # and stale handle from discarded branch cannot remove the new registration.
    calls.clear()
    api.restore_state(saved)
    h_after = api.on_reset(
        lambda boot, kind: calls.append(("after_restore", boot, kind)),
        key="requests",
    )
    assert h_discarded.remove() is False
    api.begin_machine_reset("firmware_requested")
    assert calls == [("after_restore", 0, "firmware_requested")]
    assert h_after.remove() is True


def test_unkeyed_on_reset_appends_in_registration_order():
    """Acceptance test 5: registrations without a key behave as before."""
    api = _make_api()
    calls = []

    api.on_reset(lambda boot, kind: calls.append(("first", boot, kind)))
    api.on_reset(lambda boot, kind: calls.append(("second", boot, kind)))

    api.begin_machine_reset("firmware_requested")
    assert calls == [
        ("first", 0, "firmware_requested"),
        ("second", 0, "firmware_requested"),
    ]


def test_on_boot_supports_key_handle_and_snapshot_restore():
    """on_boot provides the same key replacement, handle.remove(), and snapshot behavior."""
    api = _make_api()
    calls = []

    # Hold delivery so boot 0 waits until we finish configuring callbacks.
    api.hold_delivery()
    h1 = api.on_boot(lambda boot, kind: calls.append(("a1", boot, kind)), key="a")
    h_b = api.on_boot(lambda boot, kind: calls.append(("b1", boot, kind)), key="b")
    h2 = api.on_boot(lambda boot, kind: calls.append(("a2", boot, kind)), key="a")
    h_u = api.on_boot(lambda boot, kind: calls.append(("u1", boot, kind)))

    assert isinstance(h1, CallbackHandle)
    assert isinstance(h2, CallbackHandle)
    assert h1.remove() is False

    saved = api.snapshot_state()

    api.release_delivery()
    api.pump(None)
    assert calls == [
        ("a2", 0, "power_on"),
        ("b1", 0, "power_on"),
        ("u1", 0, "power_on"),
    ]

    # Remove b and u1, then advance to boot 1.
    calls.clear()
    assert h_b.remove() is True
    assert h_u.remove() is True
    api.observe_reset("firmware_requested")
    api.after_machine_reset()
    assert calls == [("a2", 1, "firmware_requested")]

    # Restore snapshot from before boot 0 delivery, replace key="a", and deliver.
    calls.clear()
    api.restore_state(saved)
    api.on_boot(lambda boot, kind: calls.append(("a3", boot, kind)), key="a")
    api.release_delivery()
    api.pump(None)
    assert calls == [
        ("a3", 0, "power_on"),
        ("b1", 0, "power_on"),
        ("u1", 0, "power_on"),
    ]


def test_writing_profiles_docs_document_keyed_on_reset_and_on_boot():
    """Item 221 AT1: docs/writing-profiles.md documents key=, remove(), and snapshots for on_reset and on_boot."""
    doc = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    assert "stimulus.on_boot(callback, key=None)" in doc
    assert "stimulus.on_reset(callback, key=None)" in doc
    assert "CallbackHandle" in doc
    assert "handle.remove()" in doc
    assert 'key="requests"' in doc
    assert "Snapshot save and restore keep keyed registrations" in doc


def test_writing_profiles_keyed_reset_helper_example_runs():
    """Item 221 AT2: executing the doc example twice replaces the first handler in place."""
    import re

    doc = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    match = re.search(
        r"```python\n(def register_request_reset_handler\b.*?)```",
        doc,
        flags=re.DOTALL,
    )
    assert match is not None, "register_request_reset_handler example missing from docs/writing-profiles.md"
    namespace: dict = {}
    exec(compile(match.group(1), "docs/writing-profiles.md", "exec"), namespace)
    register_request_reset_handler = namespace["register_request_reset_handler"]

    api = _make_api()
    calls: list[tuple[str, int, str]] = []

    h1 = register_request_reset_handler(
        api, lambda boot, kind: calls.append(("first", boot, kind))
    )
    h2 = register_request_reset_handler(
        api, lambda boot, kind: calls.append(("second", boot, kind))
    )
    assert isinstance(h1, CallbackHandle)
    assert isinstance(h2, CallbackHandle)
    assert h1.key == h2.key == "requests"

    api.begin_machine_reset("firmware_requested")
    assert calls == [("second", 0, "firmware_requested")]
