"""Boot-indexed host stimulus delivery for Renode setup and hook scripts."""


class StimulusError(RuntimeError):
    """Raised when a queued stimulus cannot be configured or delivered."""


def _frame_bytes(frame):
    if isinstance(frame, bytes):
        return frame
    if isinstance(frame, bytearray):
        return bytes(frame)
    if isinstance(frame, str):
        return frame.encode("utf-8")
    try:
        return bytes(bytearray(int(value) & 0xFF for value in frame))
    except (TypeError, ValueError):
        raise StimulusError(
            "frame must be bytes, text, or an iterable of byte values"
        )


class StimulusAPI:
    """Queue byte frames and release them from firmware-idle hooks.

    The runtime supplies peripheral and ELF-symbol adapters. Setup scripts and
    Python boot-cycle hooks only need :meth:`queue_frame`, :meth:`queue_frames`,
    :meth:`observe_response`, and :meth:`report`.
    """

    def __init__(
        self,
        peripheral_resolver,
        hook_installer,
        hook_remover,
        boot_index_provider,
        reset_kind_provider,
    ):
        self._resolve_peripheral = peripheral_resolver
        self._install_hook = hook_installer
        self._remove_hook = hook_remover
        self._boot_index = boot_index_provider
        self._reset_kind = reset_kind_provider
        self._queued = []
        self._events = []
        self._hooks = {}
        self._hook_callbacks = {}
        self._once_keys = set()
        self._next_id = 1

    @property
    def boot_index(self):
        return int(self._boot_index())

    @property
    def previous_reset_kind(self):
        return str(self._reset_kind() or "power_on")

    def once(self, key, callback):
        """Run setup code once for the current emulated machine."""
        normalized = str(key).strip()
        if not normalized:
            raise StimulusError("once key must not be empty")
        if normalized in self._once_keys:
            return None
        result = callback()
        self._once_keys.add(normalized)
        return result

    def queue_frame(
        self,
        peripheral,
        frame,
        boot_index=None,
        idle_symbol=None,
        quiet_gap=1,
        response_predicate=None,
        line_idle=None,
        label=None,
    ):
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        if target_boot < 0:
            raise StimulusError("boot_index must be non-negative")
        gap = int(quiet_gap)
        if gap < 0:
            raise StimulusError("quiet_gap must be non-negative")
        symbol = str(idle_symbol or "").strip() or None
        if response_predicate is not None and not callable(response_predicate):
            raise StimulusError("response_predicate must be callable")
        if line_idle is not None and not callable(line_idle):
            raise StimulusError("line_idle must be callable")
        frame_id = self._next_id
        self._next_id += 1
        item = {
            "id": frame_id,
            "peripheral": peripheral,
            "frame": _frame_bytes(frame),
            "boot_index": target_boot,
            "idle_symbol": symbol,
            "quiet_gap": gap,
            "quiet_ticks": 0,
            "response_predicate": response_predicate,
            "line_idle": line_idle,
            "label": str(label) if label is not None else None,
            "delivered": False,
            "response_matched": False,
        }
        self._queued.append(item)
        if symbol:
            self._ensure_idle_hook(symbol)
        elif target_boot == self.boot_index:
            self._deliver(item)
        return frame_id

    def queue_frames(self, peripheral, frames, **options):
        return [self.queue_frame(peripheral, frame, **options) for frame in frames]

    def _ensure_idle_hook(self, symbol):
        if symbol in self._hooks:
            return

        def on_idle(*_args, **_kwargs):
            self.pump(symbol)

        self._hook_callbacks[symbol] = on_idle
        self._hooks[symbol] = self._install_hook(symbol, on_idle)

    def pump(self, idle_symbol=None):
        """Advance quiet ticks and deliver at most one eligible frame."""
        current_boot = self.boot_index
        for item in self._queued:
            if item["delivered"] or item["boot_index"] != current_boot:
                continue
            if item["idle_symbol"] != idle_symbol:
                continue
            line_idle = item.get("line_idle")
            if line_idle is not None and not bool(line_idle()):
                item["quiet_ticks"] = 0
                continue
            item["quiet_ticks"] += 1
            if item["quiet_ticks"] < item["quiet_gap"]:
                continue
            self._deliver(item)
            return int(item["id"])
        return None

    def _deliver(self, item):
        peripheral = self._resolve_peripheral(item["peripheral"])
        frame = item["frame"]
        if peripheral is None:
            raise StimulusError("stimulus peripheral was not found")
        if callable(peripheral):
            peripheral(frame)
        else:
            writer = next(
                (
                    getattr(peripheral, method)
                    for method in ("WriteChar", "ReceiveByte", "InjectByte")
                    if hasattr(peripheral, method)
                ),
                None,
            )
            if writer is None:
                raise StimulusError(
                    "stimulus peripheral must be callable or expose WriteChar, "
                    "ReceiveByte, or InjectByte"
                )
            for value in bytearray(frame):
                writer(value)
        item["delivered"] = True
        self._events.append(
            {
                "id": int(item["id"]),
                "label": item.get("label"),
                "status": "delivered",
                "boot_index": int(item["boot_index"]),
                "previous_reset_kind": self.previous_reset_kind,
                "idle_symbol": item.get("idle_symbol"),
                "quiet_gap": int(item["quiet_gap"]),
                "frame_hex": "".join(
                    "{:02x}".format(value) for value in bytearray(frame)
                ),
            }
        )

    def observe_response(self, response):
        """Record every delivered frame whose caller predicate accepts a response."""
        matched = []
        for item in self._queued:
            predicate = item.get("response_predicate")
            if not item["delivered"] or item["response_matched"] or predicate is None:
                continue
            if bool(predicate(response)):
                item["response_matched"] = True
                frame_id = int(item["id"])
                matched.append(frame_id)
                self._events.append(
                    {
                        "id": frame_id,
                        "label": item.get("label"),
                        "status": "response_matched",
                        "boot_index": self.boot_index,
                        "response": str(response),
                    }
                )
        return matched

    def before_machine_reset(self):
        for token in list(self._hooks.values()):
            self._remove_hook(token)
        self._hooks.clear()
        for item in self._queued:
            if not item["delivered"]:
                item["quiet_ticks"] = 0

    def after_machine_reset(self):
        while self.pump(None) is not None:
            pass
        pending_symbols = {
            str(item["idle_symbol"])
            for item in self._queued
            if not item["delivered"] and item.get("idle_symbol")
        }
        for symbol in sorted(pending_symbols):
            self._ensure_idle_hook(symbol)

    def report(self, boot_index=None):
        events = self._events
        if boot_index is not None:
            events = [event for event in events if event.get("boot_index") == int(boot_index)]
        return [dict(event) for event in events]
