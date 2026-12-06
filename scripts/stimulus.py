"""Boot-indexed host stimulus delivery for Renode setup and hook scripts."""

import time as _time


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
        symbol_value_reader=None,
        default_tick_counter=None,
        default_scheduler_gate=None,
        reset_generation_provider=None,
    ):
        self._resolve_peripheral = peripheral_resolver
        self._install_hook = hook_installer
        self._remove_hook = hook_remover
        self._boot_index = boot_index_provider
        self._reset_kind = reset_kind_provider
        self._read_symbol_value = symbol_value_reader
        self._default_tick_counter = default_tick_counter
        self._default_scheduler_gate = default_scheduler_gate
        self._reset_generation = reset_generation_provider
        self._queued = []
        self._events = []
        self._hooks = {}
        self._hook_callbacks = {}
        self._once_keys = set()
        self._boot_callbacks = []
        self._reset_callbacks = []
        self._notified_boots = set()
        self._next_id = 1
        self._observed_boot_index = None
        self._observed_reset_kind = None
        self._reset_pending = False
        self._reset_completion_observed = False
        self._pending_reset_generation = None
        self._pending_reset_kind = None
        self._delivery_hold_depth = 0
        self._reported_event_count = 0
        self._wall_time_s = 0.0
        self._timing_depth = 0
        self._timing_started = 0.0
        self._completion_observer = None
        self._queue_observer = None
        self._last_completion_marker = None

    def set_completion_observer(self, callback):
        """Register an internal observer invoked when a boot's stimulus completes."""
        if callback is not None and not callable(callback):
            raise StimulusError("completion observer must be callable or None")
        previous = self._completion_observer
        self._completion_observer = callback
        return previous

    def set_queue_observer(self, callback):
        """Register an internal observer invoked whenever a new frame is queued."""
        if callback is not None and not callable(callback):
            raise StimulusError("queue observer must be callable or None")
        previous = self._queue_observer
        self._queue_observer = callback
        return previous

    def has_items_for_boot(self, boot_index=None):
        """Return whether any frame was queued for ``boot_index`` (default current)."""
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        return any(item.get("boot_index") == target_boot for item in self._queued)

    def pending_count(self, boot_index=None):
        """Return count of undelivered or response-awaiting frames for ``boot_index``."""
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        return sum(
            1
            for item in self._queued
            if item.get("boot_index") == target_boot
            and not self._item_complete(item)
        )

    def has_pending(self, boot_index=None):
        """Return whether ``boot_index`` still has incomplete stimulus frames."""
        return self.pending_count(boot_index) > 0

    def is_complete_for_boot(self, boot_index=None):
        """Return True once all frames queued for ``boot_index`` have completed."""
        if self._delivery_hold_depth or self._reset_pending:
            return False
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        return self.has_items_for_boot(target_boot) and self.pending_count(target_boot) == 0

    def event_count(self, boot_index=None):
        """Return total recorded stimulus events (optionally filtered by boot)."""
        if boot_index is None:
            return len(self._events)
        target_boot = int(boot_index)
        return sum(1 for event in self._events if event.get("boot_index") == target_boot)

    def _maybe_notify_boot_complete(self, boot_index, trigger_event=None):
        observer = self._completion_observer
        if observer is None or not callable(observer):
            return
        if not self.is_complete_for_boot(boot_index):
            return
        marker = (int(boot_index), len(self._events))
        if marker == self._last_completion_marker:
            return
        self._last_completion_marker = marker
        event_copy = dict(trigger_event) if isinstance(trigger_event, dict) else None
        observer(int(boot_index), event_copy)

    @property
    def wall_time_s(self):
        """Total host wall-clock seconds spent inside StimulusAPI operations."""
        return float(self._wall_time_s)

    def _enter_timing(self):
        if self._timing_depth == 0:
            self._timing_started = _time.time()
        self._timing_depth += 1

    def _exit_timing(self):
        if self._timing_depth <= 0:
            return
        self._timing_depth -= 1
        if self._timing_depth == 0:
            delta = _time.time() - self._timing_started
            if delta > 0.0:
                self._wall_time_s += delta

    @property
    def boot_index(self):
        provided = int(self._boot_index())
        if self._observed_boot_index is None or provided > self._observed_boot_index:
            self._observed_boot_index = provided
            self._observed_reset_kind = str(self._reset_kind() or "power_on")
        return max(provided, int(self._observed_boot_index))

    @property
    def previous_reset_kind(self):
        self.boot_index
        if self._observed_reset_kind is not None:
            return str(self._observed_reset_kind)
        return str(self._reset_kind() or "power_on")

    @property
    def reset_pending(self):
        """Whether a firmware-requested reset has not reached its next boot."""
        return bool(self._reset_pending)

    def hold_delivery(self):
        """Prevent every pump path from completing a reset or delivering data."""
        self._delivery_hold_depth += 1
        self.before_machine_reset()

    def release_delivery(self):
        """Release one hold and finish any reset whose boot entry was seen."""
        if self._delivery_hold_depth <= 0:
            raise StimulusError("stimulus delivery is not held")
        self._delivery_hold_depth -= 1
        if not self._delivery_hold_depth and self._reset_completion_observed:
            self.after_machine_reset()
        else:
            self._refresh_idle_hooks()

    def once(self, key, callback):
        """Run setup once for the current independent emulated boot tree.

        This is machine-life scope, not whole-fault-point scope: the runtime
        clears keys before a new update phase, cut recovery, or state-search
        boot starts its own independent machine life.
        """
        normalized = str(key).strip()
        if not normalized:
            raise StimulusError("once key must not be empty")
        if normalized in self._once_keys:
            return None
        result = callback()
        self._once_keys.add(normalized)
        return result

    def on_boot(self, callback):
        """Run ``callback`` once after each physical boot has completed.

        The callback receives ``(boot_index, previous_reset_kind)``.  Boot
        indexes already observed by this API are not emitted again when a
        machine snapshot is restored.
        """
        if not callable(callback):
            raise StimulusError("on_boot callback must be callable")
        self._boot_callbacks.append(callback)
        if not self._reset_pending and not self._delivery_hold_depth:
            self._notify_boot()
        return callback

    def on_reset(self, callback):
        """Run ``callback`` once when each physical reset begins.

        The callback receives the retiring ``(boot_index, reset_kind)``. It
        runs before the next boot can deliver frames or invoke ``on_boot``.
        Snapshot restoration does not begin a reset and therefore does not
        invoke these callbacks.
        """
        if not callable(callback):
            raise StimulusError("on_reset callback must be callable")
        self._reset_callbacks.append(callback)
        return callback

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
        tick_counter=None,
        not_before_tick=None,
        scheduler_gate=None,
        scheduler_running_value=None,
        require_previous_reset_kind=None,
        handoff=None,
    ):
        self._enter_timing()
        try:
            return self._queue_frame_impl(
                peripheral,
                frame,
                boot_index=boot_index,
                idle_symbol=idle_symbol,
                quiet_gap=quiet_gap,
                response_predicate=response_predicate,
                line_idle=line_idle,
                label=label,
                tick_counter=tick_counter,
                not_before_tick=not_before_tick,
                scheduler_gate=scheduler_gate,
                scheduler_running_value=scheduler_running_value,
                require_previous_reset_kind=require_previous_reset_kind,
                handoff=handoff,
            )
        finally:
            self._exit_timing()

    def _queue_frame_impl(
        self,
        peripheral,
        frame,
        boot_index=None,
        idle_symbol=None,
        quiet_gap=1,
        response_predicate=None,
        line_idle=None,
        label=None,
        tick_counter=None,
        not_before_tick=None,
        scheduler_gate=None,
        scheduler_running_value=None,
        require_previous_reset_kind=None,
        handoff=None,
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
        required_reset = (
            str(require_previous_reset_kind or "").strip() or None
        )
        normalized_handoff = str(handoff or "").strip().lower() or None
        if normalized_handoff not in (None, "response"):
            raise StimulusError("handoff must be 'response' when set")
        counter = (
            self._default_tick_counter
            if symbol and tick_counter is None
            else tick_counter
        )
        gate = (
            self._default_scheduler_gate
            if symbol and scheduler_gate is None
            else scheduler_gate
        )
        if (counter is not None or gate is not None or not_before_tick is not None) and not symbol:
            raise StimulusError(
                "tick and scheduler pacing require an idle_symbol"
            )
        if not_before_tick is not None:
            not_before_tick = int(not_before_tick)
            if counter is None:
                raise StimulusError("not_before_tick requires a tick_counter")
        frame_id = self._next_id
        self._next_id += 1
        item = {
            "id": frame_id,
            "peripheral": peripheral,
            "frame": frame,
            "boot_index": target_boot,
            "idle_symbol": symbol,
            "quiet_gap": gap,
            "quiet_ticks": 0,
            "tick_counter": counter,
            "last_tick": None,
            "not_before_tick": not_before_tick,
            "scheduler_gate": gate,
            "scheduler_running_value": scheduler_running_value,
            "response_predicate": response_predicate,
            "line_idle": line_idle,
            "label": str(label) if label is not None else None,
            "delivered": False,
            "response_matched": False,
            "response_rejected": False,
            "require_previous_reset_kind": required_reset,
            "handoff": normalized_handoff,
        }
        self._queued.append(item)
        queue_observer = self._queue_observer
        if queue_observer is not None and callable(queue_observer):
            queue_observer(int(target_boot), int(frame_id))
        if not symbol and target_boot == self.boot_index:
            self.pump(None)
        self._refresh_idle_hooks()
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

    def _read_value(self, value):
        if callable(value):
            return value()
        if self._read_symbol_value is None:
            raise StimulusError(
                "symbol pacing requires a symbol_value_reader"
            )
        return self._read_symbol_value(value)

    @staticmethod
    def _item_complete(item):
        if item.get("cancelled"):
            return True
        if not item.get("delivered"):
            return False
        predicate = item.get("response_predicate")
        return (
            predicate is None
            or bool(item.get("response_matched"))
            or bool(item.get("response_rejected"))
        )

    def _cancel_item(self, item, reason):
        if item.get("delivered") or item.get("cancelled"):
            return False
        item["cancelled"] = True
        self._events.append(
            {
                "id": int(item["id"]),
                "label": item.get("label"),
                "status": "cancelled",
                "boot_index": int(item["boot_index"]),
                "idle_symbol": item.get("idle_symbol"),
                "reason": str(reason or "cancelled"),
            }
        )
        return True

    def cancel_pending(self, boot_index=None, reason="cancelled by script"):
        """Cancel undelivered frames without clearing boot-tree history."""
        selected_boot = None if boot_index is None else int(boot_index)
        cancelled = []
        affected_boots = set()
        for item in self._queued:
            if selected_boot is not None and item.get("boot_index") != selected_boot:
                continue
            if self._cancel_item(item, reason):
                cancelled.append(int(item["id"]))
                affected_boots.add(int(item["boot_index"]))
        self._refresh_idle_hooks()
        last_event = self._events[-1] if self._events else None
        for b_idx in sorted(affected_boots):
            self._maybe_notify_boot_complete(b_idx, last_event)
        return cancelled

    def _notify_boot(self):
        boot_index = self.boot_index
        if boot_index in self._notified_boots:
            return
        reset_kind = self.previous_reset_kind
        # Mark first so a callback that queues an immediate frame cannot
        # recursively notify the same boot.
        self._notified_boots.add(boot_index)
        for callback in list(self._boot_callbacks):
            callback(boot_index, reset_kind)

    def _cancel_reset_kind_mismatches(self, boot_index):
        actual = self.previous_reset_kind
        for item in self._queued:
            required = item.get("require_previous_reset_kind")
            if (
                item.get("boot_index") == boot_index
                and required is not None
                and required != actual
            ):
                self._cancel_item(
                    item,
                    "previous reset kind mismatch: required {}, observed {}".format(
                        required, actual
                    ),
                )

    def _first_pending_item(self, current_boot, idle_symbol):
        for item in self._queued:
            if item.get("boot_index") != current_boot:
                continue
            if item.get("idle_symbol") != idle_symbol:
                continue
            if not self._item_complete(item):
                return item
        return None

    def _reset_next_frame_tracking(self, item):
        seen = False
        for candidate in self._queued:
            if candidate is item:
                seen = True
                continue
            if not seen:
                continue
            if candidate.get("boot_index") != item.get("boot_index"):
                continue
            if candidate.get("idle_symbol") != item.get("idle_symbol"):
                continue
            if self._item_complete(candidate):
                continue
            candidate["quiet_ticks"] = 0
            candidate["last_tick"] = None
            return

    def _refresh_idle_hooks(self):
        if self._reset_pending or self._delivery_hold_depth:
            for token in list(self._hooks.values()):
                self._remove_hook(token)
            self._hooks.clear()
            self._hook_callbacks.clear()
            return
        current_boot = self.boot_index
        symbols = set(
            str(item["idle_symbol"])
            for item in self._queued
            if item.get("boot_index") == current_boot and item.get("idle_symbol")
        )
        required = set()
        for symbol in symbols:
            item = self._first_pending_item(current_boot, symbol)
            # Response observation is driven by the peripheral callback.  An
            # idle hook is useful only while the head frame still needs to be
            # delivered; later frames remain FIFO-blocked until its response.
            if item is not None and not item.get("delivered"):
                required.add(symbol)
        for symbol in list(self._hooks):
            if symbol not in required:
                self._remove_hook(self._hooks.pop(symbol))
                self._hook_callbacks.pop(symbol, None)
        for symbol in sorted(required):
            self._ensure_idle_hook(symbol)

    def _reset_generation_value(self):
        if self._reset_generation is None:
            return None
        try:
            value = self._reset_generation()
        except Exception:
            return None
        return None if value is None else int(value)

    def _complete_pending_reset(self, force=False):
        if not self._reset_pending:
            return True
        current = self._reset_generation_value()
        if not force and current is None:
            return False
        if (
            not force
            and current is not None
            and self._pending_reset_generation is not None
            and current <= self._pending_reset_generation
        ):
            return False
        self._reset_pending = False
        self._pending_reset_generation = None
        completed_kind = self._pending_reset_kind
        if completed_kind is None:
            completed_kind = self._reset_kind() or "warm"
        self._observed_reset_kind = str(completed_kind)
        self._pending_reset_kind = None
        return True

    def pump(self, idle_symbol=None):
        """Advance quiet ticks and deliver at most one eligible frame."""
        self._enter_timing()
        try:
            return self._pump_impl(idle_symbol=idle_symbol)
        finally:
            self._exit_timing()

    def _pump_impl(self, idle_symbol=None):
        if self._delivery_hold_depth:
            return None
        if not self._complete_pending_reset():
            return None
        current_boot = self.boot_index
        self._notify_boot()
        self._cancel_reset_kind_mismatches(current_boot)
        item = self._first_pending_item(current_boot, idle_symbol)
        if item is None:
            self._refresh_idle_hooks()
            return None
        if item.get("delivered"):
            self._reset_next_frame_tracking(item)
            self._refresh_idle_hooks()
            return None
        if idle_symbol is None:
            self._deliver(item)
            self._reset_next_frame_tracking(item)
            self._refresh_idle_hooks()
            if self._item_complete(item):
                last_event = self._events[-1] if self._events else None
                self._maybe_notify_boot_complete(current_boot, last_event)
            return int(item["id"])
        scheduler_gate = item.get("scheduler_gate")
        if scheduler_gate is not None:
            scheduler_value = self._read_value(scheduler_gate)
            running_value = item.get("scheduler_running_value")
            scheduler_running = (
                bool(scheduler_value)
                if running_value is None
                else scheduler_value == running_value
            )
            if not scheduler_running:
                item["quiet_ticks"] = 0
                item["last_tick"] = None
                self._refresh_idle_hooks()
                return None
        line_idle = item.get("line_idle")
        if line_idle is not None and not bool(line_idle()):
            item["quiet_ticks"] = 0
            item["last_tick"] = None
            self._refresh_idle_hooks()
            return None
        counter = item.get("tick_counter")
        if counter is None:
            item["quiet_ticks"] += 1
        else:
            current_tick = int(self._read_value(counter))
            previous_tick = item.get("last_tick")
            item["last_tick"] = current_tick
            if previous_tick is None:
                if item["quiet_gap"] == 0:
                    item["quiet_ticks"] = 0
                else:
                    self._refresh_idle_hooks()
                    return None
            elif current_tick < int(previous_tick):
                item["quiet_ticks"] = 0
                self._refresh_idle_hooks()
                return None
            else:
                item["quiet_ticks"] += current_tick - int(previous_tick)
            not_before = item.get("not_before_tick")
            if not_before is not None and current_tick < int(not_before):
                # Earliest-delivery and quiet-line pacing are independent.
                # Preserve idle time accumulated before the deadline.
                self._refresh_idle_hooks()
                return None
        if item["quiet_ticks"] < item["quiet_gap"]:
            self._refresh_idle_hooks()
            return None
        self._deliver(item)
        self._reset_next_frame_tracking(item)
        self._refresh_idle_hooks()
        if self._item_complete(item):
            last_event = self._events[-1] if self._events else None
            self._maybe_notify_boot_complete(current_boot, last_event)
        return int(item["id"])

    def _deliver(self, item, handoff=None):
        peripheral = self._resolve_peripheral(item["peripheral"])
        source = item["frame"]
        frame = _frame_bytes(source() if callable(source) else source)
        if peripheral is None:
            raise StimulusError("stimulus peripheral was not found")
        writer = None
        if not callable(peripheral):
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
        event = {
            "id": int(item["id"]),
            "label": item.get("label"),
            "status": "delivered",
            "boot_index": int(item["boot_index"]),
            "previous_reset_kind": self.previous_reset_kind,
            "idle_symbol": item.get("idle_symbol"),
            "quiet_gap": int(item["quiet_gap"]),
            "tick_counter": (
                str(item.get("tick_counter"))
                if item.get("tick_counter") is not None
                else None
            ),
            "delivered_at_tick": item.get("last_tick"),
            "frame_hex": "".join(
                "{:02x}".format(value) for value in bytearray(frame)
            ),
        }
        if handoff is not None:
            event["handoff"] = str(handoff)
        item["delivered"] = True
        event_index = len(self._events)
        self._events.append(event)
        try:
            if callable(peripheral):
                peripheral(frame)
            else:
                for value in bytearray(frame):
                    writer(value)
        except Exception:
            item["delivered"] = False
            del self._events[event_index:]
            raise

    def _response_handoff(self, completed_item):
        """Deliver the next eligible response-handoff frame in this FIFO."""
        item = self._first_pending_item(
            int(completed_item["boot_index"]), completed_item.get("idle_symbol")
        )
        if (
            item is None
            or item.get("delivered")
            or item.get("handoff") != "response"
        ):
            return None
        scheduler_gate = item.get("scheduler_gate")
        if scheduler_gate is not None:
            scheduler_value = self._read_value(scheduler_gate)
            running_value = item.get("scheduler_running_value")
            scheduler_running = (
                bool(scheduler_value)
                if running_value is None
                else scheduler_value == running_value
            )
            if not scheduler_running:
                return None
        not_before = item.get("not_before_tick")
        if not_before is not None:
            current_tick = int(self._read_value(item.get("tick_counter")))
            if current_tick < int(not_before):
                return None
            item["last_tick"] = current_tick
        self._deliver(item, handoff="response")
        self._reset_next_frame_tracking(item)
        return int(item["id"])

    def observe_response(self, response):
        """Record every delivered frame whose caller predicate accepts a response."""
        self._enter_timing()
        try:
            return self._observe_response_impl(response)
        finally:
            self._exit_timing()

    def _observe_response_impl(self, response):
        matched = []
        completed = []
        current_boot = self.boot_index
        for item in self._queued:
            predicate = item.get("response_predicate")
            if (
                item.get("boot_index") != current_boot
                or not item["delivered"]
                or item["response_matched"]
                or predicate is None
            ):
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
                        "boot_index": current_boot,
                        "response": str(response),
                    }
                )
                completed.append(item)
            else:
                item["response_rejected"] = True
                frame_id = int(item["id"])
                self._events.append(
                    {
                        "id": frame_id,
                        "label": item.get("label"),
                        "status": "response_rejected",
                        "boot_index": current_boot,
                        "response": str(response),
                    }
                )
                for candidate in self._queued:
                    if (
                        candidate.get("boot_index") == current_boot
                        and candidate.get("idle_symbol") == item.get("idle_symbol")
                    ):
                        self._cancel_item(candidate, "response rejected")
        for item in completed:
            self._response_handoff(item)
        while self.pump(None) is not None:
            pass
        self._refresh_idle_hooks()
        last_event = self._events[-1] if self._events else None
        self._maybe_notify_boot_complete(current_boot, last_event)
        return matched

    def before_machine_reset(self):
        for token in list(self._hooks.values()):
            self._remove_hook(token)
        self._hooks.clear()
        self._hook_callbacks.clear()
        for item in self._queued:
            if not item["delivered"]:
                item["quiet_ticks"] = 0
                item["last_tick"] = None

    def after_machine_reset(self):
        self._enter_timing()
        try:
            if self._delivery_hold_depth:
                self._reset_completion_observed = True
                return False
            reset_was_pending = self._reset_pending
            self._complete_pending_reset(force=True)
            if not reset_was_pending and self._observed_reset_kind is None:
                self._observed_reset_kind = str(self._reset_kind() or "warm")
            while self.pump(None) is not None:
                pass
            self._refresh_idle_hooks()
            self._reset_completion_observed = False
            return True
        finally:
            self._exit_timing()

    def begin_machine_reset(self, reset_kind=None):
        """Hold newly queued frames until the pending machine reset completes."""
        self._enter_timing()
        try:
            current = self.boot_index
            kind = str(reset_kind or "warm")
            if not self._reset_pending:
                for callback in list(self._reset_callbacks):
                    callback(current, kind)
                self._reset_completion_observed = False
            self.before_machine_reset()
            # Preserve the historical late provider lookup for callers that do
            # not know the reset kind until the machine-reset event completes.
            self._pending_reset_kind = (
                str(reset_kind) if reset_kind is not None else None
            )
            if not self._reset_pending:
                self._observed_boot_index = current + 1
            self._pending_reset_generation = self._reset_generation_value()
            self._reset_pending = True
        finally:
            self._exit_timing()

    def observe_reset(self, reset_kind="firmware_requested"):
        """Advance the boot index when firmware resets inside an active run."""
        self.begin_machine_reset(str(reset_kind or "warm"))
        self._observed_reset_kind = self._pending_reset_kind
        # Hook installation waits for after_machine_reset so cached tokens can
        # never refer to the outgoing CPU or a machine replaced by a snapshot.
        self._refresh_idle_hooks()
        return int(self._observed_boot_index)

    def clear(self):
        """Drop all boot-tree-local frames, events, hooks, and once keys."""
        self.before_machine_reset()
        self._queued = []
        self._events = []
        self._hook_callbacks = {}
        self._once_keys = set()
        self._boot_callbacks = []
        self._reset_callbacks = []
        self._notified_boots = set()
        self._next_id = 1
        self._observed_boot_index = None
        self._observed_reset_kind = None
        self._reset_pending = False
        self._reset_completion_observed = False
        self._pending_reset_generation = None
        self._pending_reset_kind = None
        self._delivery_hold_depth = 0
        self._reported_event_count = 0
        self._wall_time_s = 0.0
        self._timing_depth = 0
        self._timing_started = 0.0
        self._last_completion_marker = None

    def report(self, boot_index=None):
        events = self._events
        if boot_index is not None:
            events = [event for event in events if event.get("boot_index") == int(boot_index)]
        return [dict(event) for event in events]

    def drain_report(self):
        """Return events since the prior logical-cycle report with event bounds."""
        start = self._reported_event_count
        end = len(self._events)
        self._reported_event_count = end
        return [dict(event) for event in self._events[start:end]], start, end

    def snapshot_state(self):
        """Return a shallow checkpoint of boot-tree stimulus state for safe rollback."""
        return {
            "queued": [dict(item) for item in self._queued],
            "events": [dict(event) for event in self._events],
            "once_keys": set(self._once_keys),
            "boot_callbacks": list(self._boot_callbacks),
            "reset_callbacks": list(self._reset_callbacks),
            "notified_boots": set(self._notified_boots),
            "next_id": int(self._next_id),
            "observed_boot_index": self._observed_boot_index,
            "observed_reset_kind": self._observed_reset_kind,
            "reset_pending": bool(self._reset_pending),
            "reset_completion_observed": bool(self._reset_completion_observed),
            "pending_reset_generation": self._pending_reset_generation,
            "pending_reset_kind": self._pending_reset_kind,
            "delivery_hold_depth": int(self._delivery_hold_depth),
            "reported_event_count": int(self._reported_event_count),
            "last_completion_marker": self._last_completion_marker,
        }

    def restore_state(self, saved):
        """Restore a checkpoint created by :meth:`snapshot_state`."""
        self.before_machine_reset()
        self._queued = [dict(item) for item in saved.get("queued", ())]
        self._events = [dict(event) for event in saved.get("events", ())]
        self._once_keys = set(saved.get("once_keys", ()))
        self._boot_callbacks = list(saved.get("boot_callbacks", ()))
        self._reset_callbacks = list(saved.get("reset_callbacks", ()))
        self._notified_boots = set(saved.get("notified_boots", ()))
        self._next_id = int(saved.get("next_id", 1))
        self._observed_boot_index = saved.get("observed_boot_index")
        self._observed_reset_kind = saved.get("observed_reset_kind")
        self._reset_pending = bool(saved.get("reset_pending", False))
        self._reset_completion_observed = bool(
            saved.get("reset_completion_observed", False)
        )
        self._pending_reset_generation = saved.get("pending_reset_generation")
        self._pending_reset_kind = saved.get("pending_reset_kind")
        self._delivery_hold_depth = int(saved.get("delivery_hold_depth", 0))
        self._reported_event_count = int(saved.get("reported_event_count", 0))
        self._last_completion_marker = saved.get("last_completion_marker")
