"""Boot-indexed host stimulus delivery for Renode setup and hook scripts."""

import time as _time


class StimulusError(RuntimeError):
    """Raised when a queued stimulus cannot be configured or delivered."""


class StimulusExchangeFailure(StimulusError):
    """Raised by a callable frame producer to fail the active stimulus exchange."""


class CallbackHandle(object):
    """Handle for an ``on_boot`` or ``on_reset`` callback registration."""

    def __init__(self, stimulus_api, kind, token, key=None):
        self._stimulus = stimulus_api
        self._kind = kind
        self._token = int(token)
        self._key = key

    @property
    def key(self):
        return self._key

    def remove(self):
        """Unregister this callback if it is still registered."""
        return self._stimulus._remove_callback(self._kind, self._token)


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


def _as_net_byte(value):
    b = int(value) & 0xFF
    try:
        from System import Byte as _NetByte
        return _NetByte(b)
    except Exception:
        return b


def _make_char_received_delegate(callback):
    try:
        from System import Action as _NetAction, Byte as _NetByte
        return _NetAction[_NetByte](callback)
    except Exception:
        return callback


def _write_uart_byte(target, byte_val, paced=True):
    net_byte = _as_net_byte(byte_val)
    raw_byte = int(byte_val) & 0xFF
    methods = (
        ("PacedReceive", "WriteChar", "ReceiveByte", "InjectByte")
        if paced
        else ("WriteChar", "ReceiveByte", "InjectByte")
    )
    for method_name in methods:
        writer = getattr(target, method_name, None)
        if writer is None:
            continue
        try:
            writer(net_byte)
            return
        except TypeError:
            writer(raw_byte)
            return
    raise StimulusError(
        "UART peripheral must be callable or expose PacedReceive, "
        "WriteChar, ReceiveByte, or InjectByte"
    )


def _normalize_response_matcher(matcher):
    if matcher is None:
        return None
    if callable(matcher):
        return matcher
    if isinstance(matcher, (bytes, bytearray)):
        expected_bytes = bytes(matcher)

        def _match_bytes(response):
            if isinstance(response, (bytes, bytearray)):
                return bytes(response) == expected_bytes
            if isinstance(response, str):
                return response.encode("utf-8") == expected_bytes
            return False

        return _match_bytes
    if isinstance(matcher, str):
        expected_text = matcher

        def _match_text(response):
            if isinstance(response, str):
                return response == expected_text
            if isinstance(response, (bytes, bytearray)):
                try:
                    return bytes(response).decode("utf-8") == expected_text
                except Exception:
                    return False
            return str(response) == expected_text

        return _match_text
    raise StimulusError(
        "match_response must be callable, bytes, str, sequence of matchers, or None"
    )


class UartSession:
    """Managed bidirectional UART session owned by :class:`StimulusAPI`.

    Owns ``CharReceived`` delegate registration, generation-guarded delivery,
    RX buffer clearing across resets, and automatic re-attachment after
    machine resets or ``snapshot_start`` restores.

    ``skip_echo`` is the session default for exchanges queued on it: when
    true, the first response line that repeats a frame just sent is dropped
    as the device's echo instead of being offered to that frame's matcher.
    """

    def __init__(
        self,
        stimulus_api,
        peripheral_spec,
        rx_parser=None,
        paced=True,
        name=None,
        delimiter=b"\n",
        on_response=None,
        skip_echo=False,
    ):
        self._stimulus = stimulus_api
        self._peripheral_spec = peripheral_spec
        if isinstance(peripheral_spec, str):
            self._peripheral_name = peripheral_spec.strip()
        else:
            self._peripheral_name = (
                str(getattr(peripheral_spec, "Name", "") or "").strip() or None
            )
        self._name = str(name or self._peripheral_name or "uart")
        self._rx_parser = rx_parser
        self._delimiter = (
            _frame_bytes(delimiter) if delimiter is not None else None
        )
        self._paced = bool(paced)
        if on_response is not None and not callable(on_response):
            raise StimulusError("on_response must be callable or None")
        self._on_response = on_response
        self._skip_echo = bool(skip_echo)
        self._attached_target = None
        self._delegate = None
        self._generation = 0
        self._attach_count = 0
        self._rx_buf = bytearray()
        self._responses = []
        self._rx_bytes_received = 0
        self._rx_errors = []

    @property
    def name(self):
        return self._name

    @property
    def is_attached(self):
        return self._attached_target is not None and self._delegate is not None

    @property
    def attach_count(self):
        return int(self._attach_count)

    @property
    def generation(self):
        return int(self._generation)

    @property
    def rx_buffer(self):
        return bytes(self._rx_buf)

    @property
    def responses(self):
        return list(self._responses)

    def configure(
        self,
        rx_parser=None,
        paced=None,
        delimiter=None,
        on_response=None,
        update_delimiter=False,
        skip_echo=None,
    ):
        if skip_echo is not None:
            self._skip_echo = bool(skip_echo)
        if rx_parser is not None:
            self._rx_parser = rx_parser
        if paced is not None:
            self._paced = bool(paced)
        if update_delimiter:
            self._delimiter = (
                _frame_bytes(delimiter) if delimiter is not None else None
            )
        if on_response is not None:
            if not callable(on_response):
                raise StimulusError("on_response must be callable or None")
            self._on_response = on_response

    def _resolve_target(self, prefer_fresh=False):
        if isinstance(self._peripheral_spec, str):
            return self._stimulus._resolve_peripheral(self._peripheral_spec)
        if prefer_fresh and self._peripheral_name:
            try:
                resolved = self._stimulus._resolve_peripheral(self._peripheral_name)
                if resolved is not None:
                    return resolved
            except Exception:
                pass
        return self._stimulus._resolve_peripheral(self._peripheral_spec)

    def reset_rx(self):
        self._rx_buf = bytearray()
        if self._rx_parser is not None and hasattr(self._rx_parser, "reset"):
            try:
                self._rx_parser.reset()
            except Exception:
                pass

    def detach(self):
        self._generation += 1
        target = self._attached_target
        delegate = self._delegate
        self._attached_target = None
        self._delegate = None
        if target is None or delegate is None:
            return False
        try:
            if hasattr(target, "remove_CharReceived"):
                target.remove_CharReceived(delegate)
            elif hasattr(target, "CharReceived"):
                target.CharReceived -= delegate
        except Exception:
            pass
        return True

    def attach(self, prefer_fresh=False):
        target = self._resolve_target(prefer_fresh=prefer_fresh)
        if target is None:
            raise StimulusError(
                "UART peripheral {!r} was not found".format(self._peripheral_spec)
            )
        if self._attached_target is target and self._delegate is not None:
            return False
        if self._attached_target is not None or self._delegate is not None:
            self.detach()
        if not hasattr(target, "CharReceived") and not hasattr(
            target, "add_CharReceived"
        ):
            self._attached_target = target
            self._delegate = None
            return False
        self._generation += 1
        gen = int(self._generation)

        def _handler(byte_val):
            self._on_char_received(gen, byte_val)

        delegate = _make_char_received_delegate(_handler)
        if hasattr(target, "add_CharReceived"):
            target.add_CharReceived(delegate)
        else:
            target.CharReceived += delegate
        self._attached_target = target
        self._delegate = delegate
        self._attach_count += 1
        return True

    def _extract_responses(self, byte_int):
        parser = self._rx_parser
        if parser is not None:
            if hasattr(parser, "feed") and callable(parser.feed):
                out = parser.feed(byte_int)
                if out is None:
                    return []
                if isinstance(out, list):
                    return out
                return [out]
            if callable(parser):
                self._rx_buf.append(byte_int)
                parsed = []
                while True:
                    before_len = len(self._rx_buf)
                    res = parser(self._rx_buf)
                    if res is None:
                        break
                    if len(self._rx_buf) == before_len:
                        # Simple parser returned a response without slicing rx_buf;
                        # consume buffered bytes so it cannot re-parse endlessly.
                        del self._rx_buf[:]
                    parsed.append(res)
                    if not self._rx_buf:
                        break
                return parsed
            raise StimulusError(
                "rx_parser must be callable or expose a feed(byte) method"
            )
        self._rx_buf.append(byte_int)
        if self._delimiter is None:
            out_bytes = bytes(self._rx_buf)
            del self._rx_buf[:]
            return [out_bytes]
        parsed = []
        delim = self._delimiter
        delim_len = len(delim)
        while True:
            idx = self._rx_buf.find(delim)
            if idx < 0:
                break
            chunk = bytes(self._rx_buf[:idx])
            del self._rx_buf[: idx + delim_len]
            parsed.append(chunk)
        return parsed

    def echo_response(self, frame):
        """Return the response this session reports when ``frame`` is echoed back.

        A delimited session reports each line without its delimiter, so the
        echo of a sent frame is that frame without one trailing delimiter.
        """
        raw = _frame_bytes(frame)
        delim = self._delimiter
        if self._rx_parser is None and delim and raw.endswith(delim):
            return raw[: len(raw) - len(delim)]
        return raw

    def _on_char_received(self, gen, byte_val):
        if gen != self._generation:
            return
        if self._stimulus._reset_pending or self._stimulus._delivery_hold_depth:
            return
        byte_int = int(byte_val) & 0xFF
        self._rx_bytes_received += 1
        try:
            responses = self._extract_responses(byte_int)
        except Exception as exc:
            self._rx_errors.append(str(exc))
            return
        for resp in responses:
            self._responses.append(resp)
            if self._on_response is not None:
                self._on_response(resp)
            self._stimulus.observe_response(resp, source=self)

    def is_line_idle(self):
        if not self._paced:
            return True
        target = self._attached_target or self._resolve_target()
        if target is None:
            return True
        if hasattr(target, "PendingRxBytes"):
            try:
                return int(target.PendingRxBytes) == 0
            except Exception:
                return True
        return True

    def write(self, frame):
        raw = _frame_bytes(frame)
        target = self._attached_target or self._resolve_target()
        if target is None:
            raise StimulusError(
                "UART peripheral {!r} was not found".format(self._peripheral_spec)
            )
        if callable(target):
            target(raw)
            return
        for byte_val in bytearray(raw):
            _write_uart_byte(target, byte_val, paced=self._paced)

    def queue_exchange(self, requests, match_response=None, **options):
        return self._stimulus.queue_exchange(
            self,
            requests,
            match_response=match_response,
            **options
        )

    def summary(self):
        return {
            "name": self._name,
            "peripheral": self._peripheral_name or str(self._peripheral_spec),
            "attached": bool(self.is_attached),
            "attach_count": int(self._attach_count),
            "generation": int(self._generation),
            "rx_bytes_buffered": len(self._rx_buf),
            "rx_bytes_received": int(self._rx_bytes_received),
            "responses_received": len(self._responses),
            "rx_errors": list(self._rx_errors),
        }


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
        time_provider=None,
        default_response_timeout_s=None,
        operation_busy_provider=None,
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
        self._time_provider = time_provider
        # Callable returning True while the persistent-memory backend has a
        # program or erase in progress, False when it is idle, and None when
        # the backend exposes no busy state.
        self._operation_busy = operation_busy_provider
        self._operation_hooks = {}
        self._default_response_timeout_s = (
            self._validate_response_timeout(default_response_timeout_s)
            if default_response_timeout_s is not None
            else None
        )
        self._queued = []
        self._events = []
        self._hooks = {}
        self._hook_callbacks = {}
        self._once_keys = set()
        self._boot_callbacks = []
        self._reset_callbacks = []
        self._next_callback_token = 1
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
        self._uart_sessions = {}
        self._exchanges = []
        self._next_exchange_id = 1
        self._last_progress_at_s = {}
        self._boot_failures = []
        self._active_producer_item = None

    ExchangeFailure = StimulusExchangeFailure

    @staticmethod
    def _validate_response_timeout(value):
        if value is None:
            return None
        if isinstance(value, bool):
            raise StimulusError("response_timeout_s must be a positive number")
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            raise StimulusError("response_timeout_s must be a positive number")
        if parsed <= 0.0 or parsed != parsed or parsed == float("inf"):
            raise StimulusError("response_timeout_s must be a positive finite number")
        return parsed

    def _current_time_s(self):
        provider = self._time_provider
        if provider is None or not callable(provider):
            return None
        try:
            val = provider()
            return None if val is None else float(val)
        except Exception:
            return None

    def set_time_provider(self, provider):
        """Register or replace the emulated-time provider (callable returning seconds)."""
        if provider is not None and not callable(provider):
            raise StimulusError("time_provider must be callable or None")
        previous = self._time_provider
        self._time_provider = provider
        return previous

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
            if not self._delivery_hold_depth and not self._reset_pending:
                self._reattach_uart_sessions(prefer_fresh=False, reset_rx=False)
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

    def _callback_list(self, kind):
        if kind == "boot":
            return self._boot_callbacks
        if kind == "reset":
            return self._reset_callbacks
        raise StimulusError("unknown callback kind {!r}".format(kind))

    def _register_callback(self, kind, callback, key=None):
        entries = self._callback_list(kind)
        token = self._next_callback_token
        self._next_callback_token += 1
        record = (token, key, callback)
        if key is not None:
            for idx, existing in enumerate(entries):
                if existing[1] is not None and existing[1] == key:
                    entries[idx] = record
                    return CallbackHandle(self, kind, token, key=key)
        entries.append(record)
        return CallbackHandle(self, kind, token, key=key)

    def _remove_callback(self, kind, token):
        entries = self._callback_list(kind)
        for idx, existing in enumerate(entries):
            if existing[0] == token:
                del entries[idx]
                return True
        return False

    def _normalize_callback_entries(self, raw_entries):
        entries = []
        for entry in raw_entries or ():
            if (
                isinstance(entry, tuple)
                and len(entry) == 3
                and callable(entry[2])
            ):
                entries.append(entry)
                if isinstance(entry[0], int) and entry[0] >= self._next_callback_token:
                    self._next_callback_token = int(entry[0]) + 1
            elif callable(entry):
                token = self._next_callback_token
                self._next_callback_token += 1
                entries.append((token, None, entry))
        return entries

    def on_boot(self, callback, key=None):
        """Run ``callback`` once after each physical boot has completed.

        The callback receives ``(boot_index, previous_reset_kind)``.  Boot
        indexes already observed by this API are not emitted again when a
        machine snapshot is restored.

        When ``key`` is not ``None``, a registration under an existing key
        replaces the previous callback in place while preserving
        first-registration order. Returns a :class:`CallbackHandle` whose
        ``remove()`` unregisters this registration.
        """
        if not callable(callback):
            raise StimulusError("on_boot callback must be callable")
        handle = self._register_callback("boot", callback, key=key)
        if not self._reset_pending and not self._delivery_hold_depth:
            self._notify_boot()
        return handle

    def on_reset(self, callback, key=None):
        """Run ``callback`` once when each physical reset begins.

        The callback receives the retiring ``(boot_index, reset_kind)``. It
        runs before the next boot can deliver frames or invoke ``on_boot``.
        Snapshot restoration does not begin a reset and therefore does not
        invoke these callbacks.

        When ``key`` is not ``None``, a registration under an existing key
        replaces the previous callback in place while preserving
        first-registration order. Returns a :class:`CallbackHandle` whose
        ``remove()`` unregisters this registration.
        """
        if not callable(callback):
            raise StimulusError("on_reset callback must be callable")
        return self._register_callback("reset", callback, key=key)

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
        response_timeout_s=None,
        skip_empty=False,
        owner=None,
        skip_echo=False,
        delivery=None,
        operation_symbol=None,
        after_operations=0,
    ):
        """Queue one frame for ``boot_index`` (default: the current boot).

        ``delivery`` selects what releases the frame once it is next in its
        FIFO (frames sharing a boot and idle symbol):

        - ``"idle"`` (default): the preceding frame has completed, the idle
          hook has run with the line idle, and ``quiet_gap`` has elapsed.
        - ``"back_to_back"``: the preceding frame has been sent. The frame
          follows it at once, without waiting for its response, the idle
          hook, the quiet gap or an idle line.
        - ``"during_operation"``: the preceding frame has been sent and a
          memory operation is observed: the CPU reaches ``operation_symbol``
          (``after_operations`` earlier hits are let pass), or, without a
          symbol, an idle-hook hit finds the memory backend busy.

        The scheduler gate and ``not_before_tick`` apply in every mode.
        """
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
                response_timeout_s=response_timeout_s,
                skip_empty=skip_empty,
                owner=owner,
                skip_echo=skip_echo,
                delivery=delivery,
                operation_symbol=operation_symbol,
                after_operations=after_operations,
            )
        finally:
            self._exit_timing()

    DELIVERY_MODES = ("idle", "back_to_back", "during_operation")

    def _validate_delivery(
        self, delivery, operation_symbol, after_operations, idle_symbol
    ):
        mode = str(delivery or "").strip().lower() or "idle"
        if mode not in self.DELIVERY_MODES:
            raise StimulusError(
                "delivery must be one of {}".format(", ".join(self.DELIVERY_MODES))
            )
        op_symbol = str(operation_symbol or "").strip() or None
        if isinstance(after_operations, bool):
            raise StimulusError("after_operations must be a non-negative integer")
        try:
            skipped = int(after_operations or 0)
        except (TypeError, ValueError):
            raise StimulusError("after_operations must be a non-negative integer")
        if skipped < 0:
            raise StimulusError("after_operations must be a non-negative integer")
        if mode != "during_operation":
            if op_symbol is not None or skipped:
                raise StimulusError(
                    "operation_symbol and after_operations require "
                    "delivery='during_operation'"
                )
            return mode, None, 0
        if op_symbol is None:
            if skipped:
                raise StimulusError("after_operations requires an operation_symbol")
            if not idle_symbol:
                raise StimulusError(
                    "delivery='during_operation' requires an operation_symbol, "
                    "or an idle_symbol whose hook polls the memory busy state"
                )
            busy = self._operation_busy
            if busy is None or not callable(busy) or busy() is None:
                raise StimulusError(
                    "delivery='during_operation' without an operation_symbol "
                    "requires a memory backend that exposes a busy state"
                )
        return mode, op_symbol, skipped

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
        response_timeout_s=None,
        skip_empty=False,
        owner=None,
        skip_echo=False,
        delivery=None,
        operation_symbol=None,
        after_operations=0,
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
        if owner is not None:
            try:
                hash(owner)
            except TypeError:
                raise StimulusError("owner must be hashable")
        validated_timeout = self._validate_response_timeout(response_timeout_s)
        delivery_mode, op_symbol, skipped_operations = self._validate_delivery(
            delivery, operation_symbol, after_operations, symbol
        )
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
            "owner": owner,
            "delivered": False,
            "delivered_at_s": None,
            "response_matched": False,
            "response_rejected": False,
            "response_timed_out": False,
            "response_skipped": False,
            "producer_failed": False,
            "producer_failure_reason": None,
            "cancelled_intentionally": False,
            "response_timeout_s": validated_timeout,
            "timeout_at_s": None,
            "skip_empty": bool(skip_empty),
            "skip_echo": bool(skip_echo),
            # The echo still expected for the sent frame; set at delivery and
            # cleared once one matching response has been dropped.
            "echo_response": None,
            "require_previous_reset_kind": required_reset,
            "handoff": normalized_handoff,
            "delivery": delivery_mode,
            "operation_symbol": op_symbol,
            "after_operations": skipped_operations,
            "operations_seen": 0,
        }
        self._queued.append(item)
        queue_observer = self._queue_observer
        if queue_observer is not None and callable(queue_observer):
            queue_observer(int(target_boot), int(frame_id))
        if not symbol and target_boot == self.boot_index:
            # Until nothing more can go: a producer of this FIFO may have
            # queued frames while its own pump was put off.
            while self.pump(None) is not None:
                pass
        self._refresh_idle_hooks()
        return frame_id

    def queue_frames(self, peripheral, frames, **options):
        return [self.queue_frame(peripheral, frame, **options) for frame in frames]

    def _session_key(self, uart, name=None):
        if isinstance(uart, UartSession):
            return ("session", id(uart))
        if isinstance(uart, str):
            periph_key = ("name", uart.strip())
        else:
            periph_name = str(getattr(uart, "Name", "") or "").strip()
            periph_key = ("name", periph_name) if periph_name else ("obj", id(uart))
        return (periph_key, str(name) if name is not None else "")

    def uart_session(
        self,
        uart,
        rx_parser=None,
        paced=True,
        name=None,
        delimiter=b"\n",
        on_response=None,
        skip_echo=None,
    ):
        """Return a managed :class:`UartSession`, attaching ``CharReceived`` once.

        ``skip_echo`` sets the session default that :meth:`queue_exchange`
        uses when its own ``skip_echo`` is left unset; ``None`` keeps the
        session's current default (off for a new session).
        """
        if isinstance(uart, UartSession):
            uart.configure(
                rx_parser=rx_parser,
                paced=paced,
                on_response=on_response,
                skip_echo=skip_echo,
            )
            uart.attach()
            return uart
        key = self._session_key(uart, name=name)
        existing = self._uart_sessions.get(key)
        if existing is not None:
            existing.configure(
                rx_parser=rx_parser,
                paced=paced,
                delimiter=delimiter,
                on_response=on_response,
                update_delimiter=(delimiter != b"\n"),
                skip_echo=skip_echo,
            )
            existing.attach()
            return existing
        session = UartSession(
            self,
            uart,
            rx_parser=rx_parser,
            paced=paced,
            name=name,
            delimiter=delimiter,
            on_response=on_response,
            skip_echo=bool(skip_echo),
        )
        self._uart_sessions[key] = session
        session.attach()
        return session

    def queue_exchange(
        self,
        uart,
        requests,
        match_response=None,
        rx_parser=None,
        paced=True,
        delimiter=b"\n",
        boot_index=None,
        idle_symbol=None,
        quiet_gap=1,
        handoff="response",
        label=None,
        tick_counter=None,
        not_before_tick=None,
        scheduler_gate=None,
        scheduler_running_value=None,
        require_previous_reset_kind=None,
        line_idle=None,
        on_response=None,
        response_timeout_s=None,
        skip_empty=False,
        owner=None,
        skip_echo=None,
        delivery=None,
        operation_symbol=None,
        after_operations=0,
    ):
        """Queue a declarative sequential request/response UART exchange.

        Steps execute strictly in order: request ``k+1`` is released via
        response handoff only after response ``k`` satisfies its matcher.
        When ``owner`` is set (any hashable value), every frame in the exchange
        and the exchange entry in :meth:`status` record it so
        :meth:`cancel_pending` can withdraw only that owner's pending frames.

        With ``skip_echo=True`` a device that echoes each command before it
        answers does not fail the exchange: for every sent frame, the first
        response equal to that frame (without the session's trailing
        delimiter, as the session reports response lines) is recorded as an
        ``echo_skipped`` event and is not offered to the step's matcher. At
        most one response is dropped per sent frame. ``skip_echo=None`` (the
        default) uses the session default set on :class:`UartSession`, which
        is off; a request given as a mapping may set its own ``skip_echo``.

        ``delivery``, ``operation_symbol`` and ``after_operations`` apply to
        every step as in :meth:`queue_frame`; a request given as a mapping
        may set its own. A ``back_to_back`` or ``during_operation`` step is
        sent while the step before it may still await its response, and each
        response then completes at most one waiting step, the oldest whose
        matcher does not return ``None``.
        """
        if owner is not None:
            try:
                hash(owner)
            except TypeError:
                raise StimulusError("owner must be hashable")
        steps = list(requests or ())
        if not steps:
            raise StimulusError("queue_exchange requires at least one request")
        if isinstance(uart, UartSession):
            session = uart
            session.configure(
                rx_parser=rx_parser,
                paced=paced if rx_parser is not None else None,
                on_response=on_response,
            )
            session.attach()
        else:
            session = self.uart_session(
                uart,
                rx_parser=rx_parser,
                paced=paced,
                delimiter=delimiter,
                on_response=on_response,
            )
        exchange_skip_echo = (
            bool(session._skip_echo) if skip_echo is None else bool(skip_echo)
        )
        per_step_matchers = None
        default_matcher = None
        if isinstance(match_response, (list, tuple)):
            if len(match_response) != len(steps):
                raise StimulusError(
                    "match_response sequence length ({}) must match requests length ({})".format(
                        len(match_response), len(steps)
                    )
                )
            per_step_matchers = [
                _normalize_response_matcher(m) for m in match_response
            ]
        else:
            default_matcher = _normalize_response_matcher(match_response)

        if line_idle is not None and not callable(line_idle):
            raise StimulusError("line_idle must be callable")

        def _combined_line_idle():
            if not session.is_line_idle():
                return False
            if line_idle is not None:
                return bool(line_idle())
            return True

        effective_line_idle = (
            _combined_line_idle if (session._paced or line_idle is not None) else None
        )
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        exchange_id = self._next_exchange_id
        self._next_exchange_id += 1
        exchange_label = str(label) if label is not None else "exchange:{}".format(exchange_id)
        frame_ids = []
        # Hold delivery while enqueueing all steps so step 0 cannot complete
        # synchronously before steps 1..N-1 are in the FIFO.
        self._delivery_hold_depth += 1
        try:
            for idx, step in enumerate(steps):
                step_label = "{}:{}".format(exchange_label, idx)
                step_quiet_gap = quiet_gap
                step_not_before = not_before_tick if idx == 0 else None
                step_handoff = None if idx == 0 else handoff
                step_timeout_s = response_timeout_s
                step_skip_empty = skip_empty
                step_skip_echo = exchange_skip_echo
                step_delivery = delivery
                step_operation_symbol = operation_symbol
                step_after_operations = after_operations
                step_matcher = (
                    per_step_matchers[idx]
                    if per_step_matchers is not None
                    else default_matcher
                )
                if isinstance(step, dict):
                    if "frame" not in step:
                        raise StimulusError(
                            "queue_exchange request[{}] dict must contain 'frame'".format(idx)
                        )
                    step_frame = step["frame"]
                    if "match_response" in step:
                        step_matcher = _normalize_response_matcher(
                            step.get("match_response")
                        )
                    elif "response_predicate" in step:
                        step_matcher = _normalize_response_matcher(
                            step.get("response_predicate")
                        )
                    if step.get("label") is not None:
                        step_label = str(step.get("label"))
                    if "quiet_gap" in step:
                        step_quiet_gap = step["quiet_gap"]
                    if "not_before_tick" in step:
                        step_not_before = step["not_before_tick"]
                    if "handoff" in step:
                        step_handoff = step["handoff"]
                    if "response_timeout_s" in step:
                        step_timeout_s = step["response_timeout_s"]
                    if "skip_empty" in step:
                        step_skip_empty = bool(step["skip_empty"])
                    if "skip_echo" in step:
                        step_skip_echo = bool(step["skip_echo"])
                    if "delivery" in step:
                        step_delivery = step["delivery"]
                        if (
                            str(step_delivery or "").strip().lower()
                            != "during_operation"
                        ):
                            # The exchange's operation options qualify its
                            # own during_operation mode, not this step's.
                            step_operation_symbol = None
                            step_after_operations = 0
                    if "operation_symbol" in step:
                        step_operation_symbol = step["operation_symbol"]
                    if "after_operations" in step:
                        step_after_operations = step["after_operations"]
                elif (
                    isinstance(step, tuple)
                    and len(step) == 2
                    and (
                        step[1] is None
                        or callable(step[1])
                        or isinstance(step[1], (bytes, bytearray, str))
                    )
                ):
                    step_frame = step[0]
                    step_matcher = _normalize_response_matcher(step[1])
                else:
                    step_frame = step
                fid = self.queue_frame(
                    session,
                    step_frame,
                    boot_index=target_boot,
                    idle_symbol=idle_symbol,
                    quiet_gap=step_quiet_gap,
                    response_predicate=step_matcher,
                    line_idle=effective_line_idle,
                    label=step_label,
                    tick_counter=tick_counter,
                    not_before_tick=step_not_before,
                    scheduler_gate=scheduler_gate,
                    scheduler_running_value=scheduler_running_value,
                    require_previous_reset_kind=require_previous_reset_kind,
                    handoff=step_handoff,
                    response_timeout_s=step_timeout_s,
                    skip_empty=step_skip_empty,
                    owner=owner,
                    skip_echo=step_skip_echo,
                    delivery=step_delivery,
                    operation_symbol=step_operation_symbol,
                    after_operations=step_after_operations,
                )
                frame_ids.append(fid)
        finally:
            self._delivery_hold_depth -= 1
        self._exchanges.append(
            {
                "id": int(exchange_id),
                "label": exchange_label,
                "owner": owner,
                "boot_index": int(target_boot),
                "peripheral": session.name,
                "frame_ids": list(frame_ids),
            }
        )
        if not self._delivery_hold_depth and not self._reset_pending:
            if not idle_symbol and target_boot == self.boot_index:
                self.pump(None)
            self._refresh_idle_hooks()
        return frame_ids

    def _ensure_idle_hook(self, symbol):
        if symbol in self._hooks:
            return

        def on_idle(*_args, **_kwargs):
            self.pump(symbol)

        self._hook_callbacks[symbol] = on_idle
        self._hooks[symbol] = self._install_hook(symbol, on_idle)

    def _ensure_operation_hook(self, symbol):
        if symbol in self._operation_hooks:
            return

        def on_operation(*_args, **_kwargs):
            self.observe_memory_operation(source="symbol", symbol=symbol)

        self._operation_hooks[symbol] = self._install_hook(symbol, on_operation)

    def _remove_operation_hooks(self, keep=()):
        for symbol in list(self._operation_hooks):
            if symbol not in keep:
                self._remove_hook(self._operation_hooks.pop(symbol))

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
        if (
            item.get("cancelled")
            or item.get("response_skipped")
            or item.get("producer_failed")
        ):
            return True
        if not item.get("delivered"):
            return False
        predicate = item.get("response_predicate")
        return (
            predicate is None
            or bool(item.get("response_matched"))
            or bool(item.get("response_rejected"))
            or bool(item.get("response_timed_out"))
        )

    def _cancel_dependent_handoff_items(self, item, reason):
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
            if candidate.get("handoff") != "response":
                break
            self._cancel_item(candidate, reason)

    def expire_overdue_responses(
        self,
        now_s,
        default_timeout_s=None,
        criteria_held_since_s=None,
        boot_index=None,
        force=False,
        include_undelivered=False,
    ):
        """Expire response-matched frames past their deadline and cancel dependent handoffs."""
        self._enter_timing()
        try:
            now_val = float(now_s)
            target_boot = self.boot_index if boot_index is None else int(boot_index)
            expired_ids = []
            seen_queue_heads = set()
            for item in self._queued:
                if int(item.get("boot_index", 0)) != target_boot:
                    continue
                if self._item_complete(item):
                    continue
                queue_key = (target_boot, item.get("idle_symbol"))
                is_queue_head = queue_key not in seen_queue_heads
                seen_queue_heads.add(queue_key)
                if item.get("delivered") and item.get("response_predicate") is not None:
                    eff_timeout = item.get("response_timeout_s")
                    if eff_timeout is None:
                        eff_timeout = self._default_response_timeout_s
                    if eff_timeout is None and default_timeout_s is not None:
                        eff_timeout = float(default_timeout_s)
                    if eff_timeout is None and not force:
                        continue
                    delivered_at = item.get("delivered_at_s")
                    if delivered_at is None:
                        delivered_at = now_val
                        item["delivered_at_s"] = delivered_at
                    elif now_val < float(delivered_at):
                        delivered_at = now_val
                        item["delivered_at_s"] = delivered_at
                    elapsed = max(0.0, now_val - float(delivered_at))
                    if not force and (elapsed + 1e-9) < float(eff_timeout):
                        continue
                    item["response_timed_out"] = True
                    item["timeout_at_s"] = now_val
                    frame_id = int(item["id"])
                    expired_ids.append(frame_id)
                    self._events.append(
                        {
                            "id": frame_id,
                            "label": item.get("label"),
                            "status": "response_timeout",
                            "boot_index": target_boot,
                            "idle_symbol": item.get("idle_symbol"),
                            "timeout_s": round(float(eff_timeout or 0.0), 6),
                            "delivered_at_s": round(float(delivered_at), 6),
                            "timed_out_at_s": round(now_val, 6),
                            "elapsed_s": round(elapsed, 6),
                        }
                    )
                    self._cancel_dependent_handoff_items(item, "response timeout")
                elif (
                    not item.get("delivered")
                    and (
                        (force and include_undelivered)
                        or (not force and criteria_held_since_s is not None)
                    )
                ):
                    if not (force and include_undelivered) and not is_queue_head:
                        # A predecessor in this FIFO queue is still actively
                        # awaiting delivery or response; do not expire queued
                        # followers against the boot-wide criteria anchor.
                        continue
                    eff_timeout = item.get("response_timeout_s")
                    if eff_timeout is None:
                        eff_timeout = self._default_response_timeout_s
                    if eff_timeout is None and default_timeout_s is not None:
                        eff_timeout = float(default_timeout_s)
                    if eff_timeout is None and not force:
                        continue
                    anchor_s = (
                        float(criteria_held_since_s)
                        if criteria_held_since_s is not None
                        else now_val
                    )
                    last_prog = self._last_progress_at_s.get(queue_key)
                    if (
                        last_prog is not None
                        and float(last_prog) <= now_val
                        and float(last_prog) > anchor_s
                    ):
                        anchor_s = float(last_prog)
                    elapsed_held = max(0.0, now_val - anchor_s)
                    if not force and (elapsed_held + 1e-9) < float(eff_timeout):
                        continue
                    item["response_timed_out"] = True
                    item["timeout_at_s"] = now_val
                    item["cancelled"] = True
                    frame_id = int(item["id"])
                    expired_ids.append(frame_id)
                    self._events.append(
                        {
                            "id": frame_id,
                            "label": item.get("label"),
                            "status": "response_timeout",
                            "boot_index": target_boot,
                            "idle_symbol": item.get("idle_symbol"),
                            "reason": "undelivered after success criteria held",
                            "timeout_s": round(float(eff_timeout or 0.0), 6),
                            "timed_out_at_s": round(now_val, 6),
                            "elapsed_s": round(elapsed_held, 6),
                        }
                    )
                    self._cancel_dependent_handoff_items(item, "response timeout")
            if expired_ids:
                self._refresh_idle_hooks()
            return expired_ids
        finally:
            self._exit_timing()

    def _cancel_item(self, item, reason, intentional=False):
        if intentional:
            if self._item_complete(item):
                return False
        else:
            if item.get("delivered") or item.get("cancelled"):
                return False
        item["cancelled"] = True
        if intentional:
            item["cancelled_intentionally"] = True
        event = {
            "id": int(item["id"]),
            "label": item.get("label"),
            "status": "reset_cancelled" if intentional else "cancelled",
            "boot_index": int(item["boot_index"]),
            "idle_symbol": item.get("idle_symbol"),
            "reason": str(
                reason or ("reset_cancelled" if intentional else "cancelled")
            ),
        }
        if intentional:
            event["intentional"] = True
        if item.get("owner") is not None:
            event["owner"] = item.get("owner")
        self._events.append(event)
        return True

    def cancel_pending(
        self,
        boot_index=None,
        reason="cancelled by script",
        intentional=False,
        owner=None,
    ):
        """Cancel pending frames without clearing boot-tree history.

        When ``owner`` is not ``None``, cancels only undelivered frames queued
        with that exact ``owner`` (across all boots when ``boot_index`` is
        ``None``, or only on ``boot_index`` when specified). When
        ``intentional=True``, cancellations (for example from a reset hook or
        helper superseding earlier exchanges) are recorded as
        ``reset_cancelled`` and do not fail ``stimulus_completion``.
        """
        if owner is not None:
            try:
                hash(owner)
            except TypeError:
                raise StimulusError("owner must be hashable")
        selected_boot = None if boot_index is None else int(boot_index)
        cancelled = []
        affected_boots = set()
        for item in self._queued:
            if selected_boot is not None and item.get("boot_index") != selected_boot:
                continue
            if owner is not None and item.get("owner") != owner:
                continue
            if self._cancel_item(item, reason, intentional=bool(intentional)):
                cancelled.append(int(item["id"]))
                affected_boots.add(int(item["boot_index"]))
        self._refresh_idle_hooks()
        last_event = self._events[-1] if self._events else None
        for b_idx in sorted(affected_boots):
            self._maybe_notify_boot_complete(b_idx, last_event)
        return cancelled

    def _record_producer_failure(self, item, reason, label=None):
        reason_text = str(reason or "exchange_failed").strip() or "exchange_failed"
        item["delivered"] = True
        item["producer_failed"] = True
        item["producer_failure_reason"] = reason_text
        self._events.append(
            {
                "id": int(item["id"]),
                "label": str(label) if label is not None else item.get("label"),
                "status": "exchange_failed",
                "boot_index": int(item["boot_index"]),
                "idle_symbol": item.get("idle_symbol"),
                "reason": reason_text,
            }
        )
        self._cancel_dependent_handoff_items(
            item, "exchange failed: {}".format(reason_text)
        )

    def fail_exchange(self, reason, boot_index=None, label=None):
        """Explicitly fail the active callable frame producer or boot exchange.

        Calling this inside a callable frame producer marks the current frame
        as failed (with ``failed=True``, ``all_completed=False``, and
        ``reason=<reason>``) rather than skipped when the callable returns
        ``None``. Calling it outside a producer records a boot-level exchange
        failure on ``boot_index`` (default: current boot).
        """
        reason_text = str(reason or "exchange_failed").strip() or "exchange_failed"
        active_item = self._active_producer_item
        if active_item is not None and (
            boot_index is None
            or int(boot_index) == int(active_item.get("boot_index", 0))
        ):
            self._record_producer_failure(active_item, reason_text, label=label)
            return reason_text
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        self._boot_failures.append(
            {
                "boot_index": int(target_boot),
                "label": str(label) if label is not None else None,
                "reason": reason_text,
            }
        )
        self._events.append(
            {
                "id": None,
                "label": str(label) if label is not None else None,
                "status": "exchange_failed",
                "boot_index": int(target_boot),
                "idle_symbol": None,
                "reason": reason_text,
            }
        )
        return reason_text

    def _notify_boot(self):
        boot_index = self.boot_index
        if boot_index in self._notified_boots:
            return
        reset_kind = self.previous_reset_kind
        # Mark first so a callback that queues an immediate frame cannot
        # recursively notify the same boot.
        self._notified_boots.add(boot_index)
        for _token, _key, callback in list(self._boot_callbacks):
            callback(boot_index, reset_kind)

    def _cancel_reset_kind_mismatch(self, item):
        """Cancel ``item`` when the boot did not follow the reset it requires."""
        required = item.get("require_previous_reset_kind")
        actual = self.previous_reset_kind
        if required is None or required == actual:
            return False
        self._cancel_item(
            item,
            "previous reset kind mismatch: required {}, observed {}".format(
                required, actual
            ),
            intentional=True,
        )
        return True

    def _cancel_reset_kind_mismatches(self, boot_index):
        for item in self._queued:
            if item.get("boot_index") == boot_index:
                self._cancel_reset_kind_mismatch(item)

    def _producer_running(self, boot_index, idle_symbol):
        """Whether a frame of this FIFO is inside its producer right now.

        Until the producer returns, that frame is still the next one of its
        FIFO and is not marked sent. A pump the producer sets off, by queueing
        a frame without an idle symbol for instance, must neither run the
        producer again nor send the frames behind it first.
        """
        for item in self._queued:
            if (
                item.get("producing")
                and item.get("boot_index") == boot_index
                and item.get("idle_symbol") == idle_symbol
            ):
                return True
        return False

    def _first_pending_item(self, current_boot, idle_symbol):
        for item in self._queued:
            if item.get("boot_index") != current_boot:
                continue
            if item.get("idle_symbol") != idle_symbol:
                continue
            if not self._item_complete(item):
                return item
        return None

    def _next_undelivered_item(self, current_boot, idle_symbol):
        """First frame of a FIFO that has not been sent (cancelled ones skipped)."""
        for item in self._queued:
            if item.get("boot_index") != current_boot:
                continue
            if item.get("idle_symbol") != idle_symbol:
                continue
            if not item.get("delivered") and not self._item_complete(item):
                return item
        return None

    def _overlap_candidate(self, current_boot, idle_symbol):
        """The next unsent frame when it may overlap the frames sent before it."""
        item = self._next_undelivered_item(current_boot, idle_symbol)
        if item is None or item.get("delivery", "idle") == "idle":
            return None
        return item

    def _overlap_gates_open(self, item):
        """Scheduler and earliest-tick gates, which every delivery mode keeps."""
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
                return False
        not_before = item.get("not_before_tick")
        if not_before is not None:
            current_tick = int(self._read_value(item.get("tick_counter")))
            if current_tick < int(not_before):
                return False
            item["last_tick"] = current_tick
        return True

    def _deliver_back_to_back(self, current_boot, idle_symbol):
        """Send every frame that follows the last sent one back-to-back."""
        delivered = []
        while True:
            item = self._overlap_candidate(current_boot, idle_symbol)
            if (
                item is None
                or item.get("delivery") != "back_to_back"
                or not self._overlap_gates_open(item)
            ):
                return delivered
            if self._deliver_one(item, delivery="back_to_back"):
                delivered.append(int(item["id"]))

    def observe_memory_operation(self, source=None, symbol=None):
        """Release frames queued with ``delivery='during_operation'``.

        The runtime calls this when the CPU reaches a frame's
        ``operation_symbol`` (``source='symbol'``) and when an idle-hook hit
        finds the memory backend busy (``source='busy'``, with the hook's
        idle symbol). A script that detects an operation by other means may
        call it without arguments. Returns the ids of the frames sent.
        """
        self._enter_timing()
        try:
            return self._observe_memory_operation_impl(source=source, symbol=symbol)
        finally:
            self._exit_timing()

    def _observe_memory_operation_impl(self, source=None, symbol=None):
        if self._delivery_hold_depth or self._reset_pending:
            return []
        current_boot = self.boot_index
        events_before = len(self._events)
        # The same boot checks the idle pump makes before it delivers.
        self._notify_boot()
        self._cancel_reset_kind_mismatches(current_boot)
        delivered = []
        seen_queues = []
        for queued in list(self._queued):
            if queued.get("boot_index") != current_boot:
                continue
            idle_symbol = queued.get("idle_symbol")
            if idle_symbol in seen_queues:
                continue
            seen_queues.append(idle_symbol)
            if self._producer_running(current_boot, idle_symbol):
                continue
            item = self._overlap_candidate(current_boot, idle_symbol)
            if item is None or item.get("delivery") != "during_operation":
                continue
            op_symbol = item.get("operation_symbol")
            if source == "symbol" and op_symbol != symbol:
                continue
            if source == "busy" and (op_symbol is not None or idle_symbol != symbol):
                continue
            if not self._overlap_gates_open(item):
                continue
            if int(item.get("operations_seen", 0)) < int(item.get("after_operations", 0)):
                item["operations_seen"] = int(item.get("operations_seen", 0)) + 1
                continue
            operation = {"source": str(source or "observed")}
            if op_symbol is not None:
                operation["symbol"] = op_symbol
            if self._deliver_one(
                item, delivery="during_operation", operation=operation
            ):
                delivered.append(int(item["id"]))
            delivered.extend(self._deliver_back_to_back(current_boot, idle_symbol))
        if len(self._events) != events_before:
            # A frame that was sent, skipped or cancelled moves its FIFO on,
            # and the next frame may wait for another operation's hook.
            self._refresh_idle_hooks()
            last_event = self._events[-1] if self._events else None
            self._maybe_notify_boot_complete(current_boot, last_event)
        return delivered

    def _pump_overlap(self, current_boot, idle_symbol):
        """Send frames that need not wait for the head frame's response."""
        delivered = self._deliver_back_to_back(current_boot, idle_symbol)
        item = self._overlap_candidate(current_boot, idle_symbol)
        if (
            item is not None
            and item.get("delivery") == "during_operation"
            and item.get("operation_symbol") is None
            and idle_symbol is not None
            and self._operation_busy is not None
            and bool(self._operation_busy())
        ):
            delivered.extend(
                self._observe_memory_operation_impl(source="busy", symbol=idle_symbol)
            )
        return delivered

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
            self._remove_operation_hooks()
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
            elif self._overlap_candidate(current_boot, symbol) is not None:
                # A frame that may overlap the head's pending response is
                # released from this hook (gates, or the memory busy state).
                required.add(symbol)
        operation_symbols = set()
        for queue_symbol in set(
            item.get("idle_symbol")
            for item in self._queued
            if item.get("boot_index") == current_boot
        ):
            candidate = self._overlap_candidate(current_boot, queue_symbol)
            if (
                candidate is not None
                and candidate.get("delivery") == "during_operation"
                and candidate.get("operation_symbol") is not None
            ):
                operation_symbols.add(str(candidate["operation_symbol"]))
        self._remove_operation_hooks(keep=operation_symbols)
        for symbol in sorted(operation_symbols):
            self._ensure_operation_hook(symbol)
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
        if self._producer_running(current_boot, idle_symbol):
            # The delivery that called the producer drains this FIFO itself
            # once the producer has returned.
            return None
        self._cancel_reset_kind_mismatches(current_boot)
        item = self._first_pending_item(current_boot, idle_symbol)
        if item is None:
            self._refresh_idle_hooks()
            return None
        if item.get("delivered"):
            overlapped = self._pump_overlap(current_boot, idle_symbol)
            self._reset_next_frame_tracking(item)
            self._refresh_idle_hooks()
            if overlapped:
                last_event = self._events[-1] if self._events else None
                self._maybe_notify_boot_complete(current_boot, last_event)
                return overlapped[0]
            return None
        if item.get("delivery", "idle") != "idle":
            # The head frame has no predecessor to wait for: back-to-back
            # sends it at this pump, during-operation on a busy backend.
            overlapped = self._pump_overlap(current_boot, idle_symbol)
            self._refresh_idle_hooks()
            if overlapped:
                last_event = self._events[-1] if self._events else None
                self._maybe_notify_boot_complete(current_boot, last_event)
                return overlapped[0]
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

    def _record_queue_progress(self, item):
        now_t = self._current_time_s()
        if now_t is None:
            return
        key = (int(item.get("boot_index", 0)), item.get("idle_symbol"))
        self._last_progress_at_s[key] = float(now_t)

    def _deliver(self, item, handoff=None):
        """Send ``item``, then every frame queued back-to-back behind it."""
        self._deliver_one(item, handoff=handoff)
        self._deliver_back_to_back(int(item["boot_index"]), item.get("idle_symbol"))

    def _deliver_one(self, item, handoff=None, delivery=None, operation=None):
        """Send one frame; return True when its bytes were written.

        ``delivery`` names the path that released the frame when it was not
        ordinary pacing or a response handoff.
        """
        # Every release path ends here. A frame queued after the last pump,
        # or by the producer of the frame before it, has not been through
        # the pump's check, so it is made before the producer runs or a byte
        # is written.
        if self._cancel_reset_kind_mismatch(item):
            return False
        raw_peripheral = item["peripheral"]
        is_uart_session = isinstance(raw_peripheral, UartSession)
        peripheral = (
            raw_peripheral
            if is_uart_session
            else self._resolve_peripheral(raw_peripheral)
        )
        source = item["frame"]
        if callable(source):
            prev_active = self._active_producer_item
            self._active_producer_item = item
            item["producing"] = True
            try:
                produced = source()
            except StimulusExchangeFailure as exc:
                self._record_producer_failure(
                    item, str(exc) or "exchange_failed"
                )
                return False
            finally:
                item["producing"] = False
                self._active_producer_item = prev_active
            if item.get("producer_failed"):
                return False
            if produced is None:
                item["delivered"] = True
                item["response_skipped"] = True
                self._events.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "status": "skipped",
                        "boot_index": int(item["boot_index"]),
                        "idle_symbol": item.get("idle_symbol"),
                        "reason": "callable returned None",
                    }
                )
                return False
            frame = _frame_bytes(produced)
            if item.get("skip_empty") and len(frame) == 0:
                item["delivered"] = True
                item["response_skipped"] = True
                self._events.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "status": "skipped",
                        "boot_index": int(item["boot_index"]),
                        "idle_symbol": item.get("idle_symbol"),
                        "reason": "empty frame skipped",
                    }
                )
                return False
        else:
            frame = _frame_bytes(source)
            if item.get("skip_empty") and len(frame) == 0:
                item["delivered"] = True
                item["response_skipped"] = True
                self._events.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "status": "skipped",
                        "boot_index": int(item["boot_index"]),
                        "idle_symbol": item.get("idle_symbol"),
                        "reason": "empty frame skipped",
                    }
                )
                return False
        if peripheral is None:
            raise StimulusError("stimulus peripheral was not found")
        writer = None
        if not is_uart_session and not callable(peripheral):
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
        if delivery is not None:
            event["delivery"] = str(delivery)
        if operation is not None:
            event["operation"] = dict(operation)
        item["delivered"] = True
        item["delivered_at_s"] = self._current_time_s()
        if item.get("skip_echo"):
            # Set before the write: an echoing device may answer during it.
            item["echo_response"] = (
                raw_peripheral.echo_response(frame)
                if is_uart_session
                else bytes(frame)
            )
        self._record_queue_progress(item)
        event_index = len(self._events)
        self._events.append(event)
        try:
            if is_uart_session:
                peripheral.write(frame)
            elif callable(peripheral):
                peripheral(frame)
            else:
                for value in bytearray(frame):
                    writer(value)
        except Exception:
            item["delivered"] = False
            item["echo_response"] = None
            del self._events[event_index:]
            raise
        # The path that put the bytes on the line, for delivery_modes.
        item["released_by"] = str(delivery) if delivery is not None else "idle"
        if operation is not None:
            item["released_operation_source"] = str(operation.get("source") or "observed")
        return True

    def _skip_echo_response(self, item, response):
        """Drop one response that repeats the frame ``item`` just sent."""
        expected = item.get("echo_response")
        if expected is None:
            return False
        if isinstance(response, (bytes, bytearray)):
            observed = bytes(response)
        elif isinstance(response, str):
            observed = response.encode("utf-8")
        else:
            return False
        if observed != expected:
            return False
        item["echo_response"] = None
        self._events.append(
            {
                "id": int(item["id"]),
                "label": item.get("label"),
                "status": "echo_skipped",
                "boot_index": int(item["boot_index"]),
                "response": str(response),
            }
        )
        return True

    def _response_handoff(self, completed_item):
        """Deliver the next eligible response-handoff frame in this FIFO."""
        if self._producer_running(
            int(completed_item["boot_index"]), completed_item.get("idle_symbol")
        ):
            return None
        # Frames queued since the last pump have not been checked yet; a
        # cancelled one must not stand in for the frame behind it.
        self._cancel_reset_kind_mismatches(int(completed_item["boot_index"]))
        item = self._first_pending_item(
            int(completed_item["boot_index"]), completed_item.get("idle_symbol")
        )
        if (
            item is None
            or item.get("delivered")
            or item.get("handoff") != "response"
            # A during_operation frame waits for its memory operation; the
            # response to the frame before it does not release it.
            or item.get("delivery") == "during_operation"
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

    def _item_matches_response_source(self, item, source):
        if source is None:
            return True
        periph = item.get("peripheral")
        if periph is source:
            return True
        if isinstance(source, UartSession):
            if isinstance(periph, UartSession):
                return False
            src_spec = getattr(source, "_peripheral_spec", None)
            src_name = getattr(source, "_peripheral_name", None)
            if isinstance(periph, str):
                if src_name and periph == src_name:
                    return True
                if isinstance(src_spec, str) and periph == src_spec:
                    return True
                return False
            src_target = getattr(source, "_attached_target", None)
            if src_target is not None and periph is src_target:
                return True
            if src_spec is not None and periph is src_spec:
                return True
            return False
        return periph == source

    def observe_response(self, response, source=None):
        """Record every delivered frame whose caller predicate accepts a response."""
        self._enter_timing()
        try:
            return self._observe_response_impl(response, source=source)
        finally:
            self._exit_timing()

    def _observe_response_impl(self, response, source=None):
        matched = []
        completed = []
        current_boot = self.boot_index
        # Frames sent back-to-back or during an operation can await their
        # responses together; one response then answers the oldest of them.
        answered_queues = []

        def awaiting_response(item):
            return not (
                item.get("boot_index") != current_boot
                or not item["delivered"]
                or item["response_matched"]
                or item.get("response_rejected")
                or item.get("response_timed_out")
                or item.get("response_skipped")
                or item.get("cancelled")
                or item.get("producer_failed")
                or item.get("response_predicate") is None
                or not self._item_matches_response_source(item, source)
            )

        # An echo belongs to one sent frame. It is consumed once per FIFO,
        # before any waiting frame of that FIFO is offered the response.
        echoed_queues = []
        for item in self._queued:
            if (
                awaiting_response(item)
                and item.get("idle_symbol") not in echoed_queues
                and self._skip_echo_response(item, response)
            ):
                echoed_queues.append(item.get("idle_symbol"))
        for item in self._queued:
            predicate = item.get("response_predicate")
            if (
                not awaiting_response(item)
                or item.get("idle_symbol") in answered_queues
                or item.get("idle_symbol") in echoed_queues
            ):
                continue
            verdict = predicate(response)
            if verdict is None:
                continue
            answered_queues.append(item.get("idle_symbol"))
            if bool(verdict):
                item["response_matched"] = True
                self._record_queue_progress(item)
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
                item["rejection_response"] = str(response)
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
                        and self._item_matches_response_source(candidate, source)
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

    def _detach_uart_sessions(self, reset_rx=False):
        for session in list(self._uart_sessions.values()):
            session.detach()
            if reset_rx:
                session.reset_rx()

    def _reattach_uart_sessions(self, prefer_fresh=False, reset_rx=False):
        for session in list(self._uart_sessions.values()):
            if reset_rx:
                session.reset_rx()
            try:
                session.attach(prefer_fresh=prefer_fresh)
            except Exception:
                pass

    def on_snapshot_restore(self):
        """Detach stale UART listeners, clear RX buffers, and re-attach on the restored machine."""
        self._enter_timing()
        try:
            self._detach_uart_sessions(reset_rx=True)
            self._reattach_uart_sessions(prefer_fresh=True, reset_rx=False)
        finally:
            self._exit_timing()

    def before_machine_reset(self):
        for token in list(self._hooks.values()):
            self._remove_hook(token)
        self._hooks.clear()
        self._hook_callbacks.clear()
        self._remove_operation_hooks()
        self._detach_uart_sessions(reset_rx=True)
        for item in self._queued:
            if not item["delivered"]:
                item["quiet_ticks"] = 0
                item["last_tick"] = None
                item["operations_seen"] = 0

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
            self._reattach_uart_sessions(prefer_fresh=True, reset_rx=True)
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
                for _token, _key, callback in list(self._reset_callbacks):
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
        """Drop all boot-tree-local frames, events, hooks, sessions, and once keys."""
        self.before_machine_reset()
        self._uart_sessions = {}
        self._exchanges = []
        self._next_exchange_id = 1
        self._last_progress_at_s = {}
        self._boot_failures = []
        self._active_producer_item = None
        self._queued = []
        self._events = []
        self._hook_callbacks = {}
        self._once_keys = set()
        self._boot_callbacks = []
        self._reset_callbacks = []
        self._next_callback_token = 1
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

    def _status_for_boot(self, target_boot):
        boot_items = [
            item
            for item in self._queued
            if int(item.get("boot_index", 0)) == int(target_boot)
        ]
        boot_failures = [
            entry
            for entry in self._boot_failures
            if int(entry.get("boot_index", 0)) == int(target_boot)
        ]
        by_id = dict((int(item["id"]), item) for item in boot_items)
        expected = len(boot_items)
        delivered = 0
        completed = 0
        pending = 0
        rejected = 0
        timed_out = 0
        cancelled = 0
        intentionally_cancelled = 0
        producer_failed = 0
        skipped = 0
        failure_reason = None
        errors = []
        for item in boot_items:
            if item.get("delivered"):
                delivered += 1
            if item.get("producer_failed"):
                producer_failed += 1
                fail_reason = (
                    str(item.get("producer_failure_reason") or "exchange_failed").strip()
                    or "exchange_failed"
                )
                if failure_reason is None:
                    failure_reason = fail_reason
                errors.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "kind": "exchange_failed",
                        "reason": fail_reason,
                    }
                )
            elif item.get("response_skipped"):
                skipped += 1
                completed += 1
            elif item.get("response_timed_out"):
                timed_out += 1
                errors.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "kind": "response_timeout",
                        "timeout_s": item.get("response_timeout_s"),
                        "timed_out_at_s": item.get("timeout_at_s"),
                    }
                )
            elif item.get("cancelled_intentionally"):
                intentionally_cancelled += 1
            elif item.get("cancelled"):
                cancelled += 1
                cancel_reason = "cancelled"
                for ev in self._events:
                    if (
                        ev.get("id") == int(item["id"])
                        and ev.get("status") == "cancelled"
                    ):
                        cancel_reason = str(ev.get("reason") or "cancelled")
                        break
                errors.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "kind": "cancelled",
                        "reason": cancel_reason,
                    }
                )
            elif item.get("response_rejected"):
                rejected += 1
                errors.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "kind": "response_rejected",
                        "response": item.get("rejection_response"),
                    }
                )
            elif self._item_complete(item):
                completed += 1
            else:
                pending += 1
                errors.append(
                    {
                        "id": int(item["id"]),
                        "label": item.get("label"),
                        "kind": (
                            "awaiting_response"
                            if item.get("delivered")
                            else "undelivered"
                        ),
                    }
                )
        for bf in boot_failures:
            producer_failed += 1
            bf_reason = (
                str(bf.get("reason") or "exchange_failed").strip()
                or "exchange_failed"
            )
            if failure_reason is None:
                failure_reason = bf_reason
            errors.append(
                {
                    "id": None,
                    "label": bf.get("label"),
                    "kind": "exchange_failed",
                    "reason": bf_reason,
                }
            )
        exchanges_out = []
        for ex in self._exchanges:
            if int(ex.get("boot_index", 0)) != int(target_boot):
                continue
            fids = list(ex.get("frame_ids") or ())
            ex_completed = 0
            ex_rejected = 0
            ex_timed_out = 0
            ex_cancelled = 0
            ex_intentionally_cancelled = 0
            ex_failed = 0
            ex_pending = 0
            for fid in fids:
                it = by_id.get(int(fid))
                if it is None:
                    continue
                if it.get("producer_failed"):
                    ex_failed += 1
                elif it.get("response_skipped"):
                    ex_completed += 1
                elif it.get("response_timed_out"):
                    ex_timed_out += 1
                elif it.get("cancelled_intentionally"):
                    ex_intentionally_cancelled += 1
                elif it.get("cancelled"):
                    ex_cancelled += 1
                elif it.get("response_rejected"):
                    ex_rejected += 1
                elif self._item_complete(it):
                    ex_completed += 1
                else:
                    ex_pending += 1
            if ex_failed > 0:
                ex_status = "exchange_failed"
            elif ex_rejected > 0:
                ex_status = "rejected"
            elif ex_timed_out > 0:
                ex_status = "response_timeout"
            elif ex_cancelled > 0:
                ex_status = "cancelled"
            elif ex_pending > 0:
                ex_status = "incomplete"
            elif ex_intentionally_cancelled > 0 and ex_completed == 0:
                ex_status = "reset_cancelled"
            else:
                ex_status = "completed"
            exchanges_out.append(
                {
                    "id": int(ex["id"]),
                    "label": ex.get("label"),
                    "owner": ex.get("owner"),
                    "peripheral": ex.get("peripheral"),
                    "steps": len(fids),
                    "completed_steps": int(ex_completed),
                    "pending_steps": int(ex_pending),
                    "rejected_steps": int(ex_rejected),
                    "timed_out_steps": int(ex_timed_out),
                    "cancelled_steps": int(ex_cancelled),
                    "intentionally_cancelled_steps": int(ex_intentionally_cancelled),
                    "failed_steps": int(ex_failed),
                    "status": ex_status,
                }
            )
        sessions_out = [
            session.summary() for session in self._uart_sessions.values()
        ]
        all_completed = bool(
            expected > 0
            and pending == 0
            and rejected == 0
            and timed_out == 0
            and cancelled == 0
            and producer_failed == 0
        )
        failed = bool(
            producer_failed > 0
            or (
                expected > 0
                and (
                    pending > 0
                    or rejected > 0
                    or timed_out > 0
                    or cancelled > 0
                )
            )
        )
        out = {
            "boot_index": int(target_boot),
            "has_stimulus": bool(expected > 0 or producer_failed > 0),
            "expected": int(expected),
            "delivered": int(delivered),
            "completed": int(completed),
            "pending": int(pending),
            "rejected": int(rejected),
            "timed_out": int(timed_out),
            "cancelled": int(cancelled),
            "intentionally_cancelled": int(intentionally_cancelled),
            "producer_failed": int(producer_failed),
            "skipped": int(skipped),
            "all_completed": all_completed,
            "failed": failed,
            "errors": errors,
            "exchanges": exchanges_out,
            "sessions": sessions_out,
        }
        if failure_reason is not None:
            out["reason"] = failure_reason
        delivery_modes = self._delivery_modes(boot_items)
        if delivery_modes is not None:
            out["delivery_modes"] = delivery_modes
            out["operation_sources"] = self._operation_sources(boot_items)
        return out

    @staticmethod
    def _operation_sources(items):
        """What released each ``during_operation`` frame: counts per source.

        The status keeps this when the delivery events themselves are not
        carried into a result, as on a row without boot-cycle records.
        """
        counts = {}
        for item in items:
            source = item.get("released_operation_source")
            if item.get("delivered") and source:
                counts[source] = counts.get(source, 0) + 1
        return counts

    def _delivery_modes(self, items):
        """Sent-frame counts per delivery mode, or None when every frame is idle-paced.

        The key is absent from a boot that queued only ``idle`` frames, so its
        absence means idle pacing throughout.
        """
        if all(item.get("delivery", "idle") == "idle" for item in items):
            return None
        counts = dict((mode, 0) for mode in self.DELIVERY_MODES)
        for item in items:
            released_by = item.get("released_by")
            if item.get("delivered") and released_by in counts:
                counts[released_by] += 1
        return counts

    def status(self, boot_index=None):
        """Return structured per-boot (or 'all' boots) stimulus completion status."""
        if boot_index == "all":
            boot_indices = sorted(
                set(int(item.get("boot_index", 0)) for item in self._queued)
                | set(int(bf.get("boot_index", 0)) for bf in self._boot_failures)
            )
            by_boot = {}
            total_expected = 0
            total_delivered = 0
            total_completed = 0
            total_pending = 0
            total_rejected = 0
            total_timed_out = 0
            total_cancelled = 0
            total_intentionally_cancelled = 0
            total_producer_failed = 0
            total_skipped = 0
            first_failure_reason = None
            all_errors = []
            all_exchanges = []
            for b_idx in boot_indices:
                st = self._status_for_boot(b_idx)
                by_boot[str(b_idx)] = st
                total_expected += st["expected"]
                total_delivered += st["delivered"]
                total_completed += st["completed"]
                total_pending += st["pending"]
                total_rejected += st["rejected"]
                total_timed_out += st["timed_out"]
                total_cancelled += st["cancelled"]
                total_intentionally_cancelled += st["intentionally_cancelled"]
                total_producer_failed += st["producer_failed"]
                total_skipped += st["skipped"]
                if first_failure_reason is None and st.get("reason"):
                    first_failure_reason = str(st["reason"])
                for err in st["errors"]:
                    e_copy = dict(err)
                    e_copy["boot_index"] = int(b_idx)
                    all_errors.append(e_copy)
                for ex in st["exchanges"]:
                    ex_copy = dict(ex)
                    ex_copy["boot_index"] = int(b_idx)
                    all_exchanges.append(ex_copy)
            sessions_out = [
                session.summary() for session in self._uart_sessions.values()
            ]
            out = {
                "scope": "all",
                "has_stimulus": bool(total_expected > 0 or total_producer_failed > 0),
                "expected": int(total_expected),
                "delivered": int(total_delivered),
                "completed": int(total_completed),
                "pending": int(total_pending),
                "rejected": int(total_rejected),
                "timed_out": int(total_timed_out),
                "cancelled": int(total_cancelled),
                "intentionally_cancelled": int(total_intentionally_cancelled),
                "producer_failed": int(total_producer_failed),
                "skipped": int(total_skipped),
                "all_completed": bool(
                    total_expected > 0
                    and total_pending == 0
                    and total_rejected == 0
                    and total_timed_out == 0
                    and total_cancelled == 0
                    and total_producer_failed == 0
                ),
                "failed": bool(
                    total_producer_failed > 0
                    or (
                        total_expected > 0
                        and (
                            total_pending > 0
                            or total_rejected > 0
                            or total_timed_out > 0
                            or total_cancelled > 0
                        )
                    )
                ),
                "errors": all_errors,
                "exchanges": all_exchanges,
                "sessions": sessions_out,
                "by_boot": by_boot,
            }
            if first_failure_reason is not None:
                out["reason"] = first_failure_reason
            delivery_modes = self._delivery_modes(self._queued)
            if delivery_modes is not None:
                out["delivery_modes"] = delivery_modes
                out["operation_sources"] = self._operation_sources(self._queued)
            return out
        target_boot = self.boot_index if boot_index is None else int(boot_index)
        return self._status_for_boot(target_boot)

    def exchange_status(self, boot_index=None):
        """Alias for :meth:`status`."""
        return self.status(boot_index=boot_index)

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
            "next_callback_token": int(self._next_callback_token),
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
            "exchanges": [dict(ex) for ex in self._exchanges],
            "next_exchange_id": int(self._next_exchange_id),
            "last_progress_at_s": dict(self._last_progress_at_s),
            "boot_failures": [dict(entry) for entry in self._boot_failures],
            "uart_sessions": dict(self._uart_sessions),
        }

    def restore_state(self, saved):
        """Restore a checkpoint created by :meth:`snapshot_state`."""
        self.before_machine_reset()
        self._queued = [dict(item) for item in saved.get("queued", ())]
        self._events = [dict(event) for event in saved.get("events", ())]
        self._once_keys = set(saved.get("once_keys", ()))
        self._boot_callbacks = self._normalize_callback_entries(
            saved.get("boot_callbacks", ())
        )
        self._reset_callbacks = self._normalize_callback_entries(
            saved.get("reset_callbacks", ())
        )
        saved_cb_token = int(saved.get("next_callback_token", 1))
        if saved_cb_token > self._next_callback_token:
            self._next_callback_token = saved_cb_token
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
        self._exchanges = [dict(ex) for ex in saved.get("exchanges", ())]
        self._next_exchange_id = int(saved.get("next_exchange_id", 1))
        self._last_progress_at_s = dict(saved.get("last_progress_at_s") or {})
        self._boot_failures = [
            dict(entry) for entry in saved.get("boot_failures", ())
        ]
        self._active_producer_item = None
        if "uart_sessions" in saved and isinstance(saved.get("uart_sessions"), dict):
            self._uart_sessions = dict(saved.get("uart_sessions"))
        self._reattach_uart_sessions(prefer_fresh=True, reset_rx=True)
