"""Fault-type metadata: wire codes, human-readable labels, execute-only sets.

Extracted from audit_bootloader.py to avoid circular imports and provide a
single source of truth for fault-type constants used across the audit tool.
"""

# Shared with the Renode runner under IronPython 2.7.


# Modes with an implemented transformation, rather than a default branch.
# Controllers with Nvm and memory aliases are resolved before consulting this
# table. The STM32F4 interceptor uses the controller's direct-write path.
WRITE_FAULT_MODES_BY_MODEL = {
    "NVMemory": frozenset({0, 1, 6}),
    "MappedMRAMTracker": frozenset({0, 1, 3, 6}),
    "CustomMemoryFaultTracker": frozenset({0, 1, 3, 6}),
    "CFIFlash": frozenset({0}),
    "STM32F4FlashController": frozenset({0, 1, 2, 3, 4, 6}),
    "STM32F4FlashInterceptor": frozenset({0, 1, 3, 6}),
}
WRITE_FAULT_MODES_BY_MODEL.update({name: frozenset(range(7)) for name in (
        "An521NvmInterceptor", "NRF52NVMC", "SPINORFlash", "I2CEEPROM",
        "STM32F1FlashController", "STM32F4FastFlash", "STM32H7FastFlash",
        "STM32H7FlashController", "STM32L4FlashController",
    )})
READ_FAULT_MODELS = frozenset({"NVMemory", "SPINORFlash", "I2CEEPROM"})

ERASE_FAULT_MODES_BY_MODEL = {
    name: frozenset({0, 1}) for name in WRITE_FAULT_MODES_BY_MODEL
}
ERASE_FAULT_MODES_BY_MODEL.update({
    "NVMemory": frozenset({0}), "CFIFlash": frozenset({0}),
    "I2CEEPROM": frozenset(), "OTPMemory": frozenset(),
})


BUNDLED_STORAGE_MODELS = frozenset(WRITE_FAULT_MODES_BY_MODEL) | frozenset({
    "OTPMemory", "NVMemoryController", "GenericNvmController", "DualBankFlashView",
})


def unbundled_storage_effect_message(fault, peripheral, model):
    return ("{} on peripheral {!r} of type '{}': the type is not a bundled "
            "storage model, so the tool cannot establish that it implements "
            "the effect".format(fault, peripheral, model))


def runtime_storage_model_name(peripheral, require_write_arming=False):
    """Resolve the actual runtime model through memory aliases and controllers."""
    visited = []
    while peripheral is not None:
        if any(previous is peripheral or previous == peripheral for previous in visited):
            raise RuntimeError("cannot resolve storage model: cyclic storage reference")
        visited.append(peripheral)
        get_type = getattr(peripheral, "GetType", None)
        name = str(get_type().Name) if get_type is not None else type(peripheral).__name__
        alias = getattr(peripheral, "AliasTarget", None) if name == "NVMemory" else None
        if alias is not None:
            if require_write_arming:
                raise RuntimeError("write-fault arming is not implemented by NVMemory AliasTarget; arming properties are not forwarded")
            peripheral = alias
        elif name in ("NVMemoryController", "GenericNvmController"):
            peripheral = getattr(peripheral, "Nvm", None)
        else:
            return name
    raise RuntimeError("cannot resolve storage model: missing storage reference")


# Fault types that require full execute-mode handling in the runtime runner
# and cannot be evaluated with the fast state-simulation path.
EXECUTE_ONLY_FAULT_TYPES = {
    "bit_corruption",
    "interrupted_erase",
    "multi_sector_atomicity",
    "silent_write_failure",
    "driver_error",
    "rc_injection",
    "write_rejection",
    "write_disturb",
    "wear_leveling_corruption",
    "reset_at_time",
    "read_bit_flip",
    "command_drop",
    "instruction_skip",
    "otp_partial_program",
    "otp_stuck_bit",
    "otp_read_disturb",
    "otp_overblow",
    "otp_blow_nop",
    "timed_bit_corruption",
    "nvs_corruption",
    "i2c_nack",
    "i2c_timeout",
    "i2c_bit_flip",
    "i2c_truncated",
    "i2c_wrong_address",
}

# Fault types that can use trace replay in execute mode by default.
#
# Power-loss write cuts and interrupted erase cuts halt Phase 1 at the cut, so
# persisted-storage replay reproduces the exact pre-recovery image.  Mutated
# non-halting write faults (bit_corruption, silent_write_failure,
# write_rejection, write_disturb, wear_leveling_corruption) can change Phase-1
# control flow after the faulted write, so persisted-flash replay is not
# faithful enough for CI-default use.  The runtime keeps the specialized replay
# code paths for future explicit opt-in experiments, but the default planner
# now stays on full execute mode for those fault types.
TRACE_REPLAY_FAULT_TYPES = {
    "power_loss",
    "swap_progress",
    "security_state_erase",
    "interrupted_erase",
}

# Selectors whose completeness depends on calibration write/erase provenance.
# Keep this shared by report generation, aggregate accounting, and self-tests so
# an unavailable trace cannot produce contradictory verdicts at those layers.
TRACE_COVERAGE_FAULT_TYPES = frozenset(
    {
        "interrupted_erase",
        "multi_sector_atomicity",
        "power_loss",
        "security_state_erase",
        "swap_progress",
    }
)

# Profile name, wire code and operation kind. Renode and the host share
# these entries. A fault outside the program and erase domains has no kind.
TRANSIENT_BOOT_FAULT_CODES = frozenset({
    'i', 'f', 'tb',
})


_FAULT_TYPES = (
    ("power_loss", "w", "program"),
    ("swap_progress", "w:sp", "program"),
    # Semantic selectors dispatch as power loss with planner metadata.
    ("security_state_erase", "w:ss", "program"),
    ("bit_corruption", "b", "program"),
    ("silent_write_failure", "s", "program"),
    ("driver_error", "g", "program"),
    ("rc_injection", "x", "program"),
    ("write_disturb", "d", "program"),
    ("wear_leveling_corruption", "l", "program"),
    ("write_rejection", "r", "program"),
    ("interrupted_erase", "e", "erase"),
    ("multi_sector_atomicity", "a", "erase"),
    ("read_bit_flip", "f", None),
    ("reset_at_time", "t", None),
    ("command_drop", "k", "program"),
    ("instruction_skip", "i", None),
    ("otp_partial_program", "op", "program"),
    ("otp_stuck_bit", "os", "program"),
    ("otp_read_disturb", "od", "program"),
    ("otp_overblow", "oo", "program"),
    ("otp_blow_nop", "on", "program"),
    ("timed_bit_corruption", "tb", None),
    ("nvs_corruption", "nv", None),
    ("i2c_nack", "in", None),
    ("i2c_timeout", "it", None),
    ("i2c_bit_flip", "ib", None),
    ("i2c_truncated", "ic", None),
    ("i2c_wrong_address", "iw", None),
)
FAULT_TYPE_NAME_TO_CODE = {name: code for name, code, _ in _FAULT_TYPES}
FAULT_TYPE_CODE_TO_NAME = {code: name for name, code, _ in _FAULT_TYPES}
_OPERATION_BY_NAME = {name: kind for name, _, kind in _FAULT_TYPES}

# Labels used only when classifying or grouping results.  These are deliberately
# absent from ``FAULT_TYPE_NAME_TO_CODE`` because they are not injectable
# mechanisms and must never be accepted as sweep inputs.
CLASSIFICATION_ONLY_FAULT_TYPES = frozenset(
    {
        "bootloader_region_write",
        "phase2_fault",
        "hook_fault",
        "metadata_fault",
        "confirm_cycle",
    }
)

# Keep the public registry derived from the wire-code table.  A fault type
# cannot be advertised as implemented unless the planner can encode it.
IMPLEMENTED_FAULT_TYPES = frozenset(FAULT_TYPE_NAME_TO_CODE)
KNOWN_FAULT_TYPES = IMPLEMENTED_FAULT_TYPES | CLASSIFICATION_ONLY_FAULT_TYPES

# Fault types supported by the recovery-phase fault runner.  Keeping this
# narrower than the main registry prevents a known-but-unsupported type from
# falling through to the power-loss write mode.
PHASE2_FAULT_TYPES = frozenset(
    {
        "power_loss",
        "bit_corruption",
        "silent_write_failure",
        "driver_error",
        "rc_injection",
        "write_disturb",
        "wear_leveling_corruption",
        "write_rejection",
        "interrupted_erase",
        "multi_sector_atomicity",
        "reset_at_time",
    }
)

# Fault types a multi-fault stage can apply.  Each stage of a sequential
# multi-fault run is armed as its own type; a stage naming any other type is
# reported as an infrastructure error, never re-run as power loss.  Semantic
# power-loss selectors (``swap_progress``, ``security_state_erase``) and
# clustered bit corruption reduce to their base wire code for a stage.
MULTI_FAULT_STAGE_FAULT_TYPES = frozenset(
    {
        "power_loss",
        "bit_corruption",
        "silent_write_failure",
        "driver_error",
        "rc_injection",
        "write_disturb",
        "wear_leveling_corruption",
        "write_rejection",
        "interrupted_erase",
        "multi_sector_atomicity",
        "read_bit_flip",
    }
)


def multi_fault_stage_code(fault_type):
    """Return the multi-fault stage wire code for a single-fault result type.

    The stage code is the base wire code (``w:sp`` -> ``w``, ``b:7`` -> ``b``,
    ``i:0x100`` -> ``i``).  Unsupported codes are returned unchanged so the
    runtime can name them in its error.
    """
    raw = str(fault_type or "w").strip() or "w"
    return raw.split(":", 1)[0]


# Public peripheral mode registries.  These values mirror the open-source
# peripheral implementations and are re-exported by profile_loader for
# compatibility with existing callers.
OTP_FAULT_TYPE_CODES = {
    "otp_partial_program": 0,
    "otp_stuck_bit": 1,
    "otp_read_disturb": 2,
    "otp_overblow": 3,
    "otp_blow_nop": 4,
}

I2C_FAULT_TYPE_CODES = {
    "i2c_nack": 1,
    "i2c_timeout": 2,
    "i2c_bit_flip": 3,
    "i2c_truncated": 4,
    "i2c_wrong_address": 5,
}

TRACE_REPLAY_WIRE_CODES = frozenset(
    FAULT_TYPE_NAME_TO_CODE[name] for name in TRACE_REPLAY_FAULT_TYPES
)

_OTP_WIRE_CODE_TO_BLOW_MODE = {
    FAULT_TYPE_NAME_TO_CODE[name]: mode for name, mode in OTP_FAULT_TYPE_CODES.items()
}
_OTP_WIRE_CODES = frozenset(_OTP_WIRE_CODE_TO_BLOW_MODE)
_I2C_WIRE_CODE_TO_FAULT_TYPE = {
    FAULT_TYPE_NAME_TO_CODE[name]: mode for name, mode in I2C_FAULT_TYPE_CODES.items()
}


def _fault_type_label(code):
    """Convert a wire code (possibly compound) to a human-readable label."""
    code = str(code or "w")
    if code in FAULT_TYPE_CODE_TO_NAME:
        return FAULT_TYPE_CODE_TO_NAME[code]
    mapping = {
        "h": "hook_fault",
        "p2": "phase2",
        "pc": "phase2_chain",
        "cc": "confirm_cycle",
    }
    if code.startswith("b:"):
        return "bit_corruption_clustered"
    if code.startswith("w:ss:"):
        return FAULT_TYPE_CODE_TO_NAME["w:ss"]
    if code.startswith("m:"):
        return "metadata_{}".format(_fault_type_label(code.split(":", 1)[1]))
    if code.startswith("h:"):
        sub_type = code.rsplit(":", 1)[-1]
        sub_label = _fault_type_label(sub_type)
        return "hook_{}".format(sub_label)
    if code.startswith("p2:"):
        return "phase2_{}".format(_fault_type_label(code.rsplit(":", 1)[-1]))
    if code.startswith("pc:"):
        return "phase2_chain"
    if code.startswith("c:"):
        return "cascading_{}".format(_fault_type_label(code.rsplit(":", 1)[-1]))
    if code.startswith("cc:"):
        sub_type = code.rsplit(":", 1)[-1]
        sub_label = _fault_type_label(sub_type)
        return "confirm_{}".format(sub_label)
    if code.startswith("nv:"):
        return "nvs_corruption_variant"
    if code.startswith("mf:"):
        return "multi_fault_sequence"
    return mapping.get(code, code)


def operation_kind_for_fault_type(fault_type):
    """Return 'program', 'erase', or None for a fault type code or name."""
    raw = str(fault_type or "").strip().lower()
    if not raw or raw == "control":
        return None
    leaf = raw
    for prefix in ("m:", "h:", "p2:", "cc:", "c:"):
        if leaf.startswith(prefix):
            leaf = leaf.rsplit(":", 1)[-1]
            break
    for label_prefix in ("metadata_", "hook_", "confirm_", "cascading_", "phase2_"):
        if leaf.startswith(label_prefix):
            leaf = leaf[len(label_prefix):]
            break
    base = leaf.split(":", 1)[0]
    if base == "bit_corruption_clustered":
        base = "bit_corruption"
    name = FAULT_TYPE_CODE_TO_NAME.get(leaf) or FAULT_TYPE_CODE_TO_NAME.get(base, base)
    return _OPERATION_BY_NAME.get(name)


def operation_kind_for_row(row):
    """Prefer recorded evidence, then classify the fault type for reporting."""
    explicit = str(row.get("operation_kind") or "").strip().lower()
    if explicit:
        return explicit
    fault_type = row.get("fault_type") or row.get("fault_requested_type")
    if row.get("is_control") or fault_type == "control":
        return "control"
    evidence = row.get("mram_fault_evidence")
    if isinstance(evidence, dict) and evidence.get("operation_kind"):
        return evidence["operation_kind"]
    marginal = row.get("marginal_operations")
    if isinstance(marginal, dict):
        operations = marginal.get("operations")
        if isinstance(operations, (list, tuple)) and operations:
            first = operations[0]
            if isinstance(first, dict) and first.get("operation_kind"):
                return first["operation_kind"]
    return operation_kind_for_fault_type(fault_type) or "other"
