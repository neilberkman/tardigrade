"""Predicates in reference_state_atomicity control state expectations."""

import re
from typing import Any


_PREDICATE_KEYS = frozenset({"$any", "$ignore", "$pattern", "$in", "$not_in"})


def is_predicate_dict(value: Any) -> bool:
    return isinstance(value, dict) and any(
        isinstance(key, str) and key.startswith("$") for key in value
    )


def validate_expected_value(value: Any, context: str, *, profile: bool = False) -> None:
    """Validate predicates recursively, preserving each caller's diagnostic order."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            validate_expected_value(item, f"{context}[{index}]", profile=profile)
        return
    if not isinstance(value, dict):
        return
    if not is_predicate_dict(value):
        keys = value if profile else sorted(value, key=str)
        for key in keys:
            validate_expected_value(value[key], f"{context}.{key}", profile=profile)
        return

    def error(reason: str, *, field: str = "", runtime: str = "") -> ValueError:
        if profile:
            path = f"{context}.{field}" if field else context
            return ValueError(f"{path}: {reason}")
        return ValueError(f"reference_state_atomicity {context} {runtime or reason}")

    fields = sorted(
        str(key) for key in value if not (isinstance(key, str) and key.startswith("$"))
    )
    if fields:
        raise error("cannot mix predicate keys with field(s): " + ", ".join(fields))
    unknown = sorted(set(value) - _PREDICATE_KEYS)
    if unknown:
        reason = "unknown predicate key(s): " + ", ".join(unknown)
        raise error(reason, runtime="has " + reason)
    for key in ("$any", "$ignore"):
        if key in value:
            if value[key] is not True or len(value) != 1:
                raise error(f"predicate {key!r} must be True and sole key")
            return
    if "$pattern" in value:
        pattern = value["$pattern"]
        if not isinstance(pattern, str) or not pattern:
            raise error(
                "expected non-empty regex", field="$pattern",
                runtime="predicate '$pattern' must be a non-empty string",
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            raise error(
                f"invalid regex: {exc}", field="$pattern",
                runtime=f"predicate '$pattern' is invalid: {exc}",
            ) from exc
    for key in ("$in", "$not_in"):
        if key in value and (not isinstance(value[key], list) or not value[key]):
            raise error(
                "expected non-empty list", field=key,
                runtime=f"predicate {key!r} must be a non-empty list",
            )
