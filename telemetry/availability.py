"""Field availability states and the rule that keeps a missing value from turning into a zero."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class Availability(str, Enum):
    OBSERVED = "observed"              # producer supplied a value
    OBSERVED_ZERO = "observed_zero"    # producer supplied a value and it is a genuine zero / empty
    MISSING = "missing"                # producer could supply it but this event has none
    UNSUPPORTED = "unsupported"        # this sensor/platform cannot produce it
    NOT_COLLECTED = "not_collected"    # producer can, but collection is switched off or not configured
    TRUNCATED = "truncated"            # value present but cut; value is a prefix
    PARTIAL = "partial"                # value present but known to cover only part of the activity
    DERIVED = "derived"                # computed by Ghost from other fields, not reported by the sensor
    UNEXERCISED = "unexercised"        # sensor exists but the behaviour was never triggered in the evidence, so absence proves nothing


# states that carry a value; every other state must carry None
VALUE_STATES = frozenset({Availability.OBSERVED, Availability.OBSERVED_ZERO, Availability.TRUNCATED,
                          Availability.PARTIAL, Availability.DERIVED})
NO_VALUE_STATES = frozenset(Availability) - VALUE_STATES
PROVENANCE = ("native", "adapter", "derived", "gateway")


def _is_zero(v: Any) -> bool:
    return v is False or v == 0 or v == ""


@dataclass(frozen=True)
class Field:
    state: Availability
    value: Any = None
    provenance: str = "native"
    native_name: Optional[str] = None      # where the value came from, so it stays recoverable
    note: Optional[str] = None

    def __post_init__(self):
        if self.provenance not in PROVENANCE:
            raise ValueError(f"unknown provenance {self.provenance!r}")
        if self.state in NO_VALUE_STATES and self.value is not None:
            raise ValueError(f"state {self.state.value} must not carry a value")
        if self.state in VALUE_STATES and self.value is None:
            raise ValueError(f"state {self.state.value} needs a value")
        if self.state is Availability.OBSERVED_ZERO and not _is_zero(self.value):
            raise ValueError("observed_zero needs a zero value")
        if self.state is Availability.OBSERVED and _is_zero(self.value) and self.value is not None:
            # a zero must be declared as one, so a consumer can tell it from a default
            raise ValueError("a zero value must use observed_zero")
        if self.state is Availability.DERIVED and self.provenance not in ("derived", "adapter"):
            raise ValueError("derived needs derived or adapter provenance")

    @property
    def has_value(self) -> bool:
        return self.state in VALUE_STATES


def number_or_none(f: Field) -> Optional[float]:
    """The only safe numeric read: never returns 0 for a field without a value."""
    return f.value if f.has_value and isinstance(f.value, (int, float)) and not isinstance(f.value, bool) else None
