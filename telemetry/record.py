"""Canonical record: canonical fields with availability, plus the untouched native payload."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Dict

from .availability import Field
from .registry import CONTRACT_VERSION, FIELD_BY_NAME, canonical_for


@dataclass(frozen=True)
class CanonicalRecord:
    native_type: str
    native_payload: Dict[str, Any]           # deep copy of what the producer sent; never edited
    fields: Dict[str, Field] = field(default_factory=dict)
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self):
        unknown = set(self.fields) - set(FIELD_BY_NAME)
        if unknown:
            raise ValueError(f"fields not in the contract: {sorted(unknown)}")
        object.__setattr__(self, "native_payload", copy.deepcopy(self.native_payload))

    @property
    def canonical_type(self) -> str:
        return canonical_for(self.native_type)

    def get(self, name: str) -> Field:
        """A field the record does not hold is MISSING, never a default value."""
        from .availability import Availability
        if name not in FIELD_BY_NAME:
            raise KeyError(name)
        return self.fields.get(name, Field(Availability.MISSING))
