"""Entity-score aggregators over per-feature z values. Pure functions, no I/O.

FROZEN BEFORE ANY EVALUATION (M4.1d, owner decision 31 Dec 2026): exactly these three candidates, no search, no tuning.
  a_f        = min(z_f / 3, 1) for a feature f whose tracker is warmed up (the live normalisation).
  live_mean  = reference only: mean of a_f over warmed features, counting every warmed feature (unobserved cells read as 0, constant-zero features dilute the mean) = the live entity score.
  masked     = W8b: mean of a_f over features that are warmed AND observed AND informative. Informative = the value now is non-zero, or this entity's tracker has seen a non-zero value
               (a feature that has always been zero and is zero now carries no information and is left out of the denominator; a first non-zero value is NOT masked).
  max_z      = max of a_f over warmed and observed features.
  top3       = mean of the three largest a_f over warmed and observed features (fewer than three: the mean of those available).
A candidate returns None (UNSCORABLE) when no feature qualifies. None is never 0 and never benign."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

CLIP = 3.0
TOP_K = 3
CANDIDATES = ("masked", "max_z", "top3")


@dataclass(frozen=True)
class Cell:
    z: float
    warm: bool
    observed: bool
    informative: bool


def a_of(z: float) -> float:
    return min(z / CLIP, 1.0)


def live_mean(cells: Sequence[Cell]) -> float:
    xs = [a_of(c.z) for c in cells if c.warm]
    return sum(xs) / max(len(xs), 1)


def masked(cells: Sequence[Cell]) -> Optional[float]:
    xs = [a_of(c.z) for c in cells if c.warm and c.observed and c.informative]
    return (sum(xs) / len(xs)) if xs else None


def max_z(cells: Sequence[Cell]) -> Optional[float]:
    xs = [a_of(c.z) for c in cells if c.warm and c.observed]
    return max(xs) if xs else None


def top3(cells: Sequence[Cell]) -> Optional[float]:
    xs = sorted((a_of(c.z) for c in cells if c.warm and c.observed), reverse=True)[:TOP_K]
    return (sum(xs) / len(xs)) if xs else None


FUNCS = {"masked": masked, "max_z": max_z, "top3": top3}
