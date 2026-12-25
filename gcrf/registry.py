"""WI-GC-01: the central action registry.

An action may be advertised by an adapter only when the registry holds a COMPLETE spec for (component, action type):
  - an executor that really exists (the adapter's run_action handles it; a test proves it),
  - the preconditions every capsule using it must check (implemented by the adapter),
  - a defined rollback or compensation,
  - a test that exercises it (path of the test file).
Adapters call `advertised()` from supported_actions(), so a declared-but-unfinished action is dropped, never offered to a capsule.
`PLANNED` records actions that are named in capsules or plans but have no executor yet: they are listed so nobody mistakes them
for supported, and gcrf/test_registry.py fails if one of them is advertised.
This module executes nothing and changes no state."""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ActionSpec:
    component: str
    action: str
    executor: str                      # name of the adapter method that performs it (documentation + checked by tests)
    required_preconditions: frozenset  # a capsule using this action must list all of them
    rollback: str                      # what undoes or compensates it; "none_required: <why>" only with a reason
    test_ref: str                      # test file that exercises it
    witnesses: frozenset = field(default_factory=frozenset)   # witnesses a capsule should require (at least one not the repaired component)

    def problems(self):
        out = []
        if not self.executor:
            out.append("no executor")
        if not self.required_preconditions:
            out.append("no preconditions")
        if not self.rollback:
            out.append("no rollback or compensation")
        if not self.test_ref:
            out.append("no test")
        return out


class ActionRegistry:
    def __init__(self):
        self._specs = {}

    def register(self, spec):
        bad = spec.problems()
        if bad:
            raise ValueError("incomplete action spec %s/%s: %s" % (spec.component, spec.action, ", ".join(bad)))
        self._specs[(spec.component, spec.action)] = spec

    def spec(self, component, action):
        return self._specs.get((component, action))

    def advertised(self, component, declared):
        """The subset of `declared` that has a complete spec for this component."""
        return {a for a in declared if (component, a) in self._specs}

    def all(self):
        return dict(self._specs)


REGISTRY = ActionRegistry()

REGISTRY.register(ActionSpec(
    component="endpoint_agent", action="restart_collector", executor="EndpointAdapter.run_action",
    required_preconditions=frozenset({"agent_reachable", "restart_allowed_by_policy"}),
    rollback="none_required: restarting the collector changes no data; a failed restart escalates (adapter.rollback)",
    test_ref="gcrf/test_endpoint.py",
    witnesses=frozenset({"collector_attached", "fresh_telemetry", "channel_roundtrip"}),
))

# Named somewhere but NOT executable. Not advertised. Moving one out of this list means writing its executor, rollback and test first.
PLANNED = {
    ("pipeline_consumer", "restart_consumer"): "no executor: needs a command path to the consumer's container; WI-GC-03",
    ("pipeline_consumer", "pause_deep_lane"): "no executor; pausing a lane needs the no-gap proof first; WI-GC-03",
    ("pipeline_consumer", "replay_from_committed"): "no executor; needs offset checkpoint and no-gap verification; WI-GC-03",
}
