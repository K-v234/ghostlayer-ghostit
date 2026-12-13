"""One entity key for Cortex and everything downstream.
A key built by detection looks like tenant:machine:boot:pid:start_ns, so two endpoints (or two boots) that reuse a PID never share
state. A bare int stays the legacy key pid:<n>. Anything already a string is used as given."""


def entity_id(pid) -> str:
    return pid if isinstance(pid, str) else f"pid:{pid}"
