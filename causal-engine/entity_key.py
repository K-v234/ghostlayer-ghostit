"""One entity key for Cortex and everything downstream.
A key built by detection looks like tenant:machine:boot:pid:start_ns, so two endpoints (or two boots) that reuse a PID never share
state. A bare int stays the legacy key pid:<n>. Anything already a string is used as given."""


def entity_id(pid) -> str:
    return pid if isinstance(pid, str) else f"pid:{pid}"


def scope_of(event: dict) -> str:
    """tenant:machine:boot of an event, or '' for a legacy event that carries none of them (WI-CA-01).
    A pid is only unique inside one boot of one machine of one tenant, so every graph key starts from this."""
    c, m, b = (str(event.get(k) or "") for k in ("customer_id", "machine_id", "boot_id"))
    return f"{c}:{m}:{b}" if (c or m or b) else ""


def process_key(event: dict, pid=None) -> str:
    """tenant:machine:boot:pid:start_ns (same shape detection builds); legacy pid:<n> when the event has no scope."""
    pid = event.get("pid", 0) if pid is None else pid
    sc = scope_of(event)
    if not sc:
        return entity_id(pid)
    return f"{sc}:{pid}:{event.get('proc_start_ns') or 0}"


def proc_node_id(event: dict, pid=None) -> str:
    """Graph node id of a process: proc:<tenant:machine:boot:pid:start> or, for a legacy event with no scope, proc:<pid> as before."""
    pid = event.get("pid", 0) if pid is None else pid
    return f"proc:{process_key(event, pid)}" if scope_of(event) else f"proc:{pid}"
