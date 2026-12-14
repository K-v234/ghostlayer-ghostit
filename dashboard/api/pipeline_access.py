"""Access rule for the dashboard's pipeline proxy (/api/pipeline/*).
The pipeline's chains, stats, cortex, explain and timeline data are fleet-wide and carry no tenant, so only platform operators may read
them (tenant users get 403 rather than another tenant's data). The proxy is read-only: the pipeline's destructive endpoint (rollback)
is not reachable from the dashboard, and a path may not contain empty, dot or encoded segments, so it cannot be steered to another
pipeline route."""
import re

from fastapi import HTTPException

import authz

ALLOWED = {"chains", "explain", "guided-action", "identity-risk", "timeline", "stats", "cortex", "insurance-report"}
_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")


def authorize(session, path, method):
    """Raises HTTPException unless this session may call this proxied path with this method."""
    if not authz.is_platform(session):
        raise HTTPException(403, "this action requires a platform operator")
    if method != "GET":
        raise HTTPException(405, "the pipeline proxy is read-only")
    segs = path.split("/")
    if not all(_SEGMENT.match(s) for s in segs):
        raise HTTPException(404, "unknown pipeline path")
    if segs[0] not in ALLOWED:
        raise HTTPException(404, "unknown pipeline path")
