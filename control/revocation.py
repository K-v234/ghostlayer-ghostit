"""Revoking agents (item 9c). Two enforcement points share one decision:
  * the control service already refuses every command/poll from an endpoint whose status is 'revoked' or 'retired' (database);
  * the ingest gateway has no database, so it reads a deny list file (GHOST_GW_REVOKED_FILE, see gateway/src/revoked.rs).
`revoke` sets the status and audits it; `sync` writes every revoked endpoint into a marked block of the gateway's file and leaves any
hand-written lines (serial numbers, whole tenants, notes) alone. The file is replaced atomically, so the gateway never sees half a list."""
import os
import tempfile

BEGIN = "# BEGIN db-revoked (written by control.cli sync-revoked; edit outside these markers only)"
END = "# END db-revoked"


class RevocationError(Exception):
    pass


def db_entries(conn):
    return ["%s/%s" % (r["tenant_id"], r["endpoint_id"]) for r in
            conn.execute("SELECT tenant_id, endpoint_id FROM endpoints WHERE status = 'revoked' ORDER BY tenant_id, endpoint_id").fetchall()]


def render(existing, entries):
    """The file text with the managed block replaced (or appended) and everything else kept verbatim."""
    lines = existing.splitlines()
    block = [BEGIN] + sorted(set(entries)) + [END]
    if BEGIN in lines and END in lines and lines.index(BEGIN) < lines.index(END):
        i, j = lines.index(BEGIN), lines.index(END)
        lines = lines[:i] + block + lines[j + 1:]
    else:
        if lines and lines[-1].strip():
            lines.append("")
        lines += block
    return "\n".join(lines) + "\n"


def sync(path, entries):
    """Write the managed block into `path`. True when the file changed."""
    try:
        with open(path) as f:
            old = f.read()
    except FileNotFoundError:
        old = ""
    new = render(old, entries)
    if new == old:
        return False
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".revoked-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(new)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return True


def revoke(conn, tenant, endpoint, actor, reason=""):
    from . import commands
    if not actor:
        raise RevocationError("the name of the person revoking is required")
    row = conn.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
    if row is None:
        raise RevocationError("unknown endpoint %s/%s" % (tenant, endpoint))
    if row["status"] == "revoked":
        raise RevocationError("already revoked")
    conn.execute("UPDATE endpoints SET status = 'revoked' WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint))
    commands.audit(conn, None, tenant, endpoint, "endpoint_revoked", actor, {"previous_status": row["status"], "reason": reason[:300]})
    return row["status"]


def reinstate(conn, tenant, endpoint, actor, reason=""):
    from . import commands
    if not actor:
        raise RevocationError("the name of the person reinstating is required")
    row = conn.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
    if row is None or row["status"] != "revoked":
        raise RevocationError("endpoint is not revoked")
    conn.execute("UPDATE endpoints SET status = 'active' WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint))
    commands.audit(conn, None, tenant, endpoint, "endpoint_reinstated", actor, {"reason": reason[:300]})
