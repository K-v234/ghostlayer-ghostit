"""Command-channel service: mTLS gRPC on its own port, separate from the telemetry gateway.

Security properties:
  * the agent's tenant and endpoint come only from its certificate's SPIFFE URI SAN;
  * this service holds NO signing key: it can only deliver commands that were already signed at enqueue time;
  * revoked or retired endpoints are refused; every delivery and every result lands in command_audit;
  * message sizes, concurrency and result sizes are bounded.
Environment: GHOST_CTL_LISTEN (0.0.0.0:9444), GHOST_CTL_PKI_DIR, GHOST_CTL_TRUST_DOMAIN (ghostit.local),
GHOST_CTL_POLL_S (5), GHOST_CTL_ALIVE_FILE."""
import hashlib
import logging
import os
import re
import threading
import time
from concurrent import futures

import grpc

import control_pb2 as pb
import control_pb2_grpc as rpc
import ghostit_db
import ghost_otel
import stores
from . import commands, liveness

log = logging.getLogger("control")
MAX_POLL = 10
MAX_TRUST = 512 * 1024
OUTCOMES = {pb.OUTCOME_SUCCEEDED: "succeeded", pb.OUTCOME_FAILED: "failed", pb.OUTCOME_REJECTED: "rejected"}


def _name(s, limit=256):
    return (s or "")[:limit]


class Deny(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


class Servicer(rpc.ControlServicer):
    def __init__(self, trust_domain=None, poll_s=None):
        self.domain = trust_domain or os.environ.get("GHOST_CTL_TRUST_DOMAIN", "ghostit.local")
        self.poll_s = int(poll_s or os.environ.get("GHOST_CTL_POLL_S", 5))
        self._pat = re.compile(r"^spiffe://%s/tenant/([A-Za-z0-9._-]{1,128})/endpoint/([A-Za-z0-9._-]{1,128})$" % re.escape(self.domain))

    def _identity(self, context):
        ac = context.auth_context()
        sans = [s.decode("utf-8", "replace") for s in ac.get("x509_subject_alternative_name", [])]
        ids = [m.groups() for m in (self._pat.match(s) for s in sans) if m]
        if len(ids) != 1:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "client certificate carries no single Ghost IT identity")
        pem = (ac.get("x509_pem_cert") or [b""])[0]
        fp = None
        if pem:
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            fp = x509.load_pem_x509_certificate(bytes(pem)).fingerprint(hashes.SHA256()).hex()
        return ids[0][0], ids[0][1], fp

    @staticmethod
    def _db(context, fn):
        try:
            return fn()
        except Deny as d:
            context.abort(d.code, d.message)
        except Exception as e:                       # a database failure must look like "try again", never like success
            log.error("database error: %s", e)
            context.abort(grpc.StatusCode.UNAVAILABLE, "temporarily unavailable")

    def _live(self, conn, tenant, endpoint):
        row = conn.execute("SELECT status FROM endpoints WHERE tenant_id = %s AND endpoint_id = %s", (tenant, endpoint)).fetchone()
        if row and row["status"] in ("revoked", "retired"):
            commands.audit(conn, None, tenant, endpoint, "refused", "agent", {"reason": "endpoint is " + row["status"]})
            conn.commit()                            # keep the audit row although this request now fails
            raise Deny(grpc.StatusCode.PERMISSION_DENIED, "endpoint is " + row["status"])

    def CheckIn(self, request, context):
        tenant, endpoint, fp = self._identity(context)

        def go():
            with ghostit_db.connect() as c:
                self._live(c, tenant, endpoint)
                attrs = {str(k)[:64]: str(v)[:256] for k, v in list(request.attributes.items())[:16]}
                stores.upsert_endpoint(c, tenant, endpoint, _name(request.hostname), _name(request.platform, 32),
                                       _name(request.agent_version, 64), fp, attrs)
                commands.audit(c, None, tenant, endpoint, "checkin", "agent", {"fingerprint": fp})
        self._db(context, go)
        return pb.CheckInReply(tenant_id=tenant, endpoint_id=endpoint, server_time_ns=time.time_ns(), poll_interval_s=self.poll_s)

    def PollCommands(self, request, context):
        tenant, endpoint, _ = self._identity(context)
        limit = min(request.max or MAX_POLL, MAX_POLL)

        def go():
            with ghostit_db.connect() as c:
                self._live(c, tenant, endpoint)
                stores.touch_endpoint(c, tenant, endpoint)
                return commands.claim(c, tenant, endpoint, limit)
        rows = self._db(context, go)
        return pb.PollReply(commands=[pb.Command(command_id=str(r["command_id"]), envelope=r["envelope"].encode("utf-8"),
                                                 signature=bytes.fromhex(r["signature"]), signer=r["signer"]) for r in rows])

    def GetTrust(self, request, context):
        self._identity(context)                      # any endpoint with a valid certificate; the file is public key material
        base = os.environ.get("GHOST_CTL_TRUST_FILE", "/etc/ghostit/trust/command_trust.json")
        try:
            with open(base, "rb") as f:
                data = f.read(MAX_TRUST + 1)
            with open(base + ".trust.sig", "rb") as f:
                sig = f.read(MAX_TRUST + 1)
        except OSError as e:
            log.error("trust file not readable: %s", e)
            context.abort(grpc.StatusCode.NOT_FOUND, "no trust file published")
        if len(data) > MAX_TRUST or len(sig) > MAX_TRUST:
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "trust file too large")
        return pb.TrustReply(trust_file=data, signature=sig)

    def ReportResult(self, request, context):
        tenant, endpoint, _ = self._identity(context)
        outcome = OUTCOMES.get(request.outcome)
        if outcome is None:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "outcome is required")

        def go():
            with ghostit_db.connect() as c:
                self._live(c, tenant, endpoint)
                return commands.complete(c, tenant, endpoint, request.command_id, outcome, request.result_json)
        res = self._db(context, go)
        if res == "refused":
            context.abort(grpc.StatusCode.FAILED_PRECONDITION, "no command of yours is awaiting a result with that id")
        return pb.ResultAck(recorded=True)


def build_server(key_pem, cert_pem, ca_pem, listen, servicer=None, workers=8):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers), maximum_concurrent_rpcs=64,
                         options=[("grpc.max_receive_message_length", 65536), ("grpc.max_send_message_length", 1 << 20)],
                         interceptors=ghost_otel.grpc_interceptors())
    rpc.add_ControlServicer_to_server(servicer or Servicer(), server)
    creds = grpc.ssl_server_credentials([(key_pem, cert_pem)], root_certificates=ca_pem, require_client_auth=True)
    port = server.add_secure_port(listen, creds)
    return server, port


def _housekeeping(alive):
    while True:
        try:
            with ghost_otel.span("control.housekeeping") as sp, ghostit_db.connect() as c:
                n = commands.expire(c)
                silent = liveness.raise_silent_alerts(c)
                opened, closed = liveness.sync_incidents(c)
                if sp is not None:
                    sp.set_attribute("expired", n)
                    sp.set_attribute("silent_alerts", silent)
                    sp.set_attribute("incidents_opened", opened)
                    sp.set_attribute("incidents_closed", closed)
            if silent:
                log.warning("agent silence alert(s) raised: %d", silent)
            if opened or closed:
                log.info("liveness incidents: opened %d, closed %d", opened, closed)
            if n:
                log.info("expired %d command(s)", n)
        except Exception as e:
            log.error("housekeeping failed (will retry): %s", e)
        try:
            open(alive, "w").write(str(time.time()))
        except OSError:
            pass
        time.sleep(15)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [control] %(levelname)s %(message)s")
    ghost_otel.init("ghostit-control")
    pki = os.environ.get("GHOST_CTL_PKI_DIR", "/etc/ghostit/secrets/pki")
    rd = lambda n: open(os.path.join(pki, n), "rb").read()
    server, port = build_server(rd("gateway.key"), rd("gateway.crt"), rd("ca.crt"), os.environ.get("GHOST_CTL_LISTEN", "0.0.0.0:9444"))
    server.start()
    threading.Thread(target=_housekeeping, args=(os.environ.get("GHOST_CTL_ALIVE_FILE", "/tmp/control-alive"),), daemon=True).start()
    log.info("Command channel listening on port %s (mTLS, client identity from certificate, no signing key held here)", port)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
