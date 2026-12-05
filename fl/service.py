"""Federated learning service: mTLS gRPC (same trust model as the command channel) plus the round scheduler.

  * the participant's tenant comes only from its certificate's SPIFFE URI SAN;
  * an update is only counted if its signing key is registered for THAT tenant (certificate identity and signing identity are bound);
  * the model package is sent as the signed statement; the sidecar verifies it before training; the update is verified before counting;
  * every refusal is recorded in fl_events (reason, round, client) and returned to the caller;
  * message sizes and concurrency are bounded; a database failure looks like "try again", never like success.
Environment: FL_LISTEN (0.0.0.0:9445), FL_PKI_DIR (gateway.key, gateway.crt, ca.crt), FL_TRUST_DOMAIN (ghostit.local),
FL_MODEL_KEY_FILE (hex Ed25519 private key that signs model versions), FL_REFERENCE_FILE (+ .sig.json), FL_REFERENCE_PUB_FILE (hex),
FL_HIDDEN (8), scheduler: FL_INTERVAL_S (3600), FL_WINDOW_S (600), FL_MIN_CLIENTS (3), FL_PRIVACY (central|none), FL_EPOCHS (3), FL_LR (0.05)."""
import json
import logging
import math
import os
import re
import sys
import threading
import time
from concurrent import futures

import grpc

_HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.join(_HERE, "gen") not in sys.path:
    sys.path.insert(0, os.path.join(_HERE, "gen"))

import federation_pb2 as pb              # noqa: E402
import federation_pb2_grpc as rpc        # noqa: E402
import ghostit_db                        # noqa: E402
from . import protocol, refstore, model  # noqa: E402
from .server import Refused, Server      # noqa: E402

log = logging.getLogger("fl")
MAX_MESSAGE = int(os.environ.get("FL_MAX_MESSAGE", 8 << 20))


class Deny(Exception):
    def __init__(self, code, message):
        self.code, self.message = code, message


def _code_for(reason):
    if reason.startswith(("unknown or revoked", "bad signature")):
        return grpc.StatusCode.PERMISSION_DENIED
    if reason.startswith(("malformed", "undecodable", "non-finite", "implausible", "update norm")):
        return grpc.StatusCode.INVALID_ARGUMENT
    return grpc.StatusCode.FAILED_PRECONDITION                # round not open, duplicate, different base model, privacy parameters differ


class Servicer(rpc.FederationServicer):
    def __init__(self, fed, trust_domain=None):
        self.fed = fed
        self.domain = trust_domain or os.environ.get("FL_TRUST_DOMAIN", "ghostit.local")
        self._pat = re.compile(r"^spiffe://%s/tenant/([A-Za-z0-9._-]{1,128})/endpoint/([A-Za-z0-9._-]{1,128})$" % re.escape(self.domain))

    def _tenant(self, context):
        sans = [s.decode("utf-8", "replace") for s in context.auth_context().get("x509_subject_alternative_name", [])]
        ids = [m.groups() for m in (self._pat.match(s) for s in sans) if m]
        if len(ids) != 1:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "client certificate carries no single Ghost IT identity")
        return ids[0][0]

    @staticmethod
    def _db(context, fn):
        try:
            return fn()
        except Deny as d:
            context.abort(d.code, d.message)
        except Refused as r:
            context.abort(_code_for(str(r)), str(r))
        except Exception as e:                        # a database or internal failure must look like "try again", never like success
            log.error("internal error: %s", e)
            context.abort(grpc.StatusCode.UNAVAILABLE, "temporarily unavailable")

    def GetRound(self, request, context):
        tenant = self._tenant(context)

        def go():
            with ghostit_db.connect() as c:
                if c.execute("SELECT 1 FROM fl_clients WHERE tenant_id = %s AND status = 'active'", (tenant,)).fetchone() is None:
                    raise Deny(grpc.StatusCode.PERMISSION_DENIED, "tenant is not enrolled in federation")
                rd = c.execute("SELECT round_id, base_sha256, spec FROM fl_rounds WHERE state = 'open' ORDER BY round_id DESC LIMIT 1").fetchone()
                if rd is None:
                    return None
                done = c.execute("SELECT 1 FROM fl_updates u JOIN fl_clients cl USING (client_id) WHERE u.round_id = %s AND cl.tenant_id = %s",
                                 (rd["round_id"], tenant)).fetchone() is not None
            m = self.fed.latest_model()
            if m["sha256"] != rd["base_sha256"]:
                raise Deny(grpc.StatusCode.UNAVAILABLE, "round is being closed, try again")
            return rd, m, done
        got = self._db(context, go)
        if got is None:
            return pb.RoundReply(open=False)
        rd, m, done = got
        pkg = {"statement": m["statement"], "signature": m["signature"], "params": m["params"].tolist(),
               "norm_mean": m["norm_mean"].tolist(), "norm_std": m["norm_std"].tolist()}
        return pb.RoundReply(open=True, round_id=rd["round_id"], spec_json=json.dumps(dict(rd["spec"], base_sha256=rd["base_sha256"])),
                             package_json=json.dumps(pkg), model_version=m["version"], submitted=done)

    def Submit(self, request, context):
        tenant = self._tenant(context)
        sig = request.signature_hex
        if len(sig) > 256 or len(request.envelope) > MAX_MESSAGE:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "oversized")
        try:
            text = request.envelope.decode("utf-8")
        except UnicodeDecodeError:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "envelope is not UTF-8")

        def go():
            try:
                obj = json.loads(text)
                client = obj.get("client_id") if isinstance(obj, dict) else None
            except ValueError:
                client = None
            if isinstance(client, str):
                with ghostit_db.connect() as c:
                    row = c.execute("SELECT tenant_id FROM fl_clients WHERE client_id = %s", (client[:128],)).fetchone()
                    if row is not None and row["tenant_id"] != tenant:
                        c.execute("INSERT INTO fl_events (event, client_id, detail) VALUES ('identity_mismatch', %s, %s)",
                                  (client[:128], ghostit_db_json({"certificate_tenant": tenant, "key_tenant": row["tenant_id"]})))
                        c.commit()                       # keep the audit row although this request now fails
                        raise Deny(grpc.StatusCode.PERMISSION_DENIED, "this signing key does not belong to your tenant")
            return self.fed.submit(text, sig)
        return pb.SubmitReply(status=self._db(context, go))


def ghostit_db_json(obj):
    from psycopg.types.json import Jsonb
    return Jsonb(obj)


def build_server(servicer, key_pem, cert_pem, ca_pem, listen, workers=8):
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers), maximum_concurrent_rpcs=64,
                         options=[("grpc.max_receive_message_length", MAX_MESSAGE), ("grpc.max_send_message_length", 64 << 20)])
    rpc.add_FederationServicer_to_server(servicer, server)
    creds = grpc.ssl_server_credentials([(key_pem, cert_pem)], root_certificates=ca_pem, require_client_auth=True)
    port = server.add_secure_port(listen, creds)
    return server, port


# ---- rounds on a schedule ---------------------------------------------------------------------------------
class Scheduler:
    """tick() decides, from the database clock only: close the open round when every enrolled tenant has submitted or the window ran out,
    or open a new one when the interval since the last round has passed and enough participants are enrolled."""

    def __init__(self, fed, interval_s=3600, window_s=600, min_clients=3, privacy="central", epochs=3, lr=0.05, connect=None):
        self.fed, self.interval_s, self.window_s, self.min_clients = fed, interval_s, window_s, min_clients
        self.privacy, self.epochs, self.lr = privacy, epochs, lr
        self._connect = connect or ghostit_db.connect

    def tick(self):
        with self._connect() as c:
            active = c.execute("SELECT count(*) AS n FROM fl_clients WHERE status = 'active'").fetchone()["n"]
            op = c.execute("SELECT r.round_id, extract(epoch FROM now() - r.opened_at) AS age, "
                           "(SELECT count(*) FROM fl_updates u WHERE u.round_id = r.round_id) AS n FROM fl_rounds r WHERE r.state = 'open' "
                           "ORDER BY r.round_id DESC LIMIT 1").fetchone()
            last = c.execute("SELECT extract(epoch FROM now() - max(coalesce(closed_at, opened_at))) AS s FROM fl_rounds").fetchone()["s"]
        if op is not None:
            if op["n"] >= active or op["age"] >= self.window_s:
                res = self.fed.close_round(op["round_id"])
                log.info("round %s %s: %s", op["round_id"], res["state"], res.get("reason") or res.get("privacy"))
                return res
            return None
        if last is not None and last < self.interval_s:
            return None
        if active < self.min_clients:
            return None
        rid = self.fed.open_round(epochs=self.epochs, lr=self.lr, min_clients=self.min_clients, privacy=self.privacy)
        log.info("round %s opened (%d participants enrolled)", rid, active)
        return {"state": "opened", "round_id": rid}


def _read(path):
    return open(path, "rb").read()


def _hexfile(path):
    return open(path).read().strip()


def check_privacy_mode(mode, allow_none=False):
    """Differential privacy on every round is a product requirement (Tech Spec 10.2): 'none' only with an explicit test flag."""
    if mode not in ("central", "none"):
        raise SystemExit("FL_PRIVACY must be 'central' or 'none', got %r" % (mode,))
    if mode == "none" and not allow_none:
        raise SystemExit("refusing to start: FL_PRIVACY=none disables differential privacy (set FL_ALLOW_NO_PRIVACY=1 only for benchmarks)")
    return mode


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [fl] %(levelname)s %(message)s")
    env = os.environ.get
    ds, sig = refstore.load(env("FL_REFERENCE_FILE", "/etc/ghostit/secrets/fl/reference.npz"))
    fed = Server(model.Spec(int(ds.X.shape[1]), int(env("FL_HIDDEN", 8))), ds, sig, _hexfile(env("FL_REFERENCE_PUB_FILE", "/etc/ghostit/secrets/fl/reference.pub")),
                 _hexfile(env("FL_MODEL_KEY_FILE", "/etc/ghostit/secrets/fl/model.key")),
                 model_signer=env("FL_MODEL_SIGNER", "ghost-fl-model-key-1"))
    check_privacy_mode(env("FL_PRIVACY", "central"), env("FL_ALLOW_NO_PRIVACY", "") == "1")
    fed.init_model()
    pki = env("FL_PKI_DIR", "/etc/ghostit/secrets/pki")
    rd = lambda n: open(os.path.join(pki, n), "rb").read()
    server, port = build_server(Servicer(fed), _read(env("FL_TLS_KEY_FILE") or os.path.join(pki, "gateway.key")),
                           _read(env("FL_TLS_CERT_FILE") or os.path.join(pki, "gateway.crt")), rd("ca.crt"), env("FL_LISTEN", "0.0.0.0:9445"))
    server.start()
    sched = Scheduler(fed, int(env("FL_INTERVAL_S", 3600)), int(env("FL_WINDOW_S", 600)), int(env("FL_MIN_CLIENTS", 3)), env("FL_PRIVACY", "central"),
                      int(env("FL_EPOCHS", 3)), float(env("FL_LR", 0.05)))
    alive = env("FL_ALIVE_FILE", "/tmp/fl-alive")

    def loop():
        while True:
            try:
                sched.tick()
            except Exception as e:
                log.error("scheduler tick failed (will retry): %s", e)
            try:
                open(alive, "w").write(str(time.time()))
            except OSError:
                pass
            time.sleep(int(env("FL_TICK_S", 5)))
    threading.Thread(target=loop, daemon=True).start()
    log.info("Federation service listening on port %s (mTLS, tenant from certificate; model key held here, reference verified at start)", port)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
