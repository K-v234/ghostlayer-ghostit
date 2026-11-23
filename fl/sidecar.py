"""Per-tenant federation sidecar: runs where the tenant's telemetry lives, never sends raw data, only one signed clipped update per round.

It polls the service over mTLS, verifies that the model is signed by the trusted model key BEFORE training (Client.participate),
trains locally and submits. A transport or server failure never makes it submit twice or train on an unsigned model.
Environment: FL_SERVER (localhost:9445), FL_PKI_DIR (ca.crt, client.crt, client.key), FL_SERVER_NAME (override TLS name), FL_CLIENT_ID,
FL_CLIENT_KEY_FILE (hex Ed25519 private), FL_MODEL_PUB_FILE (hex), FL_POLL_S (20), FL_TENANT, local data: FL_BOOT_EPOCH, FL_DATA_SINCE,
FL_DATA_UNTIL, FL_EXCLUDE_LABELS (attack periods never trained on), FL_DATA_BLOCK ("i/K": the i-th of K contiguous time blocks of benign windows, for simulating several customers on one machine)."""
import json
import logging
import os
import sys
import time

import grpc

_HERE = os.path.dirname(os.path.abspath(__file__))
if os.path.join(_HERE, "gen") not in sys.path:
    sys.path.insert(0, os.path.join(_HERE, "gen"))

import federation_pb2 as pb              # noqa: E402
import federation_pb2_grpc as rpc        # noqa: E402
from . import dp, features, model        # noqa: E402
from .client import Client, ClientError  # noqa: E402

log = logging.getLogger("fl-sidecar")
FINAL = (grpc.StatusCode.FAILED_PRECONDITION, grpc.StatusCode.PERMISSION_DENIED, grpc.StatusCode.INVALID_ARGUMENT)


class Sidecar:
    def __init__(self, addr, key_pem, cert_pem, ca_pem, client, data_fn, server_name=None):
        creds = grpc.ssl_channel_credentials(root_certificates=ca_pem, private_key=key_pem, certificate_chain=cert_pem)
        opts = [("grpc.ssl_target_name_override", server_name)] if server_name else []
        self.channel = grpc.secure_channel(addr, creds, options=opts)
        self.stub = rpc.FederationStub(self.channel)
        self.client, self.data_fn = client, data_fn
        self.done = set()                                   # rounds this sidecar has finished with (accepted or finally refused)

    def close(self):
        self.channel.close()

    def step(self):
        """One poll. Returns 'idle', 'accepted', 'refused: <why>', 'unavailable', or raises ClientError for an untrustworthy model."""
        try:
            r = self.stub.GetRound(pb.RoundRequest(), timeout=15)
        except grpc.RpcError as e:
            return self._rpc_error("poll", e, None)
        if not r.open or r.submitted or r.round_id in self.done:
            return "idle"
        spec, pkg = json.loads(r.spec_json), json.loads(r.package_json)
        X = self.data_fn()
        text, sig = self.client.participate(X, r.round_id, spec, pkg)       # verifies the model signature first; raises ClientError
        try:
            rep = self.stub.Submit(pb.SubmitRequest(envelope=text.encode("utf-8"), signature_hex=sig), timeout=60)
        except grpc.RpcError as e:
            return self._rpc_error("submit", e, r.round_id)
        self.done.add(r.round_id)
        log.info("round %d: update accepted (%d local windows)", r.round_id, len(X))
        return rep.status

    def _rpc_error(self, what, e, round_id):
        code = e.code()
        if code in FINAL and round_id is not None:
            self.done.add(round_id)
            log.warning("round %s: %s refused: %s", round_id, what, e.details())
            return "refused: %s" % e.details()
        if code in FINAL:
            log.warning("%s refused: %s", what, e.details())
            return "refused: %s" % e.details()
        log.warning("%s failed (%s), will retry", what, code.name)
        return "unavailable"


def local_windows(ch, tenant, boot_epoch, since, until, block, window_s=2, exclude=None):
    """Benign (unflagged) event-time windows of this tenant between since and until; block 'i/K' picks the i-th contiguous slice."""
    ids, X, flagged = features.windows(ch, tenant, window_s=window_s, boot_epoch=boot_epoch, since=since)
    keep = ~flagged
    if exclude:                                              # known attack periods (red-team labels) are never training data
        keep &= ~features.label_windows(ids, exclude, window_s)[0]
    if until is not None:
        keep &= (ids + 1) * window_s <= until
    order = [i for i in sorted(range(len(ids)), key=lambda i: ids[i]) if keep[i]]
    X = X[order]
    if block:
        i, k = (int(v) for v in block.split("/"))
        X = [b for b in __import__("numpy").array_split(X, k)][i]
    if len(X) == 0:
        raise ClientError("no local data in the selected period")
    return X


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [fl-sidecar] %(levelname)s %(message)s")
    env = os.environ.get
    pki = env("FL_PKI_DIR", "/etc/ghostit/secrets/pki")
    rd = lambda n: open(os.path.join(pki, n), "rb").read()
    hexfile = lambda p: open(p).read().strip()
    d = int(env("FL_DIM", features.DIM))
    client = Client(env("FL_CLIENT_ID"), hexfile(env("FL_CLIENT_KEY_FILE")), model.Spec(d, int(env("FL_HIDDEN", 8))), hexfile(env("FL_MODEL_PUB_FILE")),
                    dp.Budget(float(env("FL_LOCAL_BUDGET", 1e9))))
    ch = features.ClickHouse()
    ival = lambda k: int(env(k)) if env(k) else None

    excl = features.load_labels(env("FL_EXCLUDE_LABELS")) if env("FL_EXCLUDE_LABELS") else None

    def data():
        return local_windows(ch, env("FL_TENANT"), ival("FL_BOOT_EPOCH"), ival("FL_DATA_SINCE"), ival("FL_DATA_UNTIL"), env("FL_DATA_BLOCK"), exclude=excl)
    sc = Sidecar(env("FL_SERVER", "localhost:9445"), rd("client.key"), rd("client.crt"), rd("ca.crt"), client, data, env("FL_SERVER_NAME"))
    poll = int(env("FL_POLL_S", 20))
    log.info("sidecar for tenant %s polling %s every %ds", env("FL_TENANT"), env("FL_SERVER", "localhost:9445"), poll)
    while True:
        try:
            res = sc.step()
            if res not in ("idle", "unavailable"):
                log.info("result: %s", res)
        except ClientError as e:
            log.error("refusing to participate: %s", e)
        except Exception as e:
            log.error("step failed (will retry): %s", e)
        time.sleep(poll)


if __name__ == "__main__":
    main()
