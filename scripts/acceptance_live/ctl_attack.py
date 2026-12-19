import sys
import grpc
import control_pb2 as pb
import control_pb2_grpc as rpc

CA = open("/c/ca.crt", "rb").read()
UNAV = grpc.StatusCode.UNAVAILABLE


def chan(cert=None, key=None, target="localhost:9444"):
    kw = {}
    if cert:
        kw = dict(private_key=open(key, "rb").read(), certificate_chain=open(cert, "rb").read())
    return grpc.secure_channel(target, grpc.ssl_channel_credentials(root_certificates=CA, **kw))


def rec(name, ok, detail):
    print("%s|%s|%s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def refused(name, cert=None, key=None):
    try:
        r = rpc.ControlStub(chan(cert, key)).CheckIn(pb.CheckInRequest(hostname="x"), timeout=10)
        rec(name, False, "ACCEPTED as %s/%s" % (r.tenant_id, r.endpoint_id))
    except grpc.RpcError as e:
        rec(name, e.code() == UNAV, e.code().name)


def gw_refused(name, cert, key):
    try:
        chan(cert, key, "localhost:9443").unary_unary("/ghostit.v1.Ingest/SendBatch")(b"", timeout=10)
        rec(name, False, "ACCEPTED")
    except grpc.RpcError as e:
        rec(name, e.code() == UNAV, e.code().name)


def code_of(fn):
    try:
        fn()
        return "OK"
    except grpc.RpcError as e:
        return e.code().name


mode = sys.argv[1]
if mode == "main":
    foreign = sys.argv[2]
    att = ("/c/att.crt", "/c/att.key")
    refused("no client certificate is refused", None, None)
    refused("certificate from a rogue CA claiming customer-test-001/vm-test is refused", "/c/rogue.crt", "/c/rogue.key")
    try:
        open("/c/exp.crt").close()
        refused("expired certificate (real CA) is refused by the control channel", "/c/exp.crt", "/c/exp.key")
        gw_refused("expired certificate (real CA) is refused by the gateway", "/c/exp.crt", "/c/exp.key")
    except IOError:
        print("SKIP|expired certificate tests|this openssl cannot back-date a certificate", flush=True)
    stub = rpc.ControlStub(chan(*att))
    try:
        r = stub.CheckIn(pb.CheckInRequest(hostname="vm-test", platform="linux",
                                            attributes={"tenant_id": "customer-test-001", "endpoint_id": "vm-test"}), timeout=10)
        rec("identity comes only from the certificate (request claims 001/vm-test)",
            (r.tenant_id, r.endpoint_id) == ("customer-test-003", "zz-attacker"), "server saw %s/%s" % (r.tenant_id, r.endpoint_id))
    except grpc.RpcError as e:
        rec("identity comes only from the certificate (request claims 001/vm-test)", False, e.code().name)
    try:
        n = len(stub.PollCommands(pb.PollRequest(max=10), timeout=10).commands)
        rec("another endpoint's queued commands are not delivered", n == 0, "%d command(s) delivered to the attacker" % n)
    except grpc.RpcError as e:
        rec("another endpoint's queued commands are not delivered", False, e.code().name)
    ids = ["00000000-0000-4000-8000-000000000001", "not-a-uuid"] + ([foreign] if foreign != "none" else [])
    for cid in ids:
        c = code_of(lambda: stub.ReportResult(pb.CommandResult(command_id=cid, outcome=pb.OUTCOME_SUCCEEDED, result_json="{}"), timeout=10))
        label = "a real command of another endpoint" if cid == foreign else ("a malformed id" if cid == "not-a-uuid" else "an unknown id")
        rec("reporting a result for %s is refused" % label, c == "FAILED_PRECONDITION", c)
    c = code_of(lambda: stub.ReportResult(pb.CommandResult(command_id=ids[0]), timeout=10))
    rec("a result without an outcome is refused", c == "INVALID_ARGUMENT", c)
    c = code_of(lambda: stub.CheckIn(pb.CheckInRequest(hostname="a" * 70000), timeout=10))
    rec("an oversized message (70 KB) is refused", c == "RESOURCE_EXHAUSTED", c)
    try:
        t = stub.GetTrust(pb.TrustRequest(), timeout=10)
        rec("the trust file served to any valid endpoint holds no private key", len(t.trust_file) > 0 and b"PRIVATE" not in t.trust_file + t.signature,
            "%d bytes (public key material by design)" % len(t.trust_file))
    except grpc.RpcError as e:
        rec("the trust file served to any valid endpoint holds no private key", False, e.code().name)
elif mode == "revoked":
    c = code_of(lambda: rpc.ControlStub(chan("/c/att.crt", "/c/att.key")).CheckIn(pb.CheckInRequest(hostname="x"), timeout=10))
    rec("a revoked endpoint is refused on its next request", c == "PERMISSION_DENIED", c)
