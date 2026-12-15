import json, os, sys, urllib.request, urllib.error
BASE = "http://127.0.0.1:8001"
PW = os.environ["MX_PW"]
IDS = [("PLAT", "mx-platform"), ("ADM", "mx-admin"), ("RSP", "mx-resp"), ("ANA", "mx-analyst"), ("APR", "mx-appr"), ("VWR", "mx-viewer"), ("ZZ", "mx-zz-admin")]
TOK = {}
RES = []

def call(method, path, token=None, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    h = {"Content-Type": "application/json"} if data is not None else {}
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()

def count(b):
    try:
        j = json.loads(b)
    except Exception:
        return None
    if isinstance(j, list):
        return len(j)
    if isinstance(j, dict):
        for v in j.values():
            if isinstance(v, list):
                return len(v)
    return None

def note(ok, text):
    RES.append((ok, text))
    if not ok:
        print("   FAIL:", text)

def row(label, method, path, exp, body=None, raw=None):
    codes, bodies, good = {}, {}, True
    for k, _ in IDS:
        c, b = call(method, path, TOK[k], body, raw)
        codes[k], bodies[k] = c, b
        if c not in exp.get(k, exp["*"]):
            good = False
    print("%-34s %s  %s" % (label[:34], " ".join("%s=%s" % (k, codes[k]) for k, _ in IDS), "ok" if good else "<<< UNEXPECTED"))
    note(good, "%s %s: got %s, wanted %s" % (method, path, codes, {k: sorted(v) for k, v in exp.items()}))
    return bodies

def noauth(label, method, path, body=None, tok=None):
    c, _ = call(method, path, tok, body)
    print("%-34s %s -> %s %s" % (label[:34], "bad token" if tok else "no login", c, "ok" if c == 401 else "<<< UNEXPECTED"))
    note(c == 401, "%s %s without valid login: got %s" % (method, path, c))

def main():
    for k, u in IDS:
        c, b = call("POST", "/api/auth/login", None, {"username": u, "password": PW})
        if c != 200:
            print("ABORT: login failed for %s (%s)" % (u, c)); return 2
        TOK[k] = json.loads(b)["token"]
    print("logged in as 7 throwaway identities\n")
    print("%-34s %s" % ("route", "  ".join(k for k, _ in IDS)))
    ok200 = {"*": {200}}
    deny_plat = {"PLAT": {403}, "*": {200}}
    row("alerts", "GET", "/api/alerts", deny_plat)
    inc = row("incidents", "GET", "/api/incidents", deny_plat)
    prop = row("isolation proposals", "GET", "/api/isolation/proposals", deny_plat)
    row("incident explain (unknown id)", "GET", "/api/incidents/does-not-exist/explain", {"PLAT": {403}, "*": {200, 404}})
    ep = row("endpoints", "GET", "/api/endpoints", ok200)
    ep2 = row("v2 endpoints", "GET", "/api/v2/endpoints", {"PLAT": {403}, "APR": {403}, "*": {200}})
    al = None
    st = row("stats", "GET", "/api/stats", ok200)
    row("msp customers (platform only)", "GET", "/api/msp/customers", {"PLAT": {200}, "*": {403}})
    row("audit of customer-test-001", "GET", "/api/compliance/audit/customer-test-001", {"ADM": {200}, "ZZ": {403, 404}, "*": {403}})
    row("erasure pending (operators only)", "GET", "/api/compliance/erasure/pending", {"PLAT": {200}, "*": {403}})
    row("pipeline proxy (operators only)", "GET", "/api/pipeline/stats", {"PLAT": {200, 400, 404, 502, 503}, "*": {403}})
    row("provenance overview", "GET", "/api/v2/provenance/overview", ok200)
    row("playbook unknown rule", "GET", "/api/playbook/unknown-rule", {"*": {200, 404}})
    good = {"chain": {"severity": "high", "duration_s": 125, "event_count": 9, "tactics": ["Execution"], "techniques": ["T1059"]}}
    row("causal valid chain", "POST", "/api/causal/analyze", ok200, body=good)
    row("causal bad numbers and types", "POST", "/api/causal/analyze", ok200, body={"chain": {"duration_s": "abc", "event_count": None, "tactics": "x", "techniques": [1, None], "severity": 5, "stages": "no"}})
    row("causal chain is a string", "POST", "/api/causal/analyze", {"*": {400}}, body={"chain": "x"})
    row("causal body is not json", "POST", "/api/causal/analyze", {"*": {400}}, raw=b"not json")

    print("\n-- isolation (the ZZ user is in an empty tenant) --")
    for lab, bodies in (("alerts", None), ("incidents", inc), ("proposals", prop), ("v2 endpoints", ep2)):
        if bodies is None:
            _, b = call("GET", "/api/alerts", TOK["ZZ"]); _, a = call("GET", "/api/alerts", TOK["ADM"])
            zz, adm = count(b), count(a)
        else:
            zz, adm = count(bodies["ZZ"]), count(bodies["ADM"])
        print("%-10s customer-test-001 admin sees %s, empty-tenant admin sees %s" % (lab, adm, zz))
        note(zz in (0, None) if zz is None else zz == 0, "empty tenant sees %s %s" % (zz, lab))
    sp = json.loads(st["PLAT"]).get("active_sessions"); sa = json.loads(st["ADM"]).get("active_sessions", "missing")
    print("stats active_sessions: operator sees %r, tenant admin sees %r" % (sp, sa))
    note(isinstance(sp, int) and sa is None, "active_sessions: operator %r, tenant %r" % (sp, sa))

    print("\n-- no login or bad token --")
    for lab, m, p, b in (("alerts", "GET", "/api/alerts", None), ("stats", "GET", "/api/stats", None), ("endpoints", "GET", "/api/endpoints", None),
                         ("msp customers", "GET", "/api/msp/customers", None), ("pipeline proxy", "GET", "/api/pipeline/stats", None),
                         ("provenance", "GET", "/api/v2/provenance/overview", None), ("causal", "POST", "/api/causal/analyze", good)):
        noauth(lab, m, p, b)
    noauth("stats (made-up token)", "GET", "/api/stats", None, "0" * 64)

    print("\n-- login rules --")
    for lab, u, p in (("wrong password", "mx-viewer", PW + "x"), ("unknown user", "mx-nobody", PW), ("empty body", "", "")):
        c, _ = call("POST", "/api/auth/login", None, {"username": u, "password": p})
        print("%-20s -> %s %s" % (lab, c, "ok" if c == 401 else "<<< UNEXPECTED")); note(c == 401, "login %s: %s" % (lab, c))
    for i in range(5):
        call("POST", "/api/auth/login", None, {"username": "mx-lock", "password": PW + "bad"})
    c, _ = call("POST", "/api/auth/login", None, {"username": "mx-lock", "password": PW})
    print("correct password after 5 failures -> %s (401 = locked) %s" % (c, "ok" if c == 401 else "<<< UNEXPECTED")); note(c == 401, "lockout after 5 failures: %s" % c)

    print("\n-- logout kills the session --")
    for k, _ in IDS:
        c1, _ = call("POST", "/api/auth/logout", TOK[k]); c2, _ = call("GET", "/api/stats", TOK[k])
        good2 = c1 == 200 and c2 == 401
        print("%-5s logout %s, then stats %s %s" % (k, c1, c2, "ok" if good2 else "<<< UNEXPECTED")); note(good2, "logout %s: %s then %s" % (k, c1, c2))
        TOK[k] = None
    bad = [t for o, t in RES if not o]
    print("\nMATRIX: %d checks, %d failed" % (len(RES), len(bad)))
    json.dump({"checks": len(RES), "failed": bad}, open("/tmp/role_matrix.json", "w"), indent=1)
    return 1 if bad else 0

if __name__ == "__main__":
    try:
        rc = main()
    finally:
        for k, t in TOK.items():
            if t:
                call("POST", "/api/auth/logout", t)
    sys.exit(rc)
