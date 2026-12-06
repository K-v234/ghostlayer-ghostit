"""R015 and public certificates. Run: python3 detection/test_rules_pem.py"""
import importlib.util, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rules_pem", os.path.join(HERE, "rules.py"))
R = importlib.util.module_from_spec(spec); sys.modules["rules_pem"] = R; spec.loader.exec_module(R)
ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1
def ev(comm, type_, file_, pid=7, ts=0):
    return {"comm": comm, "type": type_, "file": file_, "pid": pid, "ts": ts}
def one(e):
    d = R.check_event(e); return d.rule_id if d else None

# public certificates are not credentials, even when only the file name is known
check(one(ev("pip", "read", "cacert.pem")) != "R015", "pip reading cacert.pem")
check(one(ev("git-remote-http", "open", "/etc/ssl/certs/ssl-cert-snakeoil.pem")) != "R015", "snakeoil certificate")
check(one(ev("docker-compose", "lsm_open", "/etc/ssl/certs/vTrus_Root_CA.pem")) != "R015", "CA certificate")
check(one(ev("python3", "read", "Turkey_Root_CA.pem")) != "R015", "a CA name containing 'key' inside a word")
# a .pem whose name says it is a key still alerts
check(one(ev("python3", "read", "/home/u/server-key.pem")) == "R015", "server-key.pem")
check(one(ev("python3", "read", "/home/u/privkey.pem")) == "R015", "privkey.pem")
check(one(ev("python3", "read", "/home/u/api_secret.pem")) == "R015", "api_secret.pem")
# unchanged patterns
check(one(ev("cat", "read", "/etc/shadow")) == "R015", "shadow still alerts")
check(one(ev("sshd", "read", "/home/u/.env")) == "R015", ".env still alerts")
check(one(ev("python3", "read", "/home/u/id_rsa")) == "R015", "id_rsa still alerts")
print("test_rules_pem: %d checks OK" % ok)
