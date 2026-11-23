import sys, os, re
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.py")
s = open(path, encoding="utf-8").read()
a = s.index("    # R003"); b = s.index("    # R005")
src = "class Detection:\n    def __init__(self, **k): self.rule_id = k.get('rule_id')\ndef f(type_, comm, daddr, dport, event):\n" + s[a:b] + "    return None\n"
ns = {}; exec(src, ns); f = ns["f"]
ok = 0
def r(comm, d, p):
    x = f("connect", comm, d, p, {}); return x.rule_id if x else None
def chk(got, want, msg):
    global ok
    if got != want: print("FAIL:", msg, got, want); sys.exit(1)
    ok += 1
chk(r("bash","1.2.3.4",4444),"R003","reverse shell port")
chk(r("docker-proxy","172.18.0.9",9001),None,"docker-proxy into bridge")
chk(r("docker-proxy","8.8.8.8",9001),"R003","docker-proxy public")
chk(r("docker-proxy","172.40.0.1",9001),"R003","172.40 is public")
chk(r("docker-proxy","172.32.0.1",9001),"R003","172.32 is public")
chk(r("docker-proxy","172.15.0.1",9001),"R003","172.15 public")
chk(r("docker-proxy","172.16.0.1",9001),None,"172.16 private")
chk(r("docker-proxy","172.31.255.1",9001),None,"172.31 private")
chk(r("docker-proxy","172.18.0.9",4444),None,"docker-proxy bridge any port")
chk(r("bash","172.18.0.9",4444),"R003","only docker-proxy exempt")
chk(r("python3","127.0.0.11",53),None,"docker dns loopback")
chk(r("python3","127.5.5.5",80),None,"whole 127/8")
chk(r("python3","203.0.113.5",443),"R004","interpreter external")
chk(r("python3","172.18.0.9",8000),None,"stack service pipeline")
chk(r("python3","172.18.0.14",5432),None,"stack service postgres")
chk(r("node","172.18.0.17",8123),None,"stack service clickhouse")
chk(r("python3","172.18.0.5",9092),None,"stack service redpanda")
chk(r("python3","172.18.0.5",6379),None,"stack service redis")
chk(r("python3","172.18.0.9",9000),None,"stack service pipeline tcp")
chk(r("python3","172.18.0.9",22),"R004","bridge other port still alerts")
chk(r("python3","8.8.8.8",8000),"R004","stack port on public address alerts")
chk(r("python3","172.40.0.1",8000),"R004","172.40 is public")
chk(r("python3","10.0.0.5",8000),"R004","non-bridge private still alerts")
chk(r("python3","172.15.0.1",5432),"R004","172.15 is public")
chk(r("python3","172.32.0.1",5432),"R004","172.32 is public")
chk(r("node","::1",80),None,"ipv6 loopback")
chk(f("open","python3","203.0.113.5",443,{}),None,"non-connect")
print("OK", ok)
