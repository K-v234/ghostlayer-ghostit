"""SIEM-02: syslog over TLS verifies the server certificate. Run: python3 integrations/siem/test_siem_tls.py"""
import os, ssl, subprocess, sys, tempfile, threading, socket
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import siem_exporter as S

d = tempfile.mkdtemp()
def mk(name, cn):
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",f"{d}/{name}.key","-out",f"{d}/{name}.crt","-days","1","-subj",f"/CN={cn}","-addext",f"subjectAltName=DNS:{cn}"],check=True,capture_output=True)
mk("good","localhost"); mk("other","localhost")
got = []
def serve(crt, key, n=1):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(crt, key)
    ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
    def run():
        for _ in range(n):
            try:
                c, _a = ls.accept()
                with ctx.wrap_socket(c, server_side=True) as t: got.append(t.recv(1000))
            except Exception: pass
    threading.Thread(target=run, daemon=True).start()
    return ls.getsockname()[1]
def exp(port, ca): return S.SIEMExporter("http://x", "localhost", port, protocol="tls", ca_file=ca)

p = serve(f"{d}/good.crt", f"{d}/good.key")
assert exp(p, f"{d}/good.crt")._send_to_siem("CEF:0|test") is True
import time; time.sleep(0.3)
assert got and got[0].startswith(b"CEF:0|test"), got
# a server whose certificate the exporter does not trust is refused, nothing is sent
p2 = serve(f"{d}/other.crt", f"{d}/other.key")
assert exp(p2, f"{d}/good.crt")._send_to_siem("CEF:0|secret") is False
time.sleep(0.3)
assert len(got) == 1
print("ALL PASSED")
