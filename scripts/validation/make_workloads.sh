WD=/tmp/snn_adv; mkdir -p $WD
cat > $WD/ransom.py <<'PY'
import os, sys, time
end = time.time() + float(sys.argv[1]); d = "/tmp/snn_adv/vault"; os.makedirs(d, exist_ok=True); i = 0
while time.time() < end:
    p = "%s/doc%05d.txt" % (d, i); open(p, "wb").write(os.urandom(65536)); os.rename(p, p + ".locked"); i += 1
    if i % 200 == 0:
        for f in os.listdir(d)[:100]: os.remove(os.path.join(d, f))
PY
cat > $WD/recon.sh <<'SH'
end=$(( $(date +%s) + $1 ))
while [ $(date +%s) -lt $end ]; do id; whoami; uname -a; cat /etc/passwd; ls -R /etc 2>/dev/null | head -200; ps aux; ss -tan; find /home -maxdepth 3 -name "*.pem" 2>/dev/null | head; hostname; done
SH
cat > $WD/scan.py <<'PY'
import socket, sys, time
end = time.time() + float(sys.argv[1])
while time.time() < end:
    for p in range(1, 3000):
        s = socket.socket(); s.settimeout(0.02)
        try: s.connect(("127.0.0.1", p))
        except Exception: pass
        finally: s.close()
        if time.time() > end: break
PY
cat > $WD/cpu.py <<'PY'
import sys, time
end = time.time() + float(sys.argv[1]); x = 0
while time.time() < end:
    for i in range(200000): x += i * i % 7
PY
cat > $WD/net.sh <<'SH'
python3 -m http.server 8099 --bind 127.0.0.1 --directory /tmp/snn_adv >/dev/null 2>&1 &
srv=$!; sleep 1; end=$(( $(date +%s) + $1 ))
while [ $(date +%s) -lt $end ]; do curl -s -o /dev/null http://127.0.0.1:8099/recon.sh; done
kill $srv
SH
cat > $WD/find.sh <<'SH'
end=$(( $(date +%s) + $1 ))
while [ $(date +%s) -lt $end ]; do find /usr -type f 2>/dev/null | wc -l >/dev/null; done
SH
cat > $WD/tar.sh <<'SH'
end=$(( $(date +%s) + $1 ))
while [ $(date +%s) -lt $end ]; do tar czf /tmp/snn_adv/a.tgz -C "$HOME/ghostlayer-ghostit/dashboard" api 2>/dev/null; mkdir -p /tmp/snn_adv/x; tar xzf /tmp/snn_adv/a.tgz -C /tmp/snn_adv/x; rm -rf /tmp/snn_adv/x; done
SH
