"""Legitimate workload (python): a monitoring agent's health check. 6 plain GET calls to this PC's own LAN address at a FIXED interval (no jitter).
dev: every 5 s, path /health. test: every 8 s, path /status."""
import os
import socket
import sys
import time

if not os.path.exists(os.path.join(os.environ["GL_WORK"], ".glmarker")):
    sys.exit(2)
test = os.environ.get("GL_VARIANT") == "test"
wait = 8.0 if test else 5.0
path = "/status" if test else "/health"
for _ in range(6):
    try:
        s = socket.create_connection((os.environ["GL_ADDR"], int(os.environ["GL_PORT"])), timeout=2)
        s.sendall(("GET %s HTTP/1.0\r\nUser-Agent: svc-monitor/2.1\r\n\r\n" % path).encode("ascii"))
        s.close()
    except OSError:
        pass
    time.sleep(wait)
