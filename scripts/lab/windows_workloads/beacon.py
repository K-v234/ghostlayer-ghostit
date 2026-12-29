"""Harmless simulation (python): regular connections to the runner's loopback listener. dev: 6 calls 1 s apart. test: 8 calls 2 s apart."""
import os
import socket
import sys
import time

if not os.path.exists(os.path.join(os.environ["GL_WORK"], ".glmarker")):
    sys.exit(2)
n, gap = (8, 2.0) if os.environ.get("GL_VARIANT") == "test" else (6, 1.0)
for _ in range(n):
    try:
        socket.create_connection((os.environ["GL_ADDR"], int(os.environ["GL_PORT"])), timeout=2).close()
    except OSError:
        pass
    time.sleep(gap)
