"""Harmless simulation (python): a call to this PC's own LAN address on a slow, jittered timer. dev: 4 to 6 s apart. test: 7 to 9 s apart. 200 bytes each."""
import os
import random
import socket
import sys
import time

if not os.path.exists(os.path.join(os.environ["GL_WORK"], ".glmarker")):
    sys.exit(2)
lo = 7.0 if os.environ.get("GL_VARIANT") == "test" else 4.0
for _ in range(6):
    try:
        s = socket.create_connection((os.environ["GL_ADDR"], int(os.environ["GL_PORT"])), timeout=2)
        s.sendall(b"x" * 200)
        s.close()
    except OSError:
        pass
    time.sleep(lo + random.uniform(0, 2.0))
