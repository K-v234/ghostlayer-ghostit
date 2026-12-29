"""Legitimate workload (python): connections to the runner's loopback listener at irregular intervals. dev: 25 calls. test: 30 calls."""
import os
import random
import socket
import sys
import time

if not os.path.exists(os.path.join(os.environ["GL_WORK"], ".glmarker")):
    sys.exit(2)
test = os.environ.get("GL_VARIANT") == "test"
for _ in range(30 if test else 25):
    try:
        s = socket.create_connection((os.environ["GL_ADDR"], int(os.environ["GL_PORT"])), timeout=2)
        s.sendall(b"x" * random.randint(500, 4000))
        s.close()
    except OSError:
        pass
    time.sleep(random.choice([0.2, 0.5, 1.5]) if test else random.choice([0.1, 0.1, 0.3, 2.0]))
