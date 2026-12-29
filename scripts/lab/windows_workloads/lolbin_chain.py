"""Harmless simulation (python): an interpreter starting further interpreters and a built-in hashing tool. Same shape as the cmd and WSH versions."""
import os
import subprocess
import sys

if not os.path.exists(os.path.join(os.environ["GL_WORK"], ".glmarker")):
    sys.exit(2)
pool = os.environ["GL_POOL"]
run = lambda c: subprocess.run(c, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if os.environ.get("GL_VARIANT") == "test":
    run("cmd.exe /d /c cmd.exe /d /c cmd.exe /d /c certutil.exe -hashfile %s MD5" % pool)
    run("cmd.exe /d /c hostname")
else:
    run("cmd.exe /d /c cmd.exe /d /c certutil.exe -hashfile %s SHA256" % pool)
    run("cmd.exe /d /c whoami")
