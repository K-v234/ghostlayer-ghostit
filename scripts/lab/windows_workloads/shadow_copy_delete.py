"""Harmless simulation (python): a COPY of whoami.exe named like a backup-destruction tool, called with its destructive arguments. It can delete nothing."""
import os
import shutil
import subprocess
import sys

w = os.environ["GL_WORK"]
if not os.path.exists(os.path.join(w, ".glmarker")):
    sys.exit(2)
test = os.environ.get("GL_VARIANT") == "test"
f = os.path.join(w, "wbadmin.exe" if test else "vssadmin.exe")
shutil.copy(os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe"), f)
subprocess.run([f, "delete", "catalog", "-quiet"] if test else [f, "delete", "shadows", "/all", "/quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    os.remove(f)
except OSError:
    pass
