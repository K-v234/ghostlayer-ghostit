"""Legitimate workload (python): writes source files, byte-compiles them, starts a few short tools, deletes the folder. 40 sources."""
import os
import py_compile
import shutil
import subprocess
import sys

w = os.environ["GL_WORK"]
if not os.path.exists(os.path.join(w, ".glmarker")):
    sys.exit(2)
d = os.path.join(w, "c2")
shutil.rmtree(d, ignore_errors=True)
os.makedirs(d)
for i in range(40):
    p = os.path.join(d, "m%d.py" % i)
    with open(p, "w") as f:
        f.write("def f%d():\n    return %d\n" % (i, i))
    py_compile.compile(p, cfile=p + "c", doraise=False)
for _ in range(12):
    subprocess.run("cmd.exe /d /c where cmd.exe", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
shutil.rmtree(d, ignore_errors=True)
