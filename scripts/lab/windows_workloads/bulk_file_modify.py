"""Harmless simulation (python): writes the random pool to N marker documents in the lab folder, renames each to a new extension, deletes them."""
import os
import sys

w, pool = os.environ["GL_WORK"], os.environ["GL_POOL"]
if not os.path.exists(os.path.join(w, ".glmarker")):
    sys.exit(2)
n, base, ext, new = (60, "report_", ".xlsx", ".id-7F3A.enc") if os.environ.get("GL_VARIANT") == "test" else (40, "doc", ".docx", ".locked")
data = open(pool, "rb").read()
for i in range(1, n + 1):
    p = os.path.join(w, "%s%d%s" % (base, i, ext))
    with open(p, "wb") as f:
        f.write(data)
    os.rename(p, p + new)
for i in range(1, n + 1):
    try:
        os.remove(os.path.join(w, "%s%d%s%s" % (base, i, ext, new)))
    except OSError:
        pass
