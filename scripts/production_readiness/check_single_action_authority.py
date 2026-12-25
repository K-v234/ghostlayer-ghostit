#!/usr/bin/env python3
"""WI-GC-04: one action authority. Fails (exit 1) when Python code outside the approved actuators can change a host:
os.kill with a real signal, or subprocess of ufw/iptables/nft/systemctl (state-changing verbs)/kill/pkill.
Approved: gcrf/ and control/ (signed, leased, verified commands), deception/honeypots/orchestrator.py (stops its own decoy processes).
LEGACY_UNREACHABLE lists the old host-repair helpers that only the retired causal-engine/autonomous_response.py could reach; they must
not be imported by anything else (checked below), so they cannot run. Tests and docs are skipped. Reads files only."""
import ast, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
APPROVED = ("gcrf/", "control/", "deception/honeypots/orchestrator.py")
LEGACY_UNREACHABLE = {"causal-engine/self_heal.py", "causal-engine/config_drift.py", "causal-engine/service_healer.py",
                      "causal-engine/persistence_removal.py"}
RISKY_BIN = {"ufw", "iptables", "ip6tables", "nft", "kill", "pkill", "killall"}
SYSTEMCTL_STATE = {"restart", "stop", "start", "disable", "enable", "mask", "reload", "daemon-reload", "kill"}
SKIP_DIRS = {"node_modules", ".git", "target", "__pycache__", "docs", "venv", ".venv"}


def py_files():
    for d, dirs, files in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        for f in files:
            if f.endswith(".py") and not f.startswith("test_") and f != "conftest.py":
                p = os.path.join(d, f)
                yield os.path.relpath(p, ROOT).replace(os.sep, "/"), p


def attr(n):
    return ".".join(reversed(_parts(n)))


def _parts(n):
    out = []
    while isinstance(n, ast.Attribute):
        out.append(n.attr); n = n.value
    if isinstance(n, ast.Name):
        out.append(n.id)
    return out


def findings(rel, src):
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return [(0, "unparseable")]
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name = attr(n.func)
        if name == "os.kill":
            sig = n.args[1] if len(n.args) > 1 else None
            if not (isinstance(sig, ast.Constant) and sig.value == 0):    # signal 0 only tests that a pid exists
                out.append((n.lineno, "os.kill with a real signal"))
        elif name.startswith("subprocess.") or name in ("os.system", "os.popen"):
            a0 = n.args[0] if n.args else None
            if isinstance(a0, (ast.List, ast.Tuple)) and a0.elts and isinstance(a0.elts[0], ast.Constant):
                exe = os.path.basename(str(a0.elts[0].value))
                verbs = [str(e.value) for e in a0.elts[1:] if isinstance(e, ast.Constant)]
                if (exe in RISKY_BIN and not (exe == "ufw" and "status" in verbs)) or (exe == "systemctl" and SYSTEMCTL_STATE & set(verbs)):
                    out.append((n.lineno, "subprocess %s %s" % (exe, " ".join(verbs[:2]))))
            elif isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                w = a0.value.split()
                if w and ((os.path.basename(w[0]) in RISKY_BIN and not (w[0] == "ufw" and "status" in w)) or (w[0] == "systemctl" and SYSTEMCTL_STATE & set(w[1:]))):
                    out.append((n.lineno, "shell command " + " ".join(w[:3])))
    return out


def importers(mods):
    bad = []
    for rel, p in py_files():
        if rel in LEGACY_UNREACHABLE:
            continue
        try:
            tree = ast.parse(open(p, encoding="utf-8", errors="replace").read())
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            names = []
            if isinstance(n, ast.Import):
                names = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.module:
                names = [n.module] + [n.module + "." + a.name for a in n.names]
            for nm in names:
                if nm.split(".")[-1] in mods or nm.split(".")[0] in mods:
                    bad.append((rel, n.lineno, nm))
    return bad


def main():
    bad = []
    for rel, p in py_files():
        if rel.startswith(APPROVED) or rel in LEGACY_UNREACHABLE:
            continue
        for ln, what in findings(rel, open(p, encoding="utf-8", errors="replace").read()):
            bad.append("%s:%d %s" % (rel, ln, what))
    mods = {os.path.basename(r)[:-3] for r in LEGACY_UNREACHABLE}
    for rel, ln, nm in importers(mods):
        bad.append("%s:%d imports the unreachable legacy helper %s" % (rel, ln, nm))
    if bad:
        print("SINGLE ACTION AUTHORITY: FAIL\n  " + "\n  ".join(bad))
        return 1
    print("single action authority: ok (no host-changing call outside gcrf/, control/, the honeypot orchestrator; legacy helpers unimported)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
