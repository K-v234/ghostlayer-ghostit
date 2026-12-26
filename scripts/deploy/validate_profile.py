#!/usr/bin/env python3
"""WI-IN-01 / WI-SEC-03: resolve a deployment profile and check it. Starts nothing, changes nothing.
  validate_profile.py PROFILE [--env-file FILE] [--root DIR] [--files a.yml,b.yml] [--json]
Exit 0 = resolves clean, 1 = errors, 2 = profile not ready (no compose list captured yet).
Checks: every compose file exists and parses; every ${VAR} with no default (or ${VAR:?}) is provided by the env file, the environment or the
profile's required_env list; published ports are loopback-only unless the profile lists them; privileged, host network, docker socket mounts
and added capabilities are errors unless the profile allows them. Prints the dry-run plan: file order, services, images, ports, host mounts."""
import argparse, json, os, re, sys

import yaml

ROOT0 = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


class _L(yaml.SafeLoader):
    pass


# compose-only tags (!override, !reset): read them as their value
_L.add_multi_constructor("!", lambda l, suf, n: l.construct_mapping(n) if isinstance(n, yaml.MappingNode) else (l.construct_sequence(n) if isinstance(n, yaml.SequenceNode) else l.construct_scalar(n)))
VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?+])?([^}]*)\}")


def load_env(path):
    env = {}
    if path:
        for ln in open(path):
            ln = ln.strip()
            if ln and not ln.startswith("#") and "=" in ln:
                k, v = ln.split("=", 1)
                env[k.strip()] = v.strip()
    return env


def port_exposure(p):
    """('loopback'|'public'|'internal', host_port_text) for one ports entry (string or long form)."""
    if isinstance(p, str):   # resolve ${VAR:-default} to its default (or the variable name) so colons inside it do not split the entry
        p = VAR.sub(lambda m: m.group(3) if m.group(2) in (":-", "-") else m.group(1), p)
    if isinstance(p, dict):
        host_ip = str(p.get("host_ip", "") or "")
        pub = p.get("published")
        return ("internal", "") if pub is None else (("loopback" if host_ip.startswith("127.") or host_ip == "::1" else "public"), str(pub))
    s = str(p)
    parts = s.split(":")
    if len(parts) == 1:
        return "internal", s
    if len(parts) == 2:
        return "public", parts[0]
    return ("loopback" if parts[0].startswith("127.") or parts[0] in ("[::1]", "localhost") else "public"), parts[1]


def allowed(listed, service, port):
    if listed == "any":
        return True
    for e in listed or []:
        sv, pt = (e.split(":", 1) + ["*"])[:2]
        if sv in (service, "*") and pt in (str(port), "*"):
            return True
    return False


def merge_services(files, root):
    svcs, errors = {}, []
    for f in files:
        path = os.path.join(root, f)
        if not os.path.exists(path):
            errors.append("compose file missing: %s" % f)
            continue
        try:
            with open(path) as fh:
                raw = fh.read()
            d = yaml.load(raw, Loader=_L) or {}
        except Exception as e:  # noqa: BLE001
            errors.append("compose file does not parse: %s (%s)" % (f, type(e).__name__))
            continue
        yield_vars = VAR.findall(raw)
        for name, body in (d.get("services") or {}).items():
            cur = svcs.setdefault(name, {"files": [], "ports": [], "volumes": [], "env": {}, "image": None, "privileged": False,
                                         "network_mode": None, "cap_add": [], "user": None})
            cur["files"].append(f)
            body = body or {}
            cur["image"] = body.get("image", cur["image"])
            cur["ports"] += list(body.get("ports") or []) if not isinstance(body.get("ports"), dict) else []
            cur["volumes"] += list(body.get("volumes") or [])
            cur["privileged"] = cur["privileged"] or bool(body.get("privileged"))
            cur["network_mode"] = body.get("network_mode", cur["network_mode"])
            cur["cap_add"] += list(body.get("cap_add") or [])
            cur["user"] = body.get("user", cur["user"])
        svcs.setdefault("__vars__", {"vars": []})["vars"] += [(f,) + v for v in yield_vars]
    return svcs, errors


def validate(profile_name, profiles, root, env, files_override=None):
    out = {"profile": profile_name, "errors": [], "warnings": [], "plan": {}}
    prof = (profiles.get("profiles") or {}).get(profile_name)
    if prof is None:
        out["errors"].append("no such profile")
        return 1, out
    files = files_override if files_override is not None else prof.get("compose_files") or []
    if not files:
        out["errors"].append("profile %s has no compose file list yet (status: %s): capture it from the lab with scripts/deploy/capture_profile.sh"
                             % (profile_name, prof.get("status", "unknown")))
        return 2, out
    svcs, errs = merge_services(files, root)
    out["errors"] += errs
    refs = svcs.pop("__vars__", {"vars": []})["vars"]
    have = set(env) | set(os.environ)
    missing = {}
    for f, name, op, default in refs:
        needs = (op in ("", None)) or op in (":?", "?")
        if needs and name not in have:
            missing.setdefault(name, set()).add(f)
    for n, fs in sorted(missing.items()):
        out["errors"].append("variable %s has no default and is not provided (used in %s)" % (n, ", ".join(sorted(fs))))
    for n in prof.get("required_env") or []:
        if n not in env and n not in os.environ:
            out["errors"].append("profile requires %s but it is not in the env file or the environment" % n)
    priv_ok = prof.get("allow_privileged", [])
    for name, s in sorted(svcs.items()):
        for p in s["ports"]:
            kind, hp = port_exposure(p)
            if kind == "public" and not allowed(prof.get("public_ports"), name, hp):
                out["errors"].append("%s publishes port %s on all interfaces and the profile does not allow it (bind 127.0.0.1:%s:...)" % (name, hp, hp))
        flags = []
        if s["privileged"]:
            flags.append("privileged")
        if s["network_mode"] == "host":
            flags.append("network_mode host")
        if any("docker.sock" in str(v) for v in s["volumes"]):
            flags.append("docker socket mounted")
        if s["cap_add"]:
            flags.append("cap_add " + ",".join(map(str, s["cap_add"])))
        for fl in flags:
            if not (priv_ok == "any" or name in (priv_ok or [])):
                out["errors"].append("%s: %s is not allowed by the profile" % (name, fl))
        if s["user"] in (None, "root", "0", 0) and profile_name == "production":
            out["warnings"].append("%s may run as root (no non-root user set in the listed files)" % name)
        hostmounts = [str(v).split(":")[0] for v in s["volumes"] if isinstance(v, str) and v.startswith(("./", "/"))]
        out["plan"][name] = {"image": s["image"], "files": s["files"], "ports": [str(p) for p in s["ports"]], "host_mounts": hostmounts}
    out["plan_files"] = files
    return (1 if out["errors"] else 0), out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("profile")
    ap.add_argument("--env-file")
    ap.add_argument("--root", default=ROOT0)
    ap.add_argument("--profiles", default=os.path.join(ROOT0, "deploy", "profiles.yml"))
    ap.add_argument("--files", help="comma list overriding the profile's compose files (to check a captured list before saving it)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    with open(a.profiles) as f:
        profiles = yaml.safe_load(f)
    rc, out = validate(a.profile, profiles, a.root, load_env(a.env_file), a.files.split(",") if a.files else None)
    if a.json:
        print(json.dumps(out, indent=1, default=str))
    else:
        print("profile %s: %s" % (a.profile, {0: "OK", 1: "ERRORS", 2: "NOT READY"}[rc]))
        for e in out["errors"]:
            print("  ERROR  " + e)
        for w in out["warnings"]:
            print("  warn   " + w)
        if rc != 2:
            print("  plan: %d files, %d services" % (len(out.get("plan_files", [])), len(out["plan"])))
            for n, p in out["plan"].items():
                print("    %-28s %s ports=%s" % (n, p["image"] or "(build)", ",".join(p["ports"]) or "-"))
    return rc


if __name__ == "__main__":
    sys.exit(main())
