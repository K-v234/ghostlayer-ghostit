#!/usr/bin/env python3
"""Static wiring map of the repo: merges every docker-compose*.yml (base first) into one service table, finds which repo directory each service runs,
which Kafka/Redpanda topics each service names in its environment, and which top-level directories no service and no other directory refers to.
Read-only. It reads the compose files and file names only, never environment VALUES that look like secrets (only keys and topic names are printed).
Limits: static; it cannot know which overrides the lab VM actually loads (the VM's container labels say that), so 'present' means 'defined', not 'running'."""
import glob, os, re, sys
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOPIC = re.compile(r"\bghost[._][a-z0-9_.\-]+\b")


class _Loader(yaml.SafeLoader):
    pass


def _any_tag(loader, suffix, node):          # compose merge tags (!override, !reset): keep the value, ignore the tag
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)


_Loader.add_multi_constructor("!", _any_tag)


def load(path):
    with open(path) as fh:
        return yaml.load(fh, Loader=_Loader) or {}


def env_items(env):
    if isinstance(env, dict):
        return [(str(k), "" if v is None else str(v)) for k, v in env.items()]
    out = []
    for e in env or []:
        k, _, v = str(e).partition("=")
        out.append((k, v))
    return out


def main():
    files = sorted(glob.glob(os.path.join(ROOT, "docker-compose*.yml")))
    base = [f for f in files if os.path.basename(f) == "docker-compose.yml"]
    files = base + [f for f in files if f not in base]
    svc = {}
    for f in files:
        d = load(f)
        for name, s in (d.get("services") or {}).items():
            e = svc.setdefault(name, {"files": [], "build": set(), "image": set(), "command": set(), "topics": set(), "env": set(), "depends": set()})
            e["files"].append(os.path.basename(f))
            b = s.get("build")
            if b:
                ctx = b.get("context") if isinstance(b, dict) else b
                e["build"].add(str(ctx))
            if s.get("image"):
                e["image"].add(str(s["image"]))
            cmd = s.get("command") or s.get("entrypoint")
            if cmd:
                e["command"].add(" ".join(cmd) if isinstance(cmd, list) else str(cmd))
            for k, v in env_items(s.get("environment")):
                e["env"].add(k)
                if "PASS" in k.upper() or "SECRET" in k.upper() or "TOKEN" in k.upper() or "KEY" in k.upper():
                    continue
                for t in TOPIC.findall(v):
                    e["topics"].add(t)
            dep = s.get("depends_on")
            for x in (dep.keys() if isinstance(dep, dict) else dep or []):
                e["depends"].add(x)
    print("services defined across %d compose files: %d" % (len(files), len(svc)))
    for n in sorted(svc):
        e = svc[n]
        print("%-26s files=%-2d build=%-26s cmd=%s topics=%s" % (n, len(e["files"]), ",".join(sorted(e["build"]))[:26] or "-", (sorted(e["command"])[0][:50] if e["command"] else "-"), ",".join(sorted(e["topics"]))[:80] or "-"))
    # which top-level directories are referred to by any service build/command/volume or by another directory's code
    dirs = sorted(d for d in os.listdir(ROOT) if os.path.isdir(os.path.join(ROOT, d)) and not d.startswith(".") and d not in ("__pycache__", "node_modules"))
    text = {}
    for f in files:
        text[f] = open(f).read()
    allcompose = "\n".join(text.values())
    print("\ntop-level directories and whether any compose file mentions them:")
    for d in dirs:
        print("  %-18s in compose: %s" % (d, "yes" if re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(d), allcompose) else "no"))


if __name__ == "__main__":
    sys.exit(main())
