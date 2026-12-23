"""The ignored-cgroups watcher must never be ordered after the agent: the agent is ordered after the watcher (its own unit says
After= and Wants= ghostit-cgroups.service), and both directions together form a cycle that leaves the agent stopped after a restart."""
import os, re, glob

HERE = os.path.dirname(os.path.abspath(__file__))


def ordering(path, keys=("After", "Requires", "Wants", "BindsTo", "PartOf")):
    out = {}
    for line in open(path, encoding="utf-8"):
        m = re.match(r"\s*(\w+)=(.*)$", line)
        if m and m.group(1) in keys:
            out.setdefault(m.group(1), []).extend(m.group(2).split())
    return out


def test_cgroup_watcher_is_not_ordered_after_the_agent():
    o = ordering(os.path.join(HERE, "ghostit-cgroups.service"))
    for key, units in o.items():
        assert "ghostit-agent.service" not in units, f"ghostit-cgroups.service has {key}=ghostit-agent.service (ordering cycle)"


def test_no_unit_in_this_folder_orders_itself_after_a_unit_that_orders_after_it():
    after = {os.path.basename(p): set(ordering(p).get("After", [])) for p in glob.glob(os.path.join(HERE, "*.service"))}
    # the agent unit is installed from /etc, not kept here: record its known edge so a cycle through it is caught too
    after.setdefault("ghostit-agent.service", set()).add("ghostit-cgroups.service")
    for a, deps in after.items():
        for b in deps:
            assert a not in after.get(b, set()), f"ordering cycle between {a} and {b}"


def test_environment_value_with_spaces_is_quoted():
    for line in open(os.path.join(HERE, "ghostit-cgroups.service"), encoding="utf-8"):
        if line.startswith("Environment=") and " " in line.strip():
            assert line.startswith('Environment="'), "an Environment value with spaces must be quoted"


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("ok", n)
