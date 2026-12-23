"""A setuid-to-root by sudo is how an administrator works; a process that is merely NAMED sudo must not get the same treatment."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # import the module file itself, as the other behavioral tests do
from anchors import AnchorChecker, severity_for


def _violation(**extra):
    ev = {"type": "setuid", "uid": 1000, "flags": 0, "comm": "sudo"}
    ev.update(extra)
    vs = AnchorChecker("host-1").check(ev)
    assert vs, "the setuid-to-root invariant must still fire"
    return [v for v in vs if v.invariant_name == "no_setuid_unexpected"][0]


def test_name_alone_stays_critical():
    assert severity_for(_violation()) == "critical"


def test_verified_sudo_is_high_not_critical():
    assert severity_for(_violation(exe="/usr/bin/sudo", exe_trusted=True)) == "high"
    assert severity_for(_violation(exe="/usr/bin/su", exe_trusted=True)) == "high"
    assert severity_for(_violation(exe="/usr/bin/pkexec", exe_trusted=True)) == "high"


def test_sudo_rs_real_path_is_recognised():
    assert severity_for(_violation(exe="/usr/lib/cargo/bin/sudo", exe_trusted=True)) == "high"
    assert severity_for(_violation(exe="/usr/lib/cargo/bin/sudo", exe_trusted=False)) == "critical"
    assert severity_for(_violation(exe="/usr/lib/cargo/bin/evil", exe_trusted=True)) == "critical"


def test_a_sudo_path_that_is_not_trusted_stays_critical():
    assert severity_for(_violation(exe="/usr/bin/sudo", exe_trusted=False)) == "critical"
    assert severity_for(_violation(exe="/usr/bin/sudo")) == "critical"       # an older agent sends neither field
    assert severity_for(_violation(exe="/usr/bin/sudo", exe_trusted="true")) == "critical"   # only a real boolean counts


def test_a_trusted_program_that_is_not_an_elevation_helper_stays_critical():
    assert severity_for(_violation(exe="/usr/bin/python3", exe_trusted=True)) == "critical"
    assert severity_for(_violation(exe="/tmp/sudo", exe_trusted=True)) == "critical"
    assert severity_for(_violation(exe="/usr/bin/sudo (deleted)", exe_trusted=True)) == "critical"


def test_other_invariants_are_untouched():
    ev = {"type": "exec", "uid": 1000, "path": "/tmp/x", "comm": "sudo", "exe": "/usr/bin/sudo", "exe_trusted": True}
    for v in AnchorChecker("host-2").check(ev):
        assert severity_for(v) == "critical"


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("ok", n)
