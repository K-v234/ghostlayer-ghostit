"""Account-tool exemptions for R009/R011/R015. Run: python3 detection/test_rules_account.py"""
import importlib.util, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("rules_acct", os.path.join(HERE, "rules.py"))
R = importlib.util.module_from_spec(spec); sys.modules["rules_acct"] = R; spec.loader.exec_module(R)
ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1
def ev(comm, type_, file_, pid=7, ts=0):
    return {"comm": comm, "type": type_, "file": file_, "pid": pid, "ts": ts}
def ids(ds): return sorted(d.rule_id for d in ds)
def one(e):
    d = R.check_event(e); return d.rule_id if d else None

# ---- R015 (single events)
check(one(ev("unix_chkpwd", "read", "/etc/shadow")) is None, "unix_chkpwd reading shadow is expected")
check(one(ev("sudo", "open", "/etc/gshadow")) is None, "sudo gshadow expected")
check(one(ev("passwd", "lsm_open", "/etc/shadow-")) is None, "passwd shadow- expected")
check(one(ev("cat", "read", "/etc/shadow")) == "R015", "cat reading shadow still alerts")
check(one(ev("bash", "open", "/etc/shadow")) in ("R002", "R015"), "bash reading shadow still alerts (R002 shell rule or R015)")
check(one(ev("unix_chkpwd", "read", "/home/u/.ssh/id_rsa")) == "R015", "account tool + ssh key still alerts")
check(one(ev("sudo", "read", "/etc/shadow.bak")) == "R015", "shadow.bak is not the shadow file")
check(one(ev("sshd", "read", "/home/u/.env")) == "R015", "only the shadow files are exempt")

# ---- R009 / R011 (sequences)
acct = [ev("unix_chkpwd", "exec", "/usr/sbin/unix_chkpwd", ts=1)] + [ev("unix_chkpwd", "read", "/etc/passwd", ts=2 + i) for i in range(3)] \
     + [ev("unix_chkpwd", "read", "/etc/shadow", ts=9 + i) for i in range(3)]
check(ids(R.check_sequence(acct)) == [], "account tool: no R009/R011 %r" % ids(R.check_sequence(acct)))
atk = [ev("cat", "exec", "/usr/bin/cat", ts=1), ev("cat", "read", "/etc/passwd", ts=2), ev("cat", "read", "/etc/shadow", ts=3), ev("cat", "read", "/etc/sudoers", ts=4)]
check(ids(R.check_sequence(atk)) == ["R009", "R011"], "attacker still gets R009+R011 %r" % ids(R.check_sequence(atk)))
rep = [ev("bash", "read", "/etc/shadow", ts=i) for i in range(5)]
check(ids(R.check_sequence(rep)) == [], "five reads of ONE file is not enumeration %r" % ids(R.check_sequence(rep)))
sud = [ev("sudo", "read", "/home/a/.ssh/id_rsa", ts=1), ev("sudo", "read", "/home/b/.ssh/id_rsa", ts=2), ev("sudo", "read", "/home/c/.bash_history", ts=3)]
check(ids(R.check_sequence(sud)) == ["R011"], "account tool reading 3 distinct non-account secrets still alerts %r" % ids(R.check_sequence(sud)))
mixed = [ev("unix_chkpwd", "exec", "/usr/sbin/unix_chkpwd", ts=1), ev("bash", "read", "/etc/passwd", ts=2), ev("bash", "read", "/etc/shadow", ts=3)]
check("R009" in ids(R.check_sequence(mixed)), "process that changed into a non-account comm is not exempt")
check(ids(R.check_sequence([ev("sshd", "read", "/etc/passwd", ts=1), ev("sshd", "read", "/root/.ssh/authorized_keys", ts=2),
                            ev("sshd", "read", "/etc/shadow", ts=3), ev("sshd", "exec", "/usr/sbin/sshd", ts=4)])) == [], "sshd normal login reads")

# ---- fork-child pattern: events before the first exec carry the PARENT's name
fork = [ev("bash", "lsm_open", "sudo", ts=1), ev("bash", "exec", "/usr/bin/sudo", ts=2),
        ev("sudo", "read", "/etc/passwd", ts=3), ev("sudo", "read", "/etc/sudoers", ts=4),
        ev("sudo", "read", "/etc/sudoers.d/README", ts=5), ev("sudo", "read", "/etc/group", ts=6), ev("sudo", "read", "/etc/shadow", ts=7)]
check(ids(R.check_sequence(fork)) == [], "sudo run (parent-named events before exec) is expected %r" % ids(R.check_sequence(fork)))
agent_child = [ev("tokio-rt-worker", "dup2", "", ts=1), ev("tokio-rt-worker", "exec", "/usr/bin/sudo", ts=2),
               ev("sudo", "read", "/etc/passwd", ts=3), ev("sudo", "read", "/etc/shadow", ts=4), ev("sudo", "read", "/etc/sudoers", ts=5)]
check(ids(R.check_sequence(agent_child)) == [], "agent helper that execs sudo is expected %r" % ids(R.check_sequence(agent_child)))
atk_fork = [ev("bash", "lsm_open", "x", ts=1), ev("bash", "exec", "/usr/bin/cat", ts=2),
            ev("cat", "read", "/etc/passwd", ts=3), ev("cat", "read", "/etc/shadow", ts=4), ev("cat", "read", "/etc/sudoers", ts=5)]
check(ids(R.check_sequence(atk_fork)) == ["R009", "R011"], "fork + exec of a non-account tool is still caught %r" % ids(R.check_sequence(atk_fork)))
late_swap = [ev("bash", "exec", "/usr/bin/sudo", ts=1), ev("sudo", "read", "/etc/passwd", ts=2), ev("bash", "read", "/etc/shadow", ts=3),
             ev("bash", "read", "/etc/sudoers", ts=4), ev("bash", "read", "/home/a/.ssh/id_rsa", ts=5)]
check("R011" in ids(R.check_sequence(late_swap)), "events after exec from a non-account comm are not exempt %r" % ids(R.check_sequence(late_swap)))
check(ids(R.check_sequence([ev("sudo", "exec", "/usr/bin/sudo", ts=1)])) == [], "exec-only sequence")

# ---- real sensor order: parent-named loader events, then the program's own events, exec event (comm of parent) arrives late
real = [ev("bash", "lsm_open", "sudo", ts=1), ev("bash", "lsm_open", "ld-linux-x86-64.so.2", ts=2), ev("sudo", "open", "/etc/ld.so.cache", ts=3),
        ev("sudo", "read", "/etc/passwd", ts=4), ev("sudo", "read", "/etc/sudoers", ts=5), ev("sudo", "read", "/etc/group", ts=6),
        ev("sudo", "read", "/etc/shadow", ts=7), ev("bash", "exec", "/usr/bin/sudo", ts=8)]
check(ids(R.check_sequence(real)) == [], "sudo with late exec event and bash loader events is expected %r" % ids(R.check_sequence(real)))
split = [ev("sudo", "read", "/etc/passwd", ts=1), ev("bash", "read", "/etc/shadow", ts=2), ev("sudo", "read", "/etc/sudoers", ts=3)]
check("R009" not in ids(R.check_sequence(split)), "account files read by an account tool are not combined with another comm's read")
print("ALL %d CHECKS OK" % ok)
