"""C10: a root process RUNNING a program is not "a service account spawned a shell" unless the program is a shell."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from identity_detector import IdentityDetector


def _pth(**kw):
    return IdentityDetector().check_pass_the_hash({"type": "exec", "uid": 0, **kw})


def test_root_script_running_ordinary_commands_is_quiet():
    for prog in ("/usr/bin/docker", "/usr/bin/mv", "/usr/bin/chmod", "/usr/local/bin/pg_isready", "/usr/bin/wget",
                 "/usr/bin/sleep", "/usr/bin/mktemp", "/usr/bin/sort"):
        assert _pth(comm="bash", file=prog) is None, prog
        assert _pth(comm="sh", file=prog) is None, prog


def test_root_starting_a_shell_still_alerts():
    for prog in ("/bin/sh", "/usr/bin/bash", "/bin/dash", "/usr/bin/python3", "/usr/bin/python3.11", "/usr/bin/zsh"):
        a = _pth(comm="nginx", file=prog)
        assert a is not None and a.technique == "pass_the_hash_indicator", prog


def test_shell_from_a_service_through_path_field():
    assert _pth(comm="apache2", path="/bin/bash") is not None


def test_normal_users_stay_quiet():
    assert _pth(comm="bash", file="/bin/sh", uid=1000) is None


def test_no_program_named_falls_back_to_caller_and_windows_unchanged():
    assert _pth(comm="bash") is not None
    assert IdentityDetector().check_pass_the_hash({"type": "process_exec", "uid": 0, "comm": "powershell.exe"}) is not None


def test_platform_container_marker_skips_only_when_true():
    assert _pth(comm="runc:[2:INIT]", file="/bin/sh", platform_container=True) is None
    assert _pth(comm="runc:[2:INIT]", file="/bin/sh", platform_container=False) is not None
    assert _pth(comm="runc:[2:INIT]", file="/bin/sh", platform_container="true") is not None   # only a real boolean counts
    assert _pth(comm="runc:[2:INIT]", file="/bin/sh") is not None


def test_path_search_attempts_count_once_but_other_processes_still_alert():
    d = IdentityDetector()
    ev = {"type": "exec", "uid": 0, "comm": "agent", "pid": 4242, "machine_id": "m"}
    hits = [d.check_pass_the_hash({**ev, "file": f"{x}/bash"}) for x in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin")]
    assert sum(h is not None for h in hits) == 1
    assert d.check_pass_the_hash({**ev, "pid": 4243, "file": "/usr/bin/bash"}) is not None   # a different process is a new finding


def test_host_automation_marker_skips_and_is_counted():
    d = IdentityDetector()
    ev = {"type": "exec", "uid": 0, "comm": "bash", "file": "/bin/sh", "pid": 9, "machine_id": "m", "host_automation": "agent-drops"}
    assert d.check_pass_the_hash(ev) is None
    assert d.suppressed == {"agent-drops": 1}
    for i, bad in enumerate(("", None, True, 7)):
        assert d.check_pass_the_hash({**ev, "pid": 100 + i, "host_automation": bad}) is not None   # only a non-empty string counts


def test_unknown_account_is_not_root():
    # the Windows collector sends no account; the sender fills uid 0. That must not read as "a service account started a shell"
    ev = {"type": "process_exec", "uid": 0, "comm": "powershell.exe", "pid": 5, "machine_id": "w", "uid_known": False}
    assert IdentityDetector().check_pass_the_hash(ev) is None
    for bad in (True, None, "false", 0):                       # only the real boolean False means "unknown account"
        assert IdentityDetector().check_pass_the_hash({**ev, "uid_known": bad}) is not None


def test_windows_accounts_service_alerts_person_does_not():
    # windows-agent/src/account_cache.cpp: services keep small numbers, every person (built-in Administrator too) is above 100000
    base = {"type": "process_exec", "comm": "powershell.exe", "pid": 7, "machine_id": "w"}
    assert IdentityDetector().check_pass_the_hash({**base, "uid": 18, "user": "NT AUTHORITY\\SYSTEM"}) is not None
    assert IdentityDetector().check_pass_the_hash({**base, "uid": 80, "user": "NT SERVICE\\Spooler"}) is not None
    assert IdentityDetector().check_pass_the_hash({**base, "uid": 100500, "user": "PC\\Administrator"}) is None
    assert IdentityDetector().check_pass_the_hash({**base, "uid": 101001, "user": "PC\\keert"}) is None
