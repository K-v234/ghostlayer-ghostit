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
