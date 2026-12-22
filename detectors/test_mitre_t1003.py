"""T1003: lsass.exe doing its own work is not credential dumping; a tool pointed AT lsass still is."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mitre_gap_detectors import check_t1003_credential_dumping as chk


def cl(comm, args=""):
    return chk(f"{comm} {args}", comm)


def test_lsass_as_the_actor_is_quiet():
    assert cl("lsass.exe") is None                              # e.g. deleting OneDrive logs, ordinary file work
    assert cl("lsass.exe", "") is None
    assert cl("C:\\Windows\\System32\\lsass.exe") is None
    assert cl("LSASS.EXE") is None


def test_a_tool_aimed_at_lsass_still_alerts():
    assert cl("procdump.exe", "-ma lsass.exe out.dmp") is not None
    assert cl("rundll32.exe", "comsvcs.dll, MiniDump 624 lsass.dmp full") is not None
    assert cl("powershell.exe", "Get-Process lsass") is not None


def test_other_indicators_unchanged():
    assert cl("mimikatz.exe") is not None
    assert cl("cat", "/etc/shadow") is not None
    assert cl("lsass.exe", "mimikatz") is not None              # a known dumping-tool name still counts


def test_old_call_without_comm_behaves_as_before():
    assert chk("lsass.exe") is not None
