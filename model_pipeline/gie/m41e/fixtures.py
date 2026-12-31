"""SYNTHETIC event streams for the tests. They are written by hand to look like the two agents' real export (event names, fields and the way each platform differs, as
measured in the lab captures), but every event here is invented: nothing in this file is a capture, a customer record or a measurement. Used only by tests."""
from __future__ import annotations

T0 = 1_800_000_000.0     # inside the range the research reader accepts


def ev(t, type_, comm="app", **kw):
    e = {"ts": T0 + t, "type": type_, "comm": comm}
    e.update(kw)
    return e


def linux_stream(windows=30):
    """SYNTHETIC Linux agent stream: exec, connect (30 % without a destination), write/rename/entropy_read under their own names, setuid, mmap_exec, opens with flags 0."""
    out = []
    for w in range(windows):
        b = w * 15.0
        n_py = (w % 3) + 1
        for k in range(n_py):
            pid = 1000 + w * 10 + (0 if (w % 5 == 0) else k)      # every fifth window repeats a pid: pairs and spawns are not an exact multiple
            out.append(ev(b + 0.1 * k, "exec", "python3", pid=pid, ppid=1, file="/usr/bin/python3", args="python3 x.py"))
        out.append(ev(b + 1.0, "exec", "ls", pid=5000 + w, ppid=2, file="/bin/ls", args="ls"))
        for k in range(10):
            out.append(ev(b + 2 + 0.1 * k, "connect", "curl", pid=6000 + w, ppid=1, daddr=("10.0.%d.%d:443" % (w % 4, k % (3 + w % 3)) if k < 7 else ""), dport=443))
        out.append(ev(b + 3.0, "write", "tar", pid=7000 + w, file="/tmp/work/a%d.txt" % w, flags=3))
        out.append(ev(b + 3.5, "rename", "tar", pid=7000 + w, file="/tmp/work/b%d.txt" % w))
        out.append(ev(b + 4.0, "unlink", "tar", pid=7000 + w, file="/tmp/work/c%d.txt" % w))
        out.append(ev(b + 4.5, "entropy_read", "ssh", pid=8000 + w))
        out.append(ev(b + 5.0, "setuid", "sudo", pid=9000 + w))
        for k in range(w % 4 + 1):
            out.append(ev(b + 5.5 + 0.1 * k, "mmap_exec", "node", pid=9500 + w))
        out.append(ev(b + 6.0, "open", "cat", pid=9600 + w, file="/etc/hosts", flags=0))
        out.append(ev(b + 6.5, "read", "cat", pid=9600 + w, file="/etc/hosts"))
    return sorted(out, key=lambda e: e["ts"])


def windows_stream(windows=30):
    """SYNTHETIC Windows agent stream: process_exec with the command line in both `file` and `args` (80 % with arguments), net_connect with a destination, file_write with
    paths (5 % at the 55-byte limit), file_rename and file_delete under their own names, vssadmin.exe with the .exe suffix, no memory, token or auth events."""
    out = []
    for w in range(windows):
        b = w * 15.0
        for k in range(5):
            if k == 0:
                img = "cmd.exe"                                               # a bare image name: the only kind the extractor can match
            else:
                img = '"C:\\Windows\\System32\\svc%d.exe" --flag %d' % (k, w)    # image plus arguments
            out.append(ev(b + 0.1 * k, "process_exec", "cmd.exe" if k == 0 else "svchost.exe", pid=2000 + w * 10 + k, ppid=4 + (k % 2), file=img, args=img))
        for k in range(6):
            out.append(ev(b + 2 + 0.1 * k, "net_connect", "chrome.exe", pid=3000 + w, daddr="203.0.%d.%d:443" % (w % 5, k), dport=443))
        for k in range(7 + w % 3):
            long_path = (k == 6 and w % 2 == 0)
            p = "C:\\Users\\u\\Documents\\" + ("long" * 8 if long_path else "f") + "%d_%d.docx" % (w, k)
            out.append(ev(b + 4 + 0.1 * k, "file_write", "winword.exe", pid=4000 + w, file=p[:55]))
        out.append(ev(b + 6.0, "file_rename", "winword.exe", pid=4000 + w, file="C:\\Users\\u\\Documents\\old%d.tmp" % w))
        out.append(ev(b + 6.5, "file_delete", "winword.exe", pid=4000 + w, file="C:\\Users\\u\\Documents\\gone%d.tmp" % w))
        out.append(ev(b + 7.0, "file_open", "explorer.exe", pid=4100 + w, file="C:\\Windows\\System32\\x.dll"))
        out.append(ev(b + 8.0, "process_exec", "vssadmin.exe", pid=2900 + w, ppid=4, file="vssadmin.exe delete shadows", args="vssadmin.exe delete shadows"))
    return sorted(out, key=lambda e: e["ts"])
