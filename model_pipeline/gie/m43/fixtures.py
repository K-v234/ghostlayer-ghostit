"""SYNTHETIC Linux event streams with known answers. Nothing here is a capture or real data; it exists to test the mapping."""
from __future__ import annotations

T0 = 1_800_000_000.0


def ev(ts, typ, comm="bash", uid=1000, pid=100, ppid=1, path="", flags=0, host="vm-test", **kw):
    d = {"ts": T0 + ts, "wall": T0 + ts, "type": typ, "comm": comm, "uid": uid, "pid": pid, "ppid": ppid, "path": path, "file": path, "flags": flags,
         "host": host, "machine_id": host}
    d.update(kw)
    return d


def stream_basic():
    """One entity, window 0 (0 to 15 s): 3 writes with paths (2 distinct sensitive extensions, one non-sensitive), 1 write without a path, 2 renames, 1 unlink,
    2 entropy reads on an exact path and 1 on another /dev path. Window 1: 2 writes to one sensitive extension."""
    s = [
        ev(0.0, "write", path="/home/u/a.docx", flags=7),
        ev(1.0, "write", path="/home/u/b.docx", flags=7),
        ev(2.0, "write", path="/home/u/c.pdf", flags=9),
        ev(3.0, "write", path="", flags=4),
        ev(4.0, "rename", path="/home/u/a.docx.locked"),
        ev(5.0, "rename", path="/home/u/d.xlsx"),
        ev(6.0, "unlink", path="/home/u/old.txt"),
        ev(7.0, "entropy_read", path="/dev/urandom"),
        ev(8.0, "entropy_read", path="/dev/random"),
        ev(9.0, "entropy_read", path="/dev/rtc0"),
        ev(16.0, "write", path="/home/u/e.docx", flags=7),
        ev(17.0, "write", path="/home/u/f.docx", flags=7),
    ]
    return s


def stream_open_flags():
    """Open events: flags 0 (unknown), 1 (write-only), 2 (read-write). The candidates must not read write intent from any of them."""
    return [ev(0.0, "open", path="/home/u/a.docx", flags=0), ev(1.0, "open", path="/home/u/b.docx", flags=1), ev(2.0, "open", path="/home/u/c.pdf", flags=2)]


def stream_no_file_events():
    return [ev(0.0, "exec", path="/usr/bin/ls", pid=5, ppid=4), ev(1.0, "connect", path="10.0.0.5:443", daddr="10.0.0.5", pid=5, ppid=4)]


def stream_limit_paths(n_long, n_short):
    """write events with a path of exactly 55 bytes (at the agent limit) and shorter ones, in one window."""
    long_p = "/home/u/" + "x" * 40 + ".docx"           # 8 + 40 + 5 = 53
    long_p = long_p + "yy"                              # 55
    s = [ev(i * 0.01, "write", path=long_p) for i in range(n_long)]
    s += [ev(1.0 + i * 0.01, "write", path="/home/u/s%d.docx" % i) for i in range(n_short)]
    return s


def stream_multiple(n_windows=30):
    """Every window has a write, a rename and an unlink in a fixed ratio (write 2, rename 1, unlink 1), so rename and unlink are exact multiples of each other."""
    s = []
    for w in range(n_windows):
        b = w * 15.0
        s += [ev(b + 0.1, "write", path="/home/u/a%d.docx" % w), ev(b + 0.2, "write", path="/home/u/b%d.pdf" % w), ev(b + 0.3, "rename", path="/home/u/r%d.png" % w),
              ev(b + 0.4, "unlink", path="/home/u/u%d.txt" % w)]
    return s


def stream_lolbin_only(n_windows=25):
    """Windows where the live file_write_rate is non-zero only because of LOLBin launches (no real write)."""
    return [ev(w * 15.0 + 0.1, "exec", comm="curl", path="/usr/bin/curl", pid=50 + w, ppid=1) for w in range(n_windows)]
