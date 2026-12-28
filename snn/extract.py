"""Feature extraction for the SNN shadow evaluation: per-10-second event counts by type (and distinct comm / pid) for one machine, read
from ClickHouse in bounded 2-hour chunks (every query carries a received_dt bound). Standard library only; run on the VM host.
  python3 -m snn.extract --since EPOCH --until EPOCH --machine vm-test --out features.tsv"""
import argparse
import subprocess
import sys

CHUNK = 7200


def ch(sql, container="ghostlayer-ghostit-clickhouse-1"):
    r = subprocess.run(["docker", "exec", container, "clickhouse-client", "-d", "ghostit", "--max_memory_usage=800000000", "--format", "TSV", "-q", sql],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300])
    return r.stdout


def queries(a, c, machine, weighted=False):
    where = "received_dt >= toDateTime(%d) AND received_dt < toDateTime(%d) AND machine_id = '%s'" % (a, c, machine.replace("'", ""))
    b = "intDiv(toUnixTimestamp(received_dt), 10)"
    cnt = "sum(greatest(coalesced, 1))" if weighted else "count()"
    return [("SELECT %s AS b, type, " + cnt + " FROM ghost_events WHERE %s GROUP BY b, type") % (b, where),
            "SELECT %s AS b, '_uniq_comm', uniq(comm) FROM ghost_events WHERE %s GROUP BY b" % (b, where),
            "SELECT %s AS b, '_uniq_pid', uniq(pid) FROM ghost_events WHERE %s GROUP BY b" % (b, where)]


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--since", type=int, required=True); ap.add_argument("--until", type=int, required=True)
    ap.add_argument("--machine", default="vm-test"); ap.add_argument("--out", required=True)
    ap.add_argument("--weighted", action="store_true", help="count an agent-merged event for the n it stands for (needs the coalesced column)")
    a = ap.parse_args(argv); rows = 0
    with open(a.out, "w") as f:
        t = a.since - a.since % CHUNK
        while t < a.until:
            for q in queries(max(t, a.since), min(t + CHUNK, a.until), a.machine, a.weighted):
                out = ch(q); f.write(out); rows += out.count("\n")
            t += CHUNK
    print("wrote %d rows to %s" % (rows, a.out))


if __name__ == "__main__":
    sys.exit(main())
