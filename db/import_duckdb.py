#!/usr/bin/env python3
"""Import the legacy DuckDB incident stores into PostgreSQL.

Safe to run repeatedly. Several files can be given (the old code wrote incidents to two different
files); an incident present in more than one keeps its newest version.

  python import_duckdb.py [--dry-run] FILE.duckdb [FILE2.duckdb ...]
"""
import argparse
import os
import shutil
import sys
import tempfile

import ghostit_db
import stores

_INC = ("SELECT incident_id, CAST(created_at AS VARCHAR), CAST(updated_at AS VARCHAR), host, severity, "
        "confidence, window_type, tactic_id, tactic_name, technique_id, technique_name, alert_count, "
        "CAST(alert_ids AS VARCHAR), CAST(sources AS VARCHAR), summary, closed FROM incidents")
_ALR = ("SELECT alert_id, incident_id, source, severity, CAST(ts AS VARCHAR), pid, host, comm, reason, "
        "event_type, CAST(raw_json AS VARCHAR) FROM alerts")
_INC_K = ("incident_id created_at updated_at host severity confidence window_type tactic_id tactic_name "
          "technique_id technique_name alert_count alert_ids sources summary closed").split()
_ALR_K = "alert_id incident_id source severity ts pid host comm reason event_type raw_json".split()


def _open_copy(path):
    """Open a private copy read-only so a running service holding the file never blocks or races us."""
    import duckdb
    tmp = tempfile.mkdtemp(prefix="gi-import-")
    dst = os.path.join(tmp, os.path.basename(path))
    shutil.copy2(path, dst)
    if os.path.exists(path + ".wal"):
        shutil.copy2(path + ".wal", dst + ".wal")
    return duckdb.connect(dst, read_only=True), tmp


def _tables(d):
    return {r[0] for r in d.execute("SELECT table_name FROM information_schema.tables").fetchall()}


def import_file(conn, path):
    stats = {"incidents_in": 0, "incidents_new": 0, "incidents_updated": 0, "incidents_skipped": 0,
             "alerts_in": 0, "alerts_new": 0}
    d, tmp = _open_copy(path)
    try:
        have = _tables(d)
        if "incidents" in have:
            for r in d.execute(_INC).fetchall():
                stats["incidents_in"] += 1
                stats["incidents_" + {"inserted": "new", "updated": "updated", "skipped": "skipped"}[
                    stores.upsert_incident(conn, dict(zip(_INC_K, r)), only_if_newer=True)]] += 1
        if "alerts" in have:
            for r in d.execute(_ALR).fetchall():
                stats["alerts_in"] += 1
                if stores.upsert_alert(conn, dict(zip(_ALR_K, r))):
                    stats["alerts_new"] += 1
    finally:
        d.close()
        shutil.rmtree(tmp, ignore_errors=True)
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="do everything, then roll back")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    with ghostit_db.connect() as conn:
        for path in a.files:
            if not os.path.exists(path):
                print("skip (not found):", path)
                continue
            print("import:", path, import_file(conn, path))
        n_i = stores.incident_count(conn)
        n_a = conn.execute("SELECT count(*) AS n FROM alerts").fetchone()["n"]
        print("postgres now holds: incidents=%d alerts=%d%s" % (n_i, n_a, "  (dry run, rolled back)" if a.dry_run else ""))
        if a.dry_run:
            conn.rollback()


if __name__ == "__main__":
    main()
