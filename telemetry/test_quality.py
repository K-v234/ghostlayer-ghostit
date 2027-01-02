import random, re, unittest

from telemetry import quality as Q

GOOD = dict(customer_id="c1", machine_id="m1", agent="v2", proc_start_ns=5, parent_start_ns=4, boot_id="b", monotonic_sequence=1, ppid=1, coalesced=1)


def row(**kw):
    d = dict(GOOD); d.update(kw); return d


class Counting(unittest.TestCase):
    def test_counts_and_occurrences(self):
        s = Q.Stats()
        for r in (row(), row(proc_start_ns=0), row(boot_id="", monotonic_sequence=0), row(coalesced=5), row(ppid=0)):
            s.add(r)
        self.assertEqual((s.rows, s.occurrences, s.no_start, s.no_boot, s.no_seq, s.ppid_zero), (5, 9, 1, 1, 1, 1))

    def test_missing_keys_and_junk_count_as_missing_never_present(self):
        s = Q.Stats()
        s.add({})
        s.add({"proc_start_ns": "x", "boot_id": None, "monotonic_sequence": True, "coalesced": "7"})
        self.assertEqual((s.rows, s.no_start, s.no_parent_start, s.no_boot, s.no_seq, s.ppid_zero), (2, 2, 2, 2, 2, 0))
        self.assertEqual(s.occurrences, 1 + 7)

    def test_string_numbers_are_read(self):
        s = Q.Stats()
        s.add(row(proc_start_ns="123", monotonic_sequence="9", ppid="0"))
        self.assertEqual((s.no_start, s.no_seq, s.ppid_zero), (0, 0, 1))

    def test_zero_or_negative_coalesced_counts_as_one(self):
        s = Q.Stats()
        s.add(row(coalesced=0)); s.add(row(coalesced=-3))
        self.assertEqual(s.occurrences, 2)

    def test_rate_none_without_rows_and_bad_counter_refused(self):
        self.assertIsNone(Q.Stats().rate("no_start"))
        s = Q.Stats(); s.add(row(proc_start_ns=0))
        self.assertEqual(s.rate("no_start"), 1.0)
        for bad in ("rows", "occurrences", "seq", "nope"):
            with self.assertRaises(ValueError):
                s.rate(bad)


class Gaps(unittest.TestCase):
    def test_gap_lower_bound(self):
        s = Q.Stats()
        for q in (1, 2, 3, 7, 8):
            s.add(row(monotonic_sequence=q))
        g = s.sequence_gaps()["b"]
        self.assertEqual((g["seen"], g["span"], g["missing_at_least"], g["duplicates_suspected"]), (5, 8, 3, False))

    def test_no_gap_and_duplicates_flagged(self):
        s = Q.Stats()
        for q in (4, 5, 6):
            s.add(row(monotonic_sequence=q))
        self.assertEqual(s.sequence_gaps()["b"]["missing_at_least"], 0)
        d = Q.Stats()
        for q in (1, 2, 2, 2):
            d.add(row(monotonic_sequence=q))
        self.assertTrue(d.sequence_gaps()["b"]["duplicates_suspected"])
        self.assertEqual(d.sequence_gaps()["b"]["missing_at_least"], 0)

    def test_boots_are_separate_streams_and_rows_without_sequence_are_not_counted(self):
        s = Q.Stats()
        s.add(row(boot_id="a", monotonic_sequence=1)); s.add(row(boot_id="b", monotonic_sequence=1)); s.add(row(boot_id="", monotonic_sequence=5)); s.add(row(monotonic_sequence=0))
        self.assertEqual(sorted(s.sequence_gaps()), ["a", "b"])


class Merge(unittest.TestCase):
    def test_merge_equals_single_pass_for_disjoint_parts(self):
        rnd = random.Random(3)  # nosec B311
        rows = [row(machine_id=rnd.choice("xyz"), agent=rnd.choice(["v1", "v2"]), monotonic_sequence=i + 1, proc_start_ns=rnd.choice([0, 5]),
                    boot_id=rnd.choice(["", "b"]), coalesced=rnd.choice([1, 2, 9])) for i in range(400)]
        whole = Q.Ledger().extend(rows)
        a, b = Q.Ledger().extend(rows[:170]), Q.Ledger().extend(rows[170:])
        merged = a.merge(b)
        self.assertEqual(set(whole.by_key), set(merged.by_key))
        for k in whole.by_key:
            for c in Q._COUNTERS:
                self.assertEqual(getattr(whole.by_key[k], c), getattr(merged.by_key[k], c), (k, c))
            self.assertEqual(whole.by_key[k].seq, merged.by_key[k].seq, k)

    def test_merge_does_not_change_inputs(self):
        a = Q.Ledger().extend([row()]); b = Q.Ledger().extend([row()])
        a.merge(b)
        self.assertEqual(a.by_key[("c1", "m1", "v2")].rows, 1)

    def test_rollup_by_agent_finds_a_version_specific_gap(self):
        L = Q.Ledger()
        for i in range(10):
            L.add(row(agent="old", machine_id="m%d" % i, boot_id="", monotonic_sequence=0))
            L.add(row(agent="new", machine_id="m%d" % i, monotonic_sequence=i + 1))
        r = L.rollup("agent")
        self.assertEqual(r["old"].rate("no_boot"), 1.0)
        self.assertEqual(r["new"].rate("no_boot"), 0.0)
        self.assertEqual(len(L.rollup("machine_id")), 10)
        with self.assertRaises(ValueError):
            L.rollup("type")


class Trust(unittest.TestCase):
    def st(self, **kw):
        s = Q.Stats()
        for _ in range(100):
            s.add(row(**kw))
        return s

    def test_three_states(self):
        self.assertEqual(Q.identity_trust(self.st(), min_rows=50, max_missing_share=0.1)["state"], Q.TRUSTED)
        d = Q.identity_trust(self.st(proc_start_ns=0), min_rows=50, max_missing_share=0.1)
        self.assertEqual(d["state"], Q.DEGRADED); self.assertIn("process start time", d["reasons"][0])
        i = Q.identity_trust(self.st(), min_rows=101, max_missing_share=0.1)
        self.assertEqual(i["state"], Q.INSUFFICIENT)

    def test_boundary_is_strict_greater_than(self):
        s = Q.Stats()
        for k in range(10):
            s.add(row(proc_start_ns=0 if k < 1 else 5))
        self.assertEqual(Q.identity_trust(s, min_rows=1, max_missing_share=0.1)["state"], Q.TRUSTED)       # exactly 10%
        self.assertEqual(Q.identity_trust(s, min_rows=1, max_missing_share=0.09)["state"], Q.DEGRADED)

    def test_exactly_min_rows_is_enough(self):
        self.assertEqual(Q.identity_trust(self.st(), min_rows=100, max_missing_share=0.1)["state"], Q.TRUSTED)
        self.assertEqual(Q.identity_trust(self.st(), min_rows=101, max_missing_share=0.1)["state"], Q.INSUFFICIENT)

    def test_empty_is_insufficient_not_trusted(self):
        self.assertEqual(Q.identity_trust(Q.Stats(), min_rows=1, max_missing_share=0.5)["state"], Q.INSUFFICIENT)

    def test_policy_validated(self):
        for kw in (dict(min_rows=0, max_missing_share=0.1), dict(min_rows=1, max_missing_share=1.5), dict(min_rows=1, max_missing_share=-0.1)):
            with self.assertRaises(ValueError):
                Q.identity_trust(Q.Stats(), **kw)


class Sql(unittest.TestCase):
    COLUMNS = {"customer_id", "machine_id", "agent", "coalesced", "proc_start_ns", "parent_start_ns", "boot_id", "monotonic_sequence", "ppid", "received_dt"}

    KEYWORDS = {"SELECT", "AS", "count", "sum", "greatest", "countIf", "FROM", "ghostit", "ghost_events", "WHERE", "toDateTime", "since", "until",
                "GROUP", "BY", "AND"}

    def test_sql_uses_only_known_columns_keywords_and_aliases(self):
        sql = Q.CLICKHOUSE_AGGREGATE_SQL
        tokens = set(re.findall(r"[A-Za-z_]+", sql))
        self.assertEqual(tokens - self.COLUMNS - self.KEYWORDS - set(Q._COUNTERS), set())
        for c in Q._COUNTERS:
            self.assertIn("AS %s" % c, sql)
        self.assertIn("GROUP BY customer_id, machine_id, agent", sql)


if __name__ == "__main__":
    unittest.main()
