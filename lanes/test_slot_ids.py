import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from archive_writer import SlotIdAllocator, SLOT_PIPELINE, SLOT_RAW, SLOT_ALERT


def test_two_processes_never_issue_the_same_id_in_the_same_millisecond():
    raw, alert, pipe = SlotIdAllocator(SLOT_RAW), SlotIdAllocator(SLOT_ALERT), SlotIdAllocator(SLOT_PIPELINE)
    seen = set()
    for i in range(3000):
        now = 1_800_000_000 + (i // 50) * 0.001            # 50 ids per process per millisecond
        for a in (raw, alert, pipe):
            v = a.next(now)
            assert v not in seen
            seen.add(v)
    assert len(seen) == 9000


def test_strictly_increasing_even_when_a_millisecond_is_used_up_or_the_clock_steps_back():
    a = SlotIdAllocator(SLOT_RAW)
    last = 0
    for i in range(2000):                                  # 2000 ids in one millisecond: more than 256 fit, so it borrows
        v = a.next(1_800_000_000.0005)
        assert v > last
        last = v
    assert a.next(1_700_000_000.0) > last                  # clock far in the past: still larger


def test_time_order_and_magnitude_match_the_old_format():
    v = SlotIdAllocator(SLOT_ALERT).next(1_800_000_000.123)
    assert v >> 10 == 1_800_000_000_123
    assert (v >> 8) & 3 == SLOT_ALERT


def test_seed_makes_the_next_id_larger_than_anything_stored():
    a = SlotIdAllocator(SLOT_RAW)
    stored = (1_800_000_500_000 << 10) | 0x3FF             # an old-format id far ahead of the clock
    a.seed(stored)
    assert a.next(1_800_000_000.0) > stored


def test_slot_range_is_checked():
    for bad in (-1, 4):
        try:
            SlotIdAllocator(bad)
        except ValueError:
            continue
        raise AssertionError("slot %d accepted" % bad)


def test_pipeline_ids_stay_in_slot_zero_and_increase():
    import re
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "pipeline", "server_v2.py")).read()
    ns = {}
    exec(re.search(r"def _pipeline_slot_next.*?return n\n", src, re.S).group(0), ns)
    c, prev = (1_800_000_000_000 << 10) - 1, 0
    for _ in range(5000):
        c = ns["_pipeline_slot_next"](c)
        assert (c >> 8) & 3 == SLOT_PIPELINE and c > prev
        prev = c
