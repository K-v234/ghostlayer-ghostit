// Host test: g++ -std=c++17 -I src tests/test_start_cache.cpp src/start_cache.cpp -o /tmp/t && /tmp/t
#include "start_cache.h"
#include <cstdio>
#include <map>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

int main() {
    uint64_t t = 1000;                          // fake clock, ms
    std::map<uint32_t, uint64_t> os;            // what the "operating system" answers: pid -> start (absent = process gone / denied)
    int calls = 0;
    StartCache c([&](uint32_t pid, StartInfo& o) { ++calls; auto it = os.find(pid); if (it == os.end()) return false; o.start_ns = it->second; o.known = true; return true; },
                 [&] { return t; }, 8, 120000, 10000, 5000);
    StartInfo s;

    // pure rules
    CHECK(start_plausible_for_event(100, 100) && start_plausible_for_event(99, 100));
    CHECK(!start_plausible_for_event(101, 100) && !start_plausible_for_event(0, 100) && !start_plausible_for_event(5, 0));
    CHECK(parent_start_plausible(50, 60) && parent_start_plausible(60, 60));
    CHECK(!parent_start_plausible(61, 60) && !parent_start_plausible(0, 60) && !parent_start_plausible(5, 0));

    // unknown process: false, and peek never calls the resolver
    CHECK(!c.get(10, false, s) && calls == 1);
    CHECK(!c.peek(10, s) && !c.peek(99, s) && calls == 1);

    // known process: resolved once, served from the cache inside the re-check time, visible to peek
    os[20] = 5000;
    CHECK(c.get(20, true, s) && s.start_ns == 5000 && calls == 2);
    t += 1000;
    CHECK(c.get(20, false, s) && s.start_ns == 5000 && calls == 2);
    CHECK(c.peek(20, s) && s.start_ns == 5000);

    // pid reuse announced by a process-start event: the new start time wins
    os[20] = 9000;
    CHECK(c.get(20, true, s) && s.start_ns == 9000);
    CHECK(c.peek(20, s) && s.start_ns == 9000);

    // pid reuse with a MISSED start event: found again after the re-check time, the old start time does not live on
    os[20] = 12000;
    t += 1000;
    CHECK(c.get(20, false, s) && s.start_ns == 9000);        // inside the re-check time: still the cached one (bounded staleness)
    t += 5000;
    CHECK(c.get(20, false, s) && s.start_ns == 12000);       // after it: replaced
    CHECK(c.peek(20, s) && s.start_ns == 12000);

    // the process exits: late events keep its start time, and the lookup is not repeated on every event
    os.erase(20);
    t += 6000;
    int before = calls;
    CHECK(c.get(20, false, s) && s.start_ns == 12000 && calls == before + 1);
    CHECK(c.get(20, false, s) && s.start_ns == 12000 && calls == before + 1);   // checked just now
    // ...until the entry was last confirmed longer ago than the lifetime: then unknown, never a stale guess
    t += 130000;
    CHECK(!c.get(20, false, s));
    CHECK(!c.peek(20, s));

    // a forced refresh that fails drops the old start time (a reused pid must not inherit it)
    os[30] = 7000;
    CHECK(c.get(30, true, s) && s.start_ns == 7000);
    os.erase(30);
    CHECK(!c.get(30, true, s));
    CHECK(!c.peek(30, s));

    // failures are remembered for a short time, so a busy unknown pid does not hit the resolver on every event
    before = calls;
    CHECK(!c.get(40, false, s) && calls == before + 1);
    CHECK(!c.get(40, false, s) && calls == before + 1);
    t += 11000;
    os[40] = 3000;
    CHECK(c.get(40, false, s) && s.start_ns == 3000);

    // a resolver that answers "known" with a zero start is not a start time
    StartCache z([](uint32_t, StartInfo& o) { o.known = true; o.start_ns = 0; return true; }, [&] { return t; });
    CHECK(!z.get(1, true, s) && !z.peek(1, s));
    // a throwing resolver is unknown, not a crash
    StartCache th([](uint32_t, StartInfo&) -> bool { throw 1; }, [&] { return t; });
    CHECK(!th.get(1, true, s));

    // peek alone honours the lifetime (no get in between)
    os[50] = 4000;
    CHECK(c.get(50, true, s) && c.peek(50, s));
    t += 121000;
    CHECK(!c.peek(50, s));

    // bounded table
    StartCache b([&](uint32_t pid, StartInfo& o) { o.start_ns = 1000 + pid; o.known = true; return true; }, [&] { return t; }, 4);
    for (uint32_t p = 100; p < 120; ++p) CHECK(b.get(p, true, s) && s.start_ns == 1000 + p);
    CHECK(b.size() <= 4);

    std::printf("start_cache: ok\n");

    // seed: a start event's own CreateTime survives an already-exited process
    {
        uint64_t t2 = 1000; int calls2 = 0;
        StartCache d([&](uint32_t, StartInfo&) { ++calls2; return false; }, [&] { return t2; }, 8, 120000, 10000, 5000);
        StartInfo q;
        d.seed(77, 4242);
        CHECK(d.peek(77, q) && q.start_ns == 4242);
        CHECK(d.get(77, true, q) && q.start_ns == 4242 && calls2 == 0);     // forced refresh of the same start event: no lookup
        d.seed(77, 9999);                                                    // pid reused: the new start wins
        CHECK(d.peek(77, q) && q.start_ns == 9999);
        d.seed(4, 5); d.seed(0, 5); d.seed(78, 0);                           // system pids and zero are never seeded
        CHECK(!d.peek(4, q) && !d.peek(0, q) && !d.peek(78, q));
        t2 += 200000;                                                        // older than the lifetime: gone
        CHECK(!d.peek(77, q));
        CHECK(create_time_plausible(100, 100) && create_time_plausible(100, 100 + 60000000000ULL));
        CHECK(!create_time_plausible(101, 100) && !create_time_plausible(0, 100) && !create_time_plausible(100, 100 + 60000000001ULL));
    }
    return 0;
}
