// Host test: g++ -std=c++17 -I src tests/test_loss_report.cpp -o /tmp/t && /tmp/t
#include "loss_report.h"
#include <cstdio>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
static bool has(const std::string& s, const char* x) { return s.find(x) != std::string::npos; }
int main() {
    using ghost_loss::LossReporter;
    // a counter that could not be read is shown as such, never as 0 (0 would read as "nothing lost")
    CHECK(ghost_loss::counter_text(false, 0) == "unavailable");
    CHECK(ghost_loss::counter_text(false, 7) == "unavailable");
    CHECK(ghost_loss::counter_text(true, 0) == "0");                 // a real zero is still a zero
    CHECK(ghost_loss::counter_text(true, 12) == "12");
    LossReporter r(30);
    CHECK(r.tick(100, 1, 0, 0, 0) == "");                       // quiet: nothing
    CHECK(r.tick(105, 1, 0, 0, 0) == "");
    std::string j = r.tick(110, 5, 12, 1, 0);                   // first loss is reported at once
    CHECK(has(j, "\"type\":\"telemetry_loss\"") && has(j, "\"priority\":\"critical\""));
    CHECK(has(j, "\"events_lost\":12") && has(j, "\"rt_buffers_lost\":1") && has(j, "\"total_events_lost\":12"));
    CHECK(has(j, "new: events_lost=12 rt_buffers_lost=1 queue_dropped=0 | totals: events_lost=12"));   // numbers also in the stored text
    CHECK(r.tick(115, 6, 12, 1, 0) == "");                       // counters did not move
    // loss inside the interval stays pending, then goes out with the next report, nothing is dropped
    CHECK(r.tick(120, 7, 20, 1, 3) == "");
    CHECK(r.tick(125, 8, 25, 1, 3) == "");
    j = r.tick(141, 9, 25, 1, 3);
    CHECK(has(j, "\"events_lost\":13") && has(j, "\"queue_dropped\":3") && has(j, "\"total_events_lost\":25") && has(j, "\"interval_s\":31"));
    // an announced session restart: the new session's counter is new loss, not compared with the old one
    r.note_session_restart();
    j = r.tick(200, 10, 4, 0, 3);
    CHECK(has(j, "\"events_lost\":4") && has(j, "\"queue_dropped\":0") && has(j, "\"total_events_lost\":29"));
    // an unannounced reset (value lower than before) is read the same way
    j = r.tick(240, 11, 1, 0, 3);
    CHECK(j == "" || has(j, "\"events_lost\":1"));
    j = r.tick(300, 12, 1, 0, 3);
    CHECK(j == "");                                              // unchanged: silent
    // the process counter is not reset by a session restart
    r.note_session_restart();
    j = r.tick(400, 13, 0, 0, 5);
    CHECK(has(j, "\"queue_dropped\":2") && !has(j, "\"events_lost\":1,"));
    // interval is clamped
    LossReporter fast(1);
    CHECK(fast.tick(0, 1, 1, 0, 0) != "");
    CHECK(fast.tick(2, 2, 2, 0, 0) == "");                       // clamped to 5 s
    CHECK(fast.tick(6, 3, 2, 0, 0) != "");
    std::puts("loss_report: ok");
    return 0;
}
