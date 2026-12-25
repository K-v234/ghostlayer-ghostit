// Host test for the collector's acknowledgement logic (no Windows needed):
//   g++ -std=c++17 -I src tests/test_ack_window.cpp -o /tmp/t && /tmp/t
// The strings are the ones agent/winsidecar/src/lib.rs writes (READY_LINE "#READY v1\n", "#ACK <n>\n").
#include "ack_window.h"
#include <cstdio>
#include <string>

using namespace ghost_ack;
static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

int main() {
    // --- parsing
    uint64_t n = 0;
    CHECK(parse_ack("#ACK 0", n) && n == 0);
    CHECK(parse_ack("#ACK 301", n) && n == 301);
    CHECK(parse_ack("#ACK 18446744073709551615", n) && n == UINT64_MAX);
    CHECK(!parse_ack("#ACK 18446744073709551616", n));   // overflow
    CHECK(!parse_ack("#ACK ", n));
    CHECK(!parse_ack("#ACK", n));
    CHECK(!parse_ack("#ACK 12x", n));
    CHECK(!parse_ack("#ACK -1", n));
    CHECK(!parse_ack("ACK 5", n));
    CHECK(!parse_ack("#READY v1", n));
    CHECK(parse_ack("#ACK 7\r", n) && n == 7);          // a CR from a Windows peer is tolerated
    CHECK(is_ready("#READY v1"));
    CHECK(!is_ready("#ACK 1"));
    CHECK(!is_ready("{\"type\":\"heartbeat\"}"));
    CHECK(std::string(HELLO_LINE) == "#HELLO v1\n");

    // --- the stream is cut into lines whatever the chunking
    {
        LineSplitter sp;
        std::vector<std::string> out;
        const std::string wire = "#READY v1\n#ACK 5\n#ACK 9\n";
        for (char c : wire) sp.feed(&c, 1, out);          // one byte at a time
        CHECK(out.size() == 3 && out[0] == "#READY v1" && out[1] == "#ACK 5" && out[2] == "#ACK 9");
        out.clear();
        sp.feed("#AC", 3, out); CHECK(out.empty());
        sp.feed("K 12\n", 5, out); CHECK(out.size() == 1 && out[0] == "#ACK 12");
    }
    {   // a line that never ends cannot grow the buffer: it is dropped, and the next good line is still read
        LineSplitter sp(16);
        std::vector<std::string> out;
        std::string junk(1000, 'x');
        sp.feed(junk.data(), junk.size(), out);
        sp.feed("\n#ACK 3\n", 8, out);
        CHECK(out.size() == 1 && out[0] == "#ACK 3");
    }

    // --- window basics
    using C = AckWindow::Clock;
    auto t0 = C::now();
    {
        AckWindow w(100, 1 << 20);
        for (int i = 0; i < 10; ++i) CHECK(w.add("line" + std::to_string(i), t0));
        CHECK(w.size() == 10 && w.sent() == 10 && w.acked() == 0);
        w.ack(4);
        CHECK(w.size() == 6 && w.acked() == 4);
        w.ack(4);                                          // a repeat changes nothing
        CHECK(w.size() == 6);
        w.ack(2);                                          // an older number changes nothing
        CHECK(w.size() == 6 && w.acked() == 4);
        w.ack(11);                                         // more than was ever sent: ignored, nothing is forgotten
        CHECK(w.size() == 6 && w.acked() == 4);
        auto rest = w.take_all();
        CHECK(rest.size() == 6 && rest.front() == "line4" && rest.back() == "line9");   // oldest first, nothing lost
        CHECK(w.size() == 0 && w.bytes() == 0);
        w.reset();
        CHECK(w.sent() == 0);
        CHECK(w.add("again", t0) && w.sent() == 1);        // numbering restarts on a new connection
    }
    {   // a full window refuses new lines instead of dropping old ones
        AckWindow w(3, 1 << 20);
        CHECK(w.add("a", t0) && w.add("b", t0) && w.add("c", t0));
        CHECK(!w.add("d", t0) && w.size() == 3 && w.sent() == 3);   // refused lines are not counted as sent
        w.ack(1);
        CHECK(w.add("d", t0) && w.sent() == 4);
        auto rest = w.take_all();
        CHECK(rest.size() == 3 && rest[0] == "b" && rest[2] == "d");
    }
    {   // the byte limit also holds
        AckWindow w(1000, 10);
        CHECK(w.add("123456", t0));
        CHECK(!w.add("12345", t0));
        CHECK(w.add("1234", t0));
        CHECK(w.bytes() == 10);
        w.ack(1);
        CHECK(w.bytes() == 4);
    }
    {   // overdue
        AckWindow w;
        using ms = std::chrono::milliseconds;
        CHECK(!w.overdue(t0 + ms(100000), ms(1000)));      // nothing waiting
        w.add("x", t0);
        CHECK(!w.overdue(t0 + ms(500), ms(1000)));
        CHECK(w.overdue(t0 + ms(1500), ms(1000)));
        w.ack(1);
        CHECK(!w.overdue(t0 + ms(100000), ms(1000)));
    }

    // --- a whole story: send 5, get an ack for 3, the sidecar dies, the remaining two are replayed
    {
        AckWindow w;
        for (int i = 1; i <= 5; ++i) w.add("e" + std::to_string(i), t0);
        std::vector<std::string> wire; LineSplitter sp; sp.feed("#ACK 3\n", 7, wire);
        uint64_t k; CHECK(wire.size() == 1 && parse_ack(wire[0], k)); w.ack(k);
        auto replay = w.take_all();
        CHECK(replay.size() == 2 && replay[0] == "e4" && replay[1] == "e5");
    }

    // --- oldest_age_ms: for the log, 0 when nothing waits
    {
        AckWindow w;
        auto t0 = AckWindow::Clock::now();
        CHECK(w.oldest_age_ms(t0) == 0);
        w.add("a", t0);
        w.add("b", t0 + std::chrono::milliseconds(500));
        CHECK(w.oldest_age_ms(t0 + std::chrono::milliseconds(1500)) == 1500);   // measured from the OLDEST line
        w.ack(1);
        CHECK(w.oldest_age_ms(t0 + std::chrono::milliseconds(1500)) == 1000);
        w.ack(2);
        CHECK(w.oldest_age_ms(t0 + std::chrono::milliseconds(1500)) == 0);
    }

    if (failures == 0) std::printf("ok\n");
    return failures == 0 ? 0 : 1;
}
