// Host test: g++ -std=c++17 -I src tests/test_source_stamp.cpp -o /tmp/t && /tmp/t
#include "source_stamp.h"
#include <cstdio>
#include <set>
#include <thread>
#include <vector>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main() {
    ghost_src::SourceStamper s(1777000000000ULL);
    CHECK(s.stamp("{\"type\":\"x\"}") == "{\"src\":\"1777000000000.1\",\"type\":\"x\"}");
    CHECK(s.stamp("{}") == "{\"src\":\"1777000000000.2\"}");
    CHECK(s.stamp("not json") == "not json");
    CHECK(s.stamp("") == "");
    // a line that already has a name keeps it (replay) and does not use up a number
    std::string named = s.stamp("{\"type\":\"y\"}");
    CHECK(named == "{\"src\":\"1777000000000.3\",\"type\":\"y\"}");
    CHECK(s.stamp(named) == named);
    CHECK(s.stamp("{\"type\":\"z\"}") == "{\"src\":\"1777000000000.4\",\"type\":\"z\"}");
    // two runs never share a name
    ghost_src::SourceStamper t(1777000000001ULL);
    CHECK(t.stamp("{\"a\":1}") != s.stamp("{\"a\":1}"));
    // many threads: every name is distinct
    ghost_src::SourceStamper m(5ULL);
    std::vector<std::thread> th; std::vector<std::vector<std::string>> out(4);
    for (int i = 0; i < 4; i++) th.emplace_back([&, i] { for (int k = 0; k < 5000; k++) out[i].push_back(m.stamp("{\"k\":1}")); });
    for (auto& x : th) x.join();
    std::set<std::string> u; for (auto& v : out) for (auto& l : v) u.insert(l);
    CHECK(u.size() == 20000);
    std::puts("source_stamp: ok");
    return 0;
}
