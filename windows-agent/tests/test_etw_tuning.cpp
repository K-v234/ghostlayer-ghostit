// Host test: g++ -std=c++17 -I src tests/test_etw_tuning.cpp -o /tmp/t && /tmp/t
#include "etw_tuning.h"
#include <cstdio>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main() {
    EtwTuning d = etw_tuning_from(nullptr, nullptr);
    CHECK(d.buffer_kb == 64 && d.min_buffers == 4 && d.max_buffers == 64);             // defaults unchanged
    EtwTuning a = etw_tuning_from("256", "128");
    CHECK(a.buffer_kb == 256 && a.max_buffers == 128 && a.min_buffers == 4);
    EtwTuning lo = etw_tuning_from("16", "16"), hi = etw_tuning_from("1024", "64");
    CHECK(lo.buffer_kb == 16 && lo.max_buffers == 16 && hi.buffer_kb == 1024 && hi.max_buffers == 64);
    EtwTuning bad = etw_tuning_from("15", "513");                                       // out of range: default for each
    CHECK(bad.buffer_kb == 64 && bad.max_buffers == 64);
    CHECK(etw_tuning_from("1025", "64").buffer_kb == 64 && etw_tuning_from("64", "15").max_buffers == 64);
    EtwTuning junk = etw_tuning_from("12a", "-5");
    CHECK(junk.buffer_kb == 64 && junk.max_buffers == 64);
    CHECK(etw_tuning_from("", "999999999999").max_buffers == 64);
    EtwTuning one = etw_tuning_from("512", nullptr);                                    // one valid, one missing: 512 * 64 = 32 MB is fine
    CHECK(one.buffer_kb == 512 && one.max_buffers == 64);
    EtwTuning big = etw_tuning_from("1024", "512");                                     // 512 MB total: refused, defaults
    CHECK(big.buffer_kb == 64 && big.max_buffers == 64);
    EtwTuning edge = etw_tuning_from("1024", "64");                                     // exactly 64 MB: allowed
    CHECK(edge.buffer_kb == 1024 && edge.max_buffers == 64);
    EtwTuning over = etw_tuning_from("1024", "65");                                     // 65 MB: one buffer over the limit, refused
    CHECK(over.buffer_kb == 64 && over.max_buffers == 64);
    std::printf("etw_tuning: ok\n");
    return 0;
}
