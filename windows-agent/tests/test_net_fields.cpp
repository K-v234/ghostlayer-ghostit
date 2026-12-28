// Host test: g++ -std=c++17 -I src tests/test_net_fields.cpp -o /tmp/t && /tmp/t
#include "net_fields.h"
#include <cstdio>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main() {
    using namespace ghost_net;
    // values seen on the lab PC (win-test-01) and the ports they stand for
    CHECK(port_from_network_order(20480) == 80);
    CHECK(port_from_network_order(47873) == 443);
    CHECK(port_from_network_order(57365) == 5600);
    CHECK(port_from_network_order(35875) == 9100);
    // swapping twice returns the original; zero and 0xFFFF are fixed points of the swap
    for (uint32_t v : {1u, 80u, 443u, 8080u, 49152u, 65535u}) CHECK(port_from_network_order(port_from_network_order(v)) == v);
    CHECK(port_from_network_order(0) == 0);
    // only the low 16 bits count (the provider hands over a wider integer)
    CHECK(port_from_network_order(0x10000u | 20480u) == 80);
    // destination text
    CHECK(dest_text("23.48.226.10") == "23.48.226.10");
    CHECK(dest_text("127.0.0.1") == "127.0.0.1");
    CHECK(dest_text("fe80::1ff:fe23:4567:890a") == "fe80::1ff:fe23:4567:890a");
    CHECK(dest_text("::1") == "::1");
    CHECK(dest_text("").empty());
    CHECK(dest_text("C:\\Windows\\x.exe").empty());                 // a file path is never an address
    CHECK(dest_text("10.0.0.1 extra").empty());                      // spaces refused
    CHECK(dest_text(std::string("10.0.0.1\0x", 10)).empty());        // control character refused
    CHECK(dest_text(std::string(56, '1')).empty());                  // longer than the field can hold
    // owner process: the payload wins when it is a real id, otherwise the header's id stays
    CHECK(owner_pid(4, 29736) == 29736);
    CHECK(owner_pid(4, 0) == 4);
    CHECK(owner_pid(4, 0xFFFFFFFFu) == 4);
    CHECK(owner_pid(0, 812) == 812);
    CHECK(owner_pid(500, 500) == 500);
    std::printf("ok\n");
    return 0;
}
