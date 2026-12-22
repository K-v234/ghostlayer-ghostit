// Host test for the account cache logic (no Windows needed):  g++ -std=c++17 -I src tests/test_account_cache.cpp src/account_cache.cpp -o /tmp/t && /tmp/t
#include "account_cache.h"
#include <cstdio>
#include <cstdlib>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); ++failures; } } while (0)

int main() {
    // service or person
    CHECK(is_service_sid(5, 18, 1));            // SYSTEM
    CHECK(is_service_sid(5, 19, 1));            // LOCAL SERVICE
    CHECK(is_service_sid(5, 20, 1));            // NETWORK SERVICE
    CHECK(is_service_sid(5, 80, 6));            // NT SERVICE\something
    CHECK(is_service_sid(5, 96, 3));            // UMFD
    CHECK(!is_service_sid(5, 21, 5));           // a normal account (S-1-5-21-...)
    CHECK(!is_service_sid(5, 32, 2));           // BUILTIN\Administrators group is not a service
    CHECK(!is_service_sid(1, 18, 1));           // wrong authority
    CHECK(!is_service_sid(5, 18, 3));           // right first number but not the 1-part SID

    // numbers the identity rule reads
    CHECK(uid_for_account(true, 18) == 18);
    CHECK(uid_for_account(true, 99999) == 18);                 // never a person-sized number for a service
    CHECK(uid_for_account(false, 500) >= 1000);                // built-in Administrator is a person
    CHECK(uid_for_account(false, 1001) >= 100000);
    CHECK(uid_for_account(false, 0) >= 100000);                // even an odd 0 RID never lands under 1000

    // cache behaviour with a fake clock and resolver
    uint64_t now = 1000;
    int calls = 0;
    bool fail = false;
    AccountCache c([&](uint32_t pid, AccountInfo& o) {
        ++calls;
        if (fail) return false;
        o.name = "PC\\user" + std::to_string(pid); o.uid = 100000 + pid; o.known = true; return true;
    }, [&] { return now; }, 4, 1000, 300);

    AccountInfo a;
    CHECK(c.get(10, false, a) && a.name == "PC\\user10" && a.uid == 100010);
    CHECK(calls == 1);
    CHECK(c.get(10, false, a) && calls == 1);                  // cached
    CHECK(c.peek(10, a) && a.uid == 100010);
    CHECK(!c.peek(11, a));                                     // peek never resolves
    CHECK(calls == 1);

    // process start of a reused pid forces a fresh look
    CHECK(c.get(10, true, a) && calls == 2);

    // entries expire
    now += 1001;
    CHECK(!c.peek(10, a));
    CHECK(c.get(10, false, a) && calls == 3);

    // failures are remembered briefly, so a vanished process is not retried on every event
    fail = true;
    CHECK(!c.get(20, false, a)); int after = calls;
    CHECK(!c.get(20, false, a) && calls == after);
    now += 301;
    CHECK(!c.get(20, false, a) && calls == after + 1);
    // after the failure window a success is picked up
    fail = false; now += 301;
    CHECK(c.get(20, false, a) && a.known);

    // table size stays bounded
    for (uint32_t p = 100; p < 140; ++p) c.get(p, false, a);
    CHECK(c.size() <= 4);

    // a throwing resolver is treated as unknown
    AccountCache t([](uint32_t, AccountInfo&) -> bool { throw 1; }, [&] { return now; });
    CHECK(!t.get(1, false, a));

    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("account cache: all checks pass\n");
    return 0;
}
