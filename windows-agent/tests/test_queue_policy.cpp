// Host test: g++ -std=c++17 -I src tests/test_queue_policy.cpp -o /tmp/t && /tmp/t
#include "queue_policy.h"
#include <cstdio>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main() {
    QueuePolicy d = queue_policy_from(nullptr, nullptr);
    CHECK(d.max == 20000 && !d.shed_file_first);                                       // defaults are the old behaviour
    CHECK(queue_decide(19999, d, 0x04) == QueueAction::Accept);
    CHECK(queue_decide(20000, d, 0x04) == QueueAction::DropOldest);     // shed off: oldest goes, whatever the new event is
    CHECK(queue_decide(20000, d, 0x01) == QueueAction::DropOldest);
    QueuePolicy s = queue_policy_from("50000", "1");
    CHECK(s.max == 50000 && s.shed_file_first);
    CHECK(queue_decide(49999, s, 0x03) == QueueAction::Accept);          // not full: nothing is shed
    CHECK(queue_decide(50000, s, 0x03) == QueueAction::DropNew);
    CHECK(queue_decide(50000, s, 0x04) == QueueAction::DropNew);
    CHECK(queue_decide(50000, s, 0x01) == QueueAction::DropOldest); // process and network keep the old rule
    CHECK(queue_decide(50000, s, 0x07) == QueueAction::DropOldest);
    CHECK(queue_decide(50000, s, 0x05) == QueueAction::DropOldest);    // only open and write are noise
    CHECK(queue_policy_from("999", nullptr).max == 20000 && queue_policy_from("1000", nullptr).max == 1000);
    CHECK(queue_policy_from("1000000", nullptr).max == 1000000 && queue_policy_from("1000001", nullptr).max == 20000);
    CHECK(queue_policy_from("12x", nullptr).max == 20000 && queue_policy_from("-5", nullptr).max == 20000 && queue_policy_from("", nullptr).max == 20000);
    CHECK(!queue_policy_from(nullptr, "0").shed_file_first && !queue_policy_from(nullptr, "11").shed_file_first && !queue_policy_from(nullptr, "true").shed_file_first);
    CHECK(queue_policy_from(nullptr, "1").shed_file_first);
    std::printf("queue_policy: ok\n");
    return 0;
}
