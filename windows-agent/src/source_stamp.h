// Gives every event a name when it is created: "src":"<collector start in ms>.<counter>".
// The name is part of the line, so a line that is sent again (replay of the unconfirmed window, the offline buffer after a restart)
// carries the SAME name and the platform can tell a repeat from a new event. A new collector run has a new start time, so a name is
// never reused after a restart. Header-only and free of Windows calls so the logic is tested on any host
// (g++ -std=c++17 -I src tests/test_source_stamp.cpp).
#pragma once
#include <atomic>
#include <cstdint>
#include <string>

namespace ghost_src {

class SourceStamper {
public:
    // epoch_ms: when this collector run started (milliseconds since 1970). Two runs must not share it.
    explicit SourceStamper(uint64_t epoch_ms) : epoch_(std::to_string(epoch_ms)) {}

    // Returns the line with "src" as its first member. A line that is not a JSON object, or already has a "src", is returned as it is.
    std::string stamp(const std::string& line) {
        if (line.size() < 2 || line[0] != '{') return line;
        if (line.find("\"src\":") != std::string::npos && line.find("\"src\":") < 64) return line;   // already named: a replay
        const uint64_t n = counter_.fetch_add(1, std::memory_order_relaxed) + 1;
        const std::string name = "\"src\":\"" + epoch_ + "." + std::to_string(n) + "\"";
        if (line[1] == '}') return "{" + name + "}";
        return "{" + name + "," + line.substr(1);
    }

private:
    std::string epoch_;
    std::atomic<uint64_t> counter_{0};
};

}  // namespace ghost_src
