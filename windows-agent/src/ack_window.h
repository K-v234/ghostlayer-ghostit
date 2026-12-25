// ack_window.h: the collector's half of the sidecar acknowledgement protocol (WIN-07), with no Windows or socket code in it so it is
// tested on any machine (tests/test_ack_window.cpp).
//
// Protocol, version 1 (the sidecar side is agent/winsidecar/src/lib.rs):
//   collector -> sidecar   "#HELLO v1"  right after the key line
//   sidecar   -> collector "#READY v1"  only when it understands the protocol; an old sidecar stays silent, so the collector
//                                       falls back to the old behaviour (send and forget) for that connection
//   sidecar   -> collector "#ACK <n>"   cumulative: the first n EVENT lines sent on this connection are in the sidecar's outbox
// Event lines are counted from 1 on every connection. Heartbeats, the key line and "#" lines are not events and are not counted.
//
// The window keeps every event line that was sent but not yet acknowledged. When the connection ends for any reason the
// remaining lines are taken out and written to the offline buffer, so a crash or restart of the sidecar can cause a duplicate
// (a line that was stored but whose acknowledgement never arrived), never a loss.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <string>
#include <vector>

namespace ghost_ack {

constexpr const char* HELLO_LINE = "#HELLO v1\n";

// "#ACK 123" -> true, n = 123. Anything else (including a number with trailing junk, or one that overflows) -> false.
inline bool parse_ack(const std::string& line, uint64_t& n)
{
    static const std::string prefix = "#ACK ";
    if (line.compare(0, prefix.size(), prefix) != 0 || line.size() == prefix.size() || line.size() > prefix.size() + 20) return false;
    uint64_t v = 0;
    for (size_t i = prefix.size(); i < line.size(); ++i) {
        char c = line[i];
        if (c == '\r' && i + 1 == line.size()) break;
        if (c < '0' || c > '9') return false;
        uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    n = v;
    return true;
}

inline bool is_ready(const std::string& line)
{
    return line.compare(0, 6, "#READY") == 0;
}

// Cuts a byte stream into lines. A line longer than max_line is dropped (never buffered without bound).
class LineSplitter {
public:
    explicit LineSplitter(size_t max_line = 256) : max_line_(max_line) {}
    void feed(const char* data, size_t len, std::vector<std::string>& out)
    {
        for (size_t i = 0; i < len; ++i) {
            char c = data[i];
            if (c == '\n') {
                if (!overflow_ && !cur_.empty()) out.push_back(cur_);
                cur_.clear();
                overflow_ = false;
            } else if (!overflow_) {
                if (cur_.size() >= max_line_) { overflow_ = true; cur_.clear(); }
                else cur_.push_back(c);
            }
        }
    }
    void clear() { cur_.clear(); overflow_ = false; }
private:
    size_t max_line_;
    std::string cur_;
    bool overflow_ = false;
};

class AckWindow {
public:
    using Clock = std::chrono::steady_clock;

    AckWindow(size_t max_events = 20000, size_t max_bytes = 32u * 1024 * 1024)
        : max_events_(max_events), max_bytes_(max_bytes) {}

    // Records a line that is about to be sent on the current connection. Returns false (and records nothing) when the window is full:
    // the caller then writes the line to the offline buffer instead of sending it, so it can never be delivered twice by accident.
    bool add(const std::string& line, Clock::time_point now)
    {
        if (q_.size() >= max_events_ || bytes_ + line.size() > max_bytes_) return false;
        ++sent_;
        q_.push_back(Entry{sent_, line, now});
        bytes_ += line.size();
        return true;
    }

    // Cumulative acknowledgement: forgets every line up to position n. An n beyond what was sent is ignored (a confused peer).
    void ack(uint64_t n)
    {
        if (n > sent_) return;
        while (!q_.empty() && q_.front().pos <= n) {
            bytes_ -= q_.front().line.size();
            q_.pop_front();
        }
        if (n > acked_) acked_ = n;
    }

    // True when the oldest unacknowledged line has waited longer than `timeout`: the sidecar is hung or the link is dead.
    bool overdue(Clock::time_point now, std::chrono::milliseconds timeout) const
    {
        return !q_.empty() && now - q_.front().at > timeout;
    }

    // How long the oldest unacknowledged line has been waiting (0 when nothing is waiting). For the log.
    long long oldest_age_ms(Clock::time_point now) const
    {
        return q_.empty() ? 0 : std::chrono::duration_cast<std::chrono::milliseconds>(now - q_.front().at).count();
    }

    // Everything not acknowledged, oldest first, and the window is emptied.
    std::vector<std::string> take_all()
    {
        std::vector<std::string> v;
        v.reserve(q_.size());
        for (auto& e : q_) v.push_back(std::move(e.line));
        q_.clear();
        bytes_ = 0;
        return v;
    }

    // A new connection starts counting from 1 again. Only valid when the window is empty.
    void reset() { q_.clear(); bytes_ = 0; sent_ = 0; acked_ = 0; }

    size_t   size() const  { return q_.size(); }
    size_t   bytes() const { return bytes_; }
    uint64_t sent() const  { return sent_; }
    uint64_t acked() const { return acked_; }
    bool     has_room(size_t headroom_events) const { return q_.size() + headroom_events <= max_events_; }
    size_t   max_events() const { return max_events_; }

private:
    struct Entry { uint64_t pos; std::string line; Clock::time_point at; };
    std::deque<Entry> q_;
    size_t   max_events_;
    size_t   max_bytes_;
    size_t   bytes_ = 0;
    uint64_t sent_ = 0;
    uint64_t acked_ = 0;
};

}  // namespace ghost_ack
