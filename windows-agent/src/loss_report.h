// Windows telemetry-loss report (WI-DL-03). Turns the cumulative loss counters the collector can read into ONE durable event
// "telemetry_loss" (priority critical) when something moved, like the Linux agent does (agent/rust/src/lossreport.rs).
// Header-only and free of Windows calls so the rules are tested on any host (g++ -std=c++17 -I src tests/test_loss_report.cpp).
//
// Counters (all cumulative):
//   events_lost      ETW session: events the session dropped before this process could read them (EVENT_TRACE_PROPERTIES.EventsLost)
//   rt_buffers_lost  ETW session: real-time buffers lost (RealTimeBuffersLost)
//   queue_dropped    this process: events dropped from the collector's own queue when it was full
// The two session counters restart from zero when the ETW session is closed and reopened (watchdog restart, service restart): call
// note_session_restart() then, so the new value counts as new loss instead of being compared with the old session. A value that is
// lower than the last one is read the same way (a restart that was not announced, or a 32-bit wrap): everything it shows counts as new.
// That can under-count by at most what was lost before a wrap; it never reports negative or invented loss.
#pragma once
#include <cstdint>
#include <string>

namespace ghost_loss {

// Text for a counter in a log line. When the counter could not be read (the session query failed) it says so: a 0 printed there would be
// read as "nothing was lost". The report to the platform is separate and is only built from counters that were actually read.
inline std::string counter_text(bool available, uint64_t value) { return available ? std::to_string(value) : std::string("unavailable"); }

class Counter {
public:
    // New loss since the previous call.
    uint64_t delta(uint64_t value, bool restarted) {
        uint64_t d = (restarted || value < last_) ? value : value - last_;
        last_ = value;
        return d;
    }
private:
    uint64_t last_ = 0;
};

class LossReporter {
public:
    explicit LossReporter(uint64_t interval_s = 30) : interval_(interval_s < 5 ? 5 : interval_s > 3600 ? 3600 : interval_s) {}

    void note_session_restart() { restart_ = true; }

    // Call every few seconds. now_s: monotonic seconds. ts_ns: wall clock in nanoseconds since 1970 for the event.
    // Returns the JSON line to send, or "" when nothing is new or the interval has not passed (the loss stays pending, never dropped).
    std::string tick(uint64_t now_s, uint64_t ts_ns, uint64_t events_lost, uint64_t rt_buffers_lost, uint64_t queue_dropped) {
        const bool r = restart_;
        restart_ = false;
        p_events_ += ev_.delta(events_lost, r);
        p_buffers_ += buf_.delta(rt_buffers_lost, r);
        p_queue_ += q_.delta(queue_dropped, false);   // process counter: a session restart does not reset it
        if (p_events_ + p_buffers_ + p_queue_ == 0) return "";
        if (reported_ && now_s - last_report_ < interval_) return "";
        const uint64_t window = reported_ ? now_s - last_report_ : 0;
        t_events_ += p_events_; t_buffers_ += p_buffers_; t_queue_ += p_queue_;
        const std::string new_part = "events_lost=" + std::to_string(p_events_) + " rt_buffers_lost=" + std::to_string(p_buffers_) +
                                     " queue_dropped=" + std::to_string(p_queue_);
        const std::string tot_part = "events_lost=" + std::to_string(t_events_) + " rt_buffers_lost=" + std::to_string(t_buffers_) +
                                     " queue_dropped=" + std::to_string(t_queue_);
        std::string j = "{\"type\":\"telemetry_loss\",\"priority\":\"critical\",\"agent\":\"windows-c9\",\"ts\":" + std::to_string(ts_ns) +
                        ",\"comm\":\"ghost-collector\",\"sensor\":\"etw\",\"events_lost\":" + std::to_string(p_events_) +
                        ",\"rt_buffers_lost\":" + std::to_string(p_buffers_) + ",\"queue_dropped\":" + std::to_string(p_queue_) +
                        ",\"interval_s\":" + std::to_string(window) + ",\"total_events_lost\":" + std::to_string(t_events_) +
                        ",\"total_rt_buffers_lost\":" + std::to_string(t_buffers_) + ",\"total_queue_dropped\":" + std::to_string(t_queue_) +
                        // the platform table has no attribute columns: the numbers must also be in the text that is stored
                        ",\"cmdline\":\"new: " + new_part + " | totals: " + tot_part + "\"}";
        p_events_ = p_buffers_ = p_queue_ = 0;
        reported_ = true;
        last_report_ = now_s;
        return j;
    }

private:
    uint64_t interval_;
    bool restart_ = false, reported_ = false;
    uint64_t last_report_ = 0;
    Counter ev_, buf_, q_;
    uint64_t p_events_ = 0, p_buffers_ = 0, p_queue_ = 0;   // lost since the last report
    uint64_t t_events_ = 0, t_buffers_ = 0, t_queue_ = 0;   // lost since this program started
};

}  // namespace ghost_loss
