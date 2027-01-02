// start_cache.h - when a Windows process started (WI-ID-03).
//
// A pid alone does not name a process: Windows reuses pids. The stored Windows rows carried no start time, so no process instance id
// could be derived (telemetry/entity.py). This cache remembers the process creation time (GetProcessTimes CreationTime, UTC wall clock in
// nanoseconds since 1970) per pid, the same way account_cache.h remembers the account:
//   - the lookup runs on the worker thread (etw_provider.cpp), never on the ETW callback thread;
//   - a process-start event forces a fresh lookup, so a reused pid never inherits the old process's start time; if that lookup fails the
//     old entry is dropped (unknown, never a stale guess);
//   - a process-start event the collector missed (ETW loss) would leave a reused pid with the old start time, so a known entry is looked
//     up again when it was last checked more than `recheck_ms` ago (5 s); a different answer replaces it;
//   - a later event of an already-known process keeps its entry even when the process has exited in the meantime (its late file or exit
//     events still belong to it) until the entry was last confirmed more than the lifetime ago;
//   - a process-start event carries the new process's own CreateTime, so it is stored directly (`seed`): a program that has already exited
//     by the time the worker looks it up (conhost.exe, schtasks.exe and other short-lived programs) still gets its start time. A seeded
//     entry answers the forced refresh of that same start event without calling the resolver;
//   - the serializer only peeks: it never looks anything up.
// Two checks stop a wrong start time from being sent (`start_plausible_for_event`, `parent_start_plausible`): a start time later than
// the event it is attached to, or a parent that started after its child, is dropped and the field stays absent (unknown).
// The Windows lookup is injected so the rules are tested on any machine (windows-agent/tests/test_start_cache.cpp).
#pragma once
#include <cstdint>
#include <functional>
#include <mutex>
#include <unordered_map>

struct StartInfo {
    uint64_t start_ns = 0;   // UTC wall clock, ns since 1970; 0 = unknown
    bool     known = false;
};

// Pure rules (no Windows calls). Both are strict: an equal or earlier start passes, a later one never does.
inline bool start_plausible_for_event(uint64_t start_ns, uint64_t event_ts_ns) { return start_ns > 0 && event_ts_ns > 0 && start_ns <= event_ts_ns; }
inline bool parent_start_plausible(uint64_t parent_start_ns, uint64_t child_start_ns) { return parent_start_ns > 0 && child_start_ns > 0 && parent_start_ns <= child_start_ns; }

// A CreateTime read from a process-start event is accepted only if it is not later than the event and not more than 60 s before it
// (a start event is logged as the process is created); anything else is ignored and the normal lookup decides.
inline bool create_time_plausible(uint64_t create_ns, uint64_t event_ts_ns) {
    return create_ns > 0 && event_ts_ns >= create_ns && event_ts_ns - create_ns <= 60ULL * 1000000000ULL;
}

class StartCache {
public:
    using Resolver = std::function<bool(uint32_t pid, StartInfo& out)>;
    using Clock    = std::function<uint64_t()>;   // milliseconds, monotonic

    StartCache(Resolver resolver, Clock clock, size_t max_entries = 8192, uint64_t ttl_ms = 120000, uint64_t failure_ttl_ms = 10000,
               uint64_t recheck_ms = 5000);

    // force_refresh is set for process-start events. Returns true and fills `out` only when the start time is known.
    bool get(uint32_t pid, bool force_refresh, StartInfo& out);
    // Cached answer only; never calls the resolver. Used by the serializer.
    bool peek(uint32_t pid, StartInfo& out);
    // Record a start time taken from the process-start event itself. Replaces any entry for the pid (pid reuse).
    void seed(uint32_t pid, uint64_t start_ns);
    size_t size();

private:
    struct Entry { StartInfo info; uint64_t at = 0; uint64_t checked = 0; bool seeded = false; };   // at: last time the process was confirmed; checked: last lookup
    Resolver resolver_;
    Clock    clock_;
    size_t   max_;
    uint64_t ttl_, fail_ttl_, recheck_;
    std::mutex mu_;
    std::unordered_map<uint32_t, Entry> map_;
};

// The process-wide cache that uses the real Windows lookup (on non-Windows builds the lookup always fails).
StartCache& global_start_cache();
