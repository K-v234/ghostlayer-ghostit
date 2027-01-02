// queue_policy.h - what the collector's own queue does when it is full.
//
// Measured on the lab PC (2 Jan 2027): `queue_dropped` (events dropped because this queue was full) was several times the number of rows that
// reached storage, while ETW's own `events_lost` came in short bursts. Today a full queue drops the OLDEST event, whatever it is, so a burst of
// file opens and writes can push out process starts and network connects. Two opt-in environment variables change that:
//   GHOST_QUEUE_MAX   queue length, 1000..1000000 (default 20000, the old fixed size; an event is 128 bytes)
//   GHOST_QUEUE_SHED  1 = when the queue is full and the NEW event is a file open or a file write, drop that new event instead of an older
//                     one (so process, network and other events keep their place). Any other value, or unset = off (old behaviour).
// Limit, stated plainly: this only protects other events from a full queue of file noise; the oldest event is still dropped when a process or
// network event arrives at a full queue. It does nothing for ETW's own losses, and dropped file events are still counted (per kind).
// Header-only and free of Windows calls so the rules are tested on any host.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdlib>

struct QueuePolicy { size_t max = 20000; bool shed_file_first = false; };

inline bool queue_parse_size(const char* s, size_t lo, size_t hi, size_t& out) {
    if (!s || !*s) return false;
    unsigned long long v = 0;
    for (const char* p = s; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (unsigned)(*p - '0');
        if (v > 100000000ULL) return false;
    }
    if (v < lo || v > hi) return false;
    out = (size_t)v;
    return true;
}

inline QueuePolicy queue_policy_from(const char* max_s, const char* shed_s) {
    QueuePolicy p;
    size_t m = p.max;
    if (queue_parse_size(max_s, 1000, 1000000, m)) p.max = m;
    p.shed_file_first = shed_s && shed_s[0] == '1' && shed_s[1] == 0;
    return p;
}

// Codes of GHOST_EVT_FILE_OPEN and GHOST_EVT_FILE_WRITE (ghost_event.h); etw_provider.cpp static_asserts that they still match.
constexpr uint8_t kEvtFileOpen = 0x03, kEvtFileWrite = 0x04;
inline bool is_file_noise(uint8_t event_type) { return event_type == kEvtFileOpen || event_type == kEvtFileWrite; }

enum class QueueAction { Accept, DropOldest, DropNew };

// What to do with a new event when the queue holds `size` events.
inline QueueAction queue_decide(size_t size, const QueuePolicy& p, uint8_t event_type) {
    if (size < p.max) return QueueAction::Accept;
    if (p.shed_file_first && is_file_noise(event_type)) return QueueAction::DropNew;
    return QueueAction::DropOldest;
}
