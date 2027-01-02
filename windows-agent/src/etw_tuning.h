// etw_tuning.h - ETW session buffer sizes, with a safe default and an opt-in override.
//
// Measured on the lab PC (2 Jan 2027): ETW `events_lost` ran at tens of millions an hour against 10-130 thousand stored rows an hour. The
// session used 64 KB buffers and at most 64 of them (4 MB). Whether bigger buffers remove that loss is NOT known: the loss may come from
// the event volume itself. So the defaults stay exactly as they were, and the owner can try a larger size with two environment
// variables on the collector's service, then read the loss counters (collector stats line, telemetry_loss rows) to see the effect:
//   GHOST_ETW_BUFFER_KB   size of one buffer, 16..1024 (default 64)
//   GHOST_ETW_MAX_BUFFERS number of buffers, 16..512   (default 64; more than 64 MB in total is refused)
// A value that is missing, not a plain number or outside the range keeps the default. Real-time ETW buffers use non-paged memory, so
// the range is bounded.
#pragma once
#include <cstdlib>

struct EtwTuning { unsigned buffer_kb = 64; unsigned min_buffers = 4; unsigned max_buffers = 64; };

inline bool etw_parse_uint(const char* s, unsigned lo, unsigned hi, unsigned& out) {
    if (!s || !*s) return false;
    unsigned long v = 0;
    for (const char* p = s; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10 + (unsigned long)(*p - '0');
        if (v > 100000UL) return false;
    }
    if (v < lo || v > hi) return false;
    out = (unsigned)v;
    return true;
}

inline EtwTuning etw_tuning_from(const char* buffer_kb, const char* max_buffers) {
    EtwTuning t;
    unsigned kb = t.buffer_kb, mx = t.max_buffers;
    bool have_kb = etw_parse_uint(buffer_kb, 16, 1024, kb);
    bool have_mx = etw_parse_uint(max_buffers, 16, 512, mx);
    if (!have_kb) kb = t.buffer_kb;
    if (!have_mx) mx = t.max_buffers;
    if ((unsigned long)kb * mx > 64UL * 1024UL) return EtwTuning();   // more than 64 MB in total: refuse both
    t.buffer_kb = kb; t.max_buffers = mx;
    return t;
}
