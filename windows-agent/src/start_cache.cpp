#include "start_cache.h"

#include <chrono>

#ifdef _WIN32
#include <windows.h>
#endif

StartCache::StartCache(Resolver resolver, Clock clock, size_t max_entries, uint64_t ttl_ms, uint64_t failure_ttl_ms, uint64_t recheck_ms)
    : resolver_(std::move(resolver)), clock_(std::move(clock)), max_(max_entries ? max_entries : 1), ttl_(ttl_ms), fail_ttl_(failure_ttl_ms),
      recheck_(recheck_ms) {}

bool StartCache::get(uint32_t pid, bool force_refresh, StartInfo& out) {
    uint64_t now = clock_();
    bool had_known = false;
    StartInfo prior;
    uint64_t prior_at = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(pid);
        if (it != map_.end()) {
            const Entry& e = it->second;
            if (e.info.known) {
                bool alive = now - e.at < ttl_;
                if (alive && e.seeded && force_refresh) { out = e.info; return true; }   // the start event already told us
                if (alive && !force_refresh && now - e.checked < recheck_) { out = e.info; return true; }
                if (alive) { had_known = true; prior = e.info; prior_at = e.at; }
            } else if (!force_refresh && now - e.checked < fail_ttl_) {
                return false;
            }
        }
    }
    StartInfo info;
    bool ok = false;
    try { ok = resolver_ && resolver_(pid, info) && info.known && info.start_ns > 0; } catch (...) { ok = false; }
    if (!ok) info = StartInfo();
    std::lock_guard<std::mutex> lk(mu_);
    if (!ok && had_known && !force_refresh) {
        // The process has probably exited since it was learned: its late events keep the start time it had. `at` is not extended, so the
        // entry still expires; `checked` moves so the lookup is not repeated on every event.
        auto it = map_.find(pid);
        if (it != map_.end() && it->second.info.known && it->second.info.start_ns == prior.start_ns) it->second.checked = now;
        else map_[pid] = Entry{prior, prior_at, now};
        out = prior;
        return true;
    }
    if (map_.find(pid) == map_.end() && map_.size() >= max_) {
        for (auto it = map_.begin(); it != map_.end();) {
            if (now - it->second.at >= ttl_) it = map_.erase(it); else ++it;
        }
        if (map_.size() >= max_) map_.clear();
    }
    map_[pid] = Entry{info, now, now};   // a failed forced refresh stores "unknown": the old process's start time is gone, never reused
    if (ok) out = info;
    return ok;
}

bool StartCache::peek(uint32_t pid, StartInfo& out) {
    uint64_t now = clock_();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(pid);
    if (it == map_.end() || !it->second.info.known) return false;
    if (now - it->second.at >= ttl_) return false;
    out = it->second.info;
    return true;
}

void StartCache::seed(uint32_t pid, uint64_t start_ns) {
    if (pid <= 4 || start_ns == 0) return;
    uint64_t now = clock_();
    std::lock_guard<std::mutex> lk(mu_);
    if (map_.find(pid) == map_.end() && map_.size() >= max_) {
        for (auto it = map_.begin(); it != map_.end();) {
            if (now - it->second.at >= ttl_) it = map_.erase(it); else ++it;
        }
        if (map_.size() >= max_) map_.clear();
    }
    StartInfo info; info.start_ns = start_ns; info.known = true;
    Entry e; e.info = info; e.at = now; e.checked = now; e.seeded = true;
    map_[pid] = e;
}

size_t StartCache::size() {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
}

#ifdef _WIN32
// The real lookup. Any failure (access denied on a protected process, the process already ended) means "unknown".
static bool resolve_windows_start(uint32_t pid, StartInfo& out) {
    if (pid <= 4) return false;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    FILETIME created{}, exited{}, kernel{}, user{};
    bool ok = false;
    if (GetProcessTimes(hp, &created, &exited, &kernel, &user)) {
        uint64_t ticks = ((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime;
        if (ticks > 116444736000000000ULL) {            // later than 1970: a real creation time
            out.start_ns = (ticks - 116444736000000000ULL) * 100ULL;
            out.known = true;
            ok = true;
        }
    }
    CloseHandle(hp);
    return ok;
}
#else
static bool resolve_windows_start(uint32_t, StartInfo&) { return false; }
#endif

StartCache& global_start_cache() {
    static StartCache cache(
        resolve_windows_start,
        [] {
            return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        });
    return cache;
}
