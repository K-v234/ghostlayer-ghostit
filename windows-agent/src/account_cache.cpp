#include "account_cache.h"

#include <chrono>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#endif

bool is_service_sid(uint8_t identifier_authority, uint32_t first_sub_authority, uint32_t sub_authority_count) {
    if (identifier_authority != 5) return false;                       // NT authority only
    switch (first_sub_authority) {
    case 18: case 19: case 20: return sub_authority_count == 1;       // SYSTEM, LOCAL SERVICE, NETWORK SERVICE
    case 80: case 90: case 96: return sub_authority_count > 1;        // NT SERVICE\*, Window Manager, Font Driver Host / UMFD
    default: return false;
    }
}

uint32_t uid_for_account(bool service, uint32_t rid) {
    // Services keep their small well-known number; every person (the built-in Administrator is RID 500) is placed above 1000.
    if (service) return rid > 0 && rid < 1000 ? rid : 18;
    return 100000u + (rid & 0x3fffffffu) % 900000u;
}

AccountCache::AccountCache(Resolver resolver, Clock clock, size_t max_entries, uint64_t ttl_ms, uint64_t failure_ttl_ms)
    : resolver_(std::move(resolver)), clock_(std::move(clock)), max_(max_entries ? max_entries : 1),
      ttl_(ttl_ms), fail_ttl_(failure_ttl_ms) {}

bool AccountCache::get(uint32_t pid, bool force_refresh, AccountInfo& out) {
    uint64_t now = clock_();
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(pid);
        if (it != map_.end() && !force_refresh) {
            uint64_t age = now - it->second.at;
            if (age < (it->second.info.known ? ttl_ : fail_ttl_)) {
                if (it->second.info.known) out = it->second.info;
                return it->second.info.known;
            }
        }
    }
    AccountInfo info;
    bool ok = false;
    try { ok = resolver_ && resolver_(pid, info) && info.known; } catch (...) { ok = false; }
    if (!ok) info = AccountInfo();
    std::lock_guard<std::mutex> lk(mu_);
    if (map_.size() >= max_) {
        // Drop everything older than the lifetime first; if the table is still full, start over (it refills in seconds).
        for (auto it = map_.begin(); it != map_.end();) {
            if (now - it->second.at >= ttl_) it = map_.erase(it); else ++it;
        }
        if (map_.size() >= max_) map_.clear();
    }
    map_[pid] = Entry{info, now};
    if (ok) out = info;
    return ok;
}

bool AccountCache::peek(uint32_t pid, AccountInfo& out) {
    uint64_t now = clock_();
    std::lock_guard<std::mutex> lk(mu_);
    auto it = map_.find(pid);
    if (it == map_.end() || !it->second.info.known) return false;
    if (now - it->second.at >= ttl_) return false;
    out = it->second.info;
    return true;
}

size_t AccountCache::size() {
    std::lock_guard<std::mutex> lk(mu_);
    return map_.size();
}

#ifdef _WIN32
// The real lookup. Any failure (access denied on a protected process, the process already ended) means "unknown".
static bool resolve_windows_account(uint32_t pid, AccountInfo& out) {
    if (pid <= 4) return false;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return false;
    HANDLE ht = nullptr;
    bool ok = false;
    if (OpenProcessToken(hp, TOKEN_QUERY, &ht)) {
        DWORD need = 0;
        GetTokenInformation(ht, TokenUser, nullptr, 0, &need);
        if (need > 0 && need < 4096) {
            std::vector<unsigned char> buf(need);
            if (GetTokenInformation(ht, TokenUser, buf.data(), need, &need)) {
                PSID sid = reinterpret_cast<TOKEN_USER*>(buf.data())->User.Sid;
                if (sid && IsValidSid(sid)) {
                    UCHAR count = *GetSidSubAuthorityCount(sid);
                    if (count >= 1) {
                        uint8_t authority = GetSidIdentifierAuthority(sid)->Value[5];
                        uint32_t first = *GetSidSubAuthority(sid, 0);
                        uint32_t rid = *GetSidSubAuthority(sid, count - 1);
                        char name[128] = {0}, dom[128] = {0};
                        DWORD nl = sizeof(name), dl = sizeof(dom);
                        SID_NAME_USE use;
                        std::string full;
                        if (LookupAccountSidA(nullptr, sid, name, &nl, dom, &dl, &use)) {
                            full = dom[0] ? std::string(dom) + "\\" + name : std::string(name);
                        } else {
                            LPSTR s = nullptr;
                            if (ConvertSidToStringSidA(sid, &s) && s) { full = s; LocalFree(s); }
                        }
                        if (!full.empty()) {
                            out.name = full;
                            bool svc = is_service_sid(authority, first, count);
                            out.uid = uid_for_account(svc, svc ? first : rid);
                            out.known = true;
                            ok = true;
                        }
                    }
                }
            }
        }
        CloseHandle(ht);
    }
    CloseHandle(hp);
    return ok;
}
#else
static bool resolve_windows_account(uint32_t, AccountInfo&) { return false; }
#endif

AccountCache& global_account_cache() {
    static AccountCache cache(
        resolve_windows_account,
        [] {
            return (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        });
    return cache;
}
