// account_cache.h - which Windows account a process runs as.
//
// The collector used to send "uid": 0 for every event, so the detectors could not tell a service from a person. This module
// looks the account up once per process (OpenProcessToken -> TokenUser -> LookupAccountSid) and keeps the answer for a short
// time. The event gets:
//   uid   a number the identity rule (C10) can read the way it reads Linux uids:
//           built-in service accounts (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, NT SERVICE\*, UMFD, DWM)  -> their small id (< 1000)
//           every other account, the built-in Administrator included                                       -> 100000 + RID
//         A person is never given a number under 1000, so opening a shell as Administrator is not "a service account".
//   user  "DOMAIN\name" (sent as JSON "user"); the sidecar treats a named user as a known account.
// When the lookup fails (process already gone, protected process) nothing is invented: uid stays 0, and the sidecar marks the
// event "account unknown", which the identity rule skips.
//
// The cache is portable on purpose: the Windows lookup is injected, so the logic is tested on any machine
// (windows-agent/tests/test_account_cache.cpp).
#pragma once
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>

struct AccountInfo {
    std::string name;   // "DOMAIN\\name"
    uint32_t    uid = 0;
    bool        known = false;
};

// Pure helpers (no Windows calls).
bool     is_service_sid(uint8_t identifier_authority, uint32_t first_sub_authority, uint32_t sub_authority_count);
uint32_t uid_for_account(bool service, uint32_t rid);

class AccountCache {
public:
    using Resolver = std::function<bool(uint32_t pid, AccountInfo& out)>;
    using Clock    = std::function<uint64_t()>;   // milliseconds, monotonic

    AccountCache(Resolver resolver, Clock clock, size_t max_entries = 4096,
                 uint64_t ttl_ms = 120000, uint64_t failure_ttl_ms = 30000);

    // Resolve (using the cache). force_refresh is set for process-start events, where a reused pid must not inherit the old
    // process's account. Returns true and fills `out` only when the account is known.
    bool get(uint32_t pid, bool force_refresh, AccountInfo& out);
    // Cached answer only; never calls the resolver. Used by the serializer.
    bool peek(uint32_t pid, AccountInfo& out);
    size_t size();

private:
    struct Entry { AccountInfo info; uint64_t at = 0; };
    Resolver resolver_;
    Clock    clock_;
    size_t   max_;
    uint64_t ttl_, fail_ttl_;
    std::mutex mu_;
    std::unordered_map<uint32_t, Entry> map_;
};

// The process-wide cache that uses the real Windows lookup (on non-Windows builds the lookup always fails).
AccountCache& global_account_cache();
