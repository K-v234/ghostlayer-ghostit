// STATUS: implemented, not production-validated (not built or tested in CI; see the code review notes)
//                name, watchdog auto-restart, V0-compatible ghost_event_t output
// etw_provider.cpp
// GhostIT C9 — ETW Threat Intelligence Provider (Second Kernel Layer)
// Ghost Layer Technologies · Chennai · June 2026
//
// Build: x86_64-w64-mingw32-g++ -std=c++17 -O2 -c etw_provider.cpp -I. -ltdh -lsecur32 -lole32
// Privilege: needs SeSecurityPrivilege — run as LOCAL SYSTEM via Windows service

#include "etw_provider.h"
#include "account_cache.h"
#include "start_cache.h"
#include "etw_tuning.h"
#include "queue_policy.h"
static_assert(kEvtFileOpen == GHOST_EVT_FILE_OPEN && kEvtFileWrite == GHOST_EVT_FILE_WRITE, "queue_policy.h event codes are out of step with ghost_event.h");
#include "net_fields.h"
#include <fstream>
#include <vector>
#include "event_serializer.h"

#include <sddl.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <iostream>
#include <sstream>
#include <iomanip>
#include <random>
#include <chrono>
#include <algorithm>
#include <cstring>
#include <cmath>
#include <atomic>

thread_local EtwProvider* EtwProvider::tl_instance_ = nullptr;

EtwProvider::EtwProvider(EtwEventCallback on_event)
    : on_event_(std::move(on_event))
    , session_handle_(INVALID_PROCESSTRACE_HANDLE)
    , consumer_handle_(INVALID_PROCESSTRACE_HANDLE)
    , running_(false)
    , watchdog_running_(false)
    , events_captured_(0)
{
    load_file_key_cache();
}

EtwProvider::~EtwProvider()
{
    stop();
    save_file_key_cache();
}

// Persist file_key_cache_ across agent restarts -- closes the
// post-restart blind window in rename detection (see
// RENAME-DETECTION-CACHE-FRAGILITY-01). Simple binary format: for
// each entry, [8-byte key][4-byte name length][name bytes (UTF-16)].
// Loaded on startup, saved on clean shutdown. A crash/unclean
// shutdown loses the cache same as before -- the extension-based
// fallback (already shipped) still covers that narrower window.
static const wchar_t* FILE_KEY_CACHE_PATH = L"C:\\ProgramData\\GhostIT\\file_key_cache.bin";

// Extra folders to watch, one marker per line in C:\ProgramData\GhostIT\watch_extra.txt (a folder only SYSTEM and Administrators can
// write). Each marker is matched exactly like the built-in ones: as a substring of the file's path. Rules: ASCII only, starts and ends
// with a backslash, 6 to 128 characters, no wildcards, no "..", at most 32 markers; anything else is skipped. Missing file: no change.
// Read once at start. Example lines: \Shares\  \Projects\  \Data\  - one per line.
struct ExtraMarkers { std::vector<std::string> narrow; std::vector<std::wstring> wide; };
static const ExtraMarkers& extra_markers()
{
    static const ExtraMarkers m = []() {
        ExtraMarkers r;
        std::ifstream f("C:\\ProgramData\\GhostIT\\watch_extra.txt");
        std::string line;
        while (f && std::getline(f, line) && r.narrow.size() < 32) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
            size_t a = line.find_first_not_of(" \t");
            if (a == std::string::npos || line[a] == '#') continue;
            line = line.substr(a);
            bool ok = line.size() >= 6 && line.size() <= 128 && line.front() == '\\' && line.back() == '\\' && line.find("..") == std::string::npos;
            for (unsigned char c : line) if (c < 0x21 || c > 0x7e || c == '*' || c == '?' || c == '/') ok = false;
            if (!ok) continue;
            r.narrow.push_back(line);
            r.wide.push_back(std::wstring(line.begin(), line.end()));
        }
        return r;
    }();
    return m;
}

// Drop the "\\Device\\HarddiskVolumeN" part of an NT name so a path outside \\Users\\ is not cut before its extension (out.path is short).
static void strip_device_prefix(std::string& p)
{
    if (p.compare(0, 8, "\\Device\\") != 0) return;
    size_t third = p.find('\\', 8);
    if (third != std::string::npos) p = p.substr(third);
}

// True for the names parse_file_event can report: user-data folders and the canary files. Keep in step with the
// USER_DATA_MARKERS / is_canary_path tests there.
static bool name_is_reportable(const std::wstring& name)
{
    static const wchar_t* MARKERS[] = {
        L"\\Documents\\", L"\\Desktop\\", L"\\Downloads\\", L"\\Pictures\\",
        L"\\Videos\\", L"\\Music\\", L"\\OneDrive\\", L"backup_creds", L"legacy_backup",
    };
    for (const wchar_t* m : MARKERS)
        if (name.find(m) != std::wstring::npos) return true;
    for (const std::wstring& m : extra_markers().wide)
        if (name.find(m) != std::wstring::npos) return true;
    return false;
}

// Shannon entropy (bits per byte) of the first bytes of the file named by an ETW NT name ("\\Device\\HarddiskVolume3\\Users\\...").
// Best effort and bounded, because it runs on the ETW worker: local volumes only (a network share or a missing volume could stall),
// never a cloud placeholder (opening an online-only OneDrive file would download it), regular files only, at most 4 KB read, at
// most ENTROPY_BUDGET_PER_SEC samples a second, and no sample under 256 bytes. Anything else leaves the field out and the server
// keeps its earlier behaviour.
static bool sample_file_entropy_nt(const std::wstring& nt_name, float& out_entropy)
{
    static const wchar_t* LOCAL_PREFIX = L"\\Device\\HarddiskVolume";
    if (nt_name.compare(0, wcslen(LOCAL_PREFIX), LOCAL_PREFIX) != 0) return false;

    static std::atomic<ULONGLONG> window_start{0};
    static std::atomic<unsigned> used{0};
    const unsigned ENTROPY_BUDGET_PER_SEC = 200;
    ULONGLONG now_s = GetTickCount64() / 1000;
    if (window_start.exchange(now_s) != now_s) used.store(0);
    if (used.fetch_add(1) >= ENTROPY_BUDGET_PER_SEC) return false;

    const std::wstring win32 = L"\\\\?\\GLOBALROOT" + nt_name;
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExW(win32.c_str(), GetFileExInfoStandard, &fad)) return false;
    // Older MinGW headers (Ubuntu 22.04 CI) do not define these two Windows 10 attribute bits.
#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif
    const DWORD skip = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN |
                       FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_REPARSE_POINT;
    if (fad.dwFileAttributes & skip) return false;

    HANDLE h = CreateFileW(win32.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    unsigned char buf[4096];
    DWORD got = 0;
    BOOL ok = (GetFileType(h) == FILE_TYPE_DISK) && ReadFile(h, buf, sizeof(buf), &got, nullptr);
    CloseHandle(h);
    if (!ok || got < 256) return false;

    unsigned counts[256] = {0};
    for (DWORD i = 0; i < got; ++i) counts[buf[i]]++;
    double h_bits = 0.0;
    for (int b = 0; b < 256; ++b) {
        if (!counts[b]) continue;
        double p = static_cast<double>(counts[b]) / got;
        h_bits -= p * std::log2(p);
    }
    out_entropy = static_cast<float>(h_bits);
    return true;
}

void EtwProvider::save_file_key_cache()
{
    std::lock_guard<std::mutex> lk(file_key_cache_mutex_);
    std::ofstream ofs(FILE_KEY_CACHE_PATH, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) return;
    for (const auto& [key, name] : file_key_cache_) {
        ofs.write(reinterpret_cast<const char*>(&key), sizeof(key));
        uint32_t len = static_cast<uint32_t>(name.size());
        ofs.write(reinterpret_cast<const char*>(&len), sizeof(len));
        ofs.write(reinterpret_cast<const char*>(name.data()), len * sizeof(wchar_t));
    }
    std::cout << "[GhostIT ETW] Saved " << file_key_cache_.size()
              << " file_key_cache entries to disk\n";
}
void EtwProvider::load_file_key_cache()
{
    std::ifstream ifs(FILE_KEY_CACHE_PATH, std::ios::binary);
    if (!ifs.is_open()) return;
    std::lock_guard<std::mutex> lk(file_key_cache_mutex_);
    ULONGLONG key;
    while (ifs.read(reinterpret_cast<char*>(&key), sizeof(key))) {
        uint32_t len;
        if (!ifs.read(reinterpret_cast<char*>(&len), sizeof(len))) break;
        if (len > 4096) break;
        std::wstring name(len, L'\0');
        if (!ifs.read(reinterpret_cast<char*>(name.data()), len * sizeof(wchar_t))) break;
        if (file_key_cache_.emplace(key, name).second) file_key_order_.push_back(key);
    }
    std::cout << "[GhostIT ETW] Loaded " << file_key_cache_.size()
              << " file_key_cache entries from disk (persisted across restart)\n";
}

bool EtwProvider::start()
{
    std::lock_guard<std::mutex> lk(session_mutex_);
    if (running_) return true;

    stop_stale_sessions();
    session_name_ = generate_session_name();
    std::cout << "[GhostIT ETW] Starting session: " << session_name_ << "\n";

    if (!open_session()) {
        std::cerr << "[GhostIT ETW] Failed to open ETW session.\n";
        return false;
    }
    if (!enable_providers()) {
        std::cerr << "[GhostIT ETW] Failed to enable ETW providers.\n";
        close_session();
        return false;
    }

    loss_.note_session_restart();   // a new session: its loss counters start from zero (the watchdog thread has not started yet)
    running_          = true;
    watchdog_running_ = true;

    audit_.start();   // optional: silent until process-creation auditing is on
    ppid_worker_running_ = true;
    ppid_worker_thread_  = std::thread(&EtwProvider::ppid_worker_loop, this);

    processing_thread_ = std::thread(&EtwProvider::processing_loop, this);
    watchdog_thread_   = std::thread(&EtwProvider::watchdog_loop,   this);

    std::cout << "[GhostIT ETW] Session active — consuming "
              << (ti_enabled_ ? "ETW-TI + " : "")
              << "Kernel-Process/Network/File events"
              << (ti_enabled_ ? "" : " (ETW-TI is NOT active)") << ".\n";
    return true;
}

void EtwProvider::stop()
{
    watchdog_running_ = false;
    running_          = false;

    {
        std::lock_guard<std::mutex> lk(session_mutex_);
        close_session();
    }

    if (processing_thread_.joinable()) processing_thread_.join();
    if (watchdog_thread_.joinable())   watchdog_thread_.join();

    // Stop and join the ppid worker too: a joinable std::thread that is destroyed or re-assigned
    // (restart via stop()+start()) calls std::terminate.
    ppid_worker_running_ = false;
    ppid_queue_cv_.notify_all();
    if (ppid_worker_thread_.joinable()) ppid_worker_thread_.join();
    audit_.stop();
}

bool EtwProvider::is_running() const { return running_.load(); }
std::string EtwProvider::session_name() const { return session_name_; }
uint64_t EtwProvider::events_captured() const { return events_captured_.load(); }

bool EtwProvider::open_session()
{
    const size_t name_len = (session_name_.size() + 1) * sizeof(wchar_t);
    const size_t props_sz = sizeof(EVENT_TRACE_PROPERTIES) + name_len;

    auto props_buf = std::vector<BYTE>(props_sz, 0);
    auto* props    = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_buf.data());

    props->Wnode.BufferSize    = static_cast<ULONG>(props_sz);
    props->Wnode.Flags         = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode         = EVENT_TRACE_REAL_TIME_MODE;
    const EtwTuning tune = etw_tuning_from(std::getenv("GHOST_ETW_BUFFER_KB"), std::getenv("GHOST_ETW_MAX_BUFFERS"));   // defaults 64 KB x 64 (etw_tuning.h)
    props->BufferSize          = tune.buffer_kb;
    props->MinimumBuffers      = tune.min_buffers;
    props->MaximumBuffers      = tune.max_buffers;
    props->LoggerNameOffset    = sizeof(EVENT_TRACE_PROPERTIES);

    session_wname_ = std::wstring(session_name_.begin(), session_name_.end());
    wcscpy_s(
        reinterpret_cast<wchar_t*>(props_buf.data() + props->LoggerNameOffset),
        session_wname_.size() + 1,
        session_wname_.c_str()
    );

    ULONG status = StartTraceW(&session_handle_, session_wname_.c_str(), props);
    if (status == ERROR_ALREADY_EXISTS) {
        StopTraceW(session_handle_, session_wname_.c_str(), props);
        status = StartTraceW(&session_handle_, session_wname_.c_str(), props);
    }
    if (status != ERROR_SUCCESS) {
        std::cerr << "[GhostIT ETW] StartTrace failed: " << status << "\n";
        if (status == ERROR_ACCESS_DENIED)
            std::cerr << "[GhostIT ETW] Needs SeSecurityPrivilege "
                      << "(run as LOCAL SYSTEM via Windows service).\n";
        return false;
    }

    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName          = const_cast<LPWSTR>(session_wname_.c_str());
    logfile.ProcessTraceMode    = PROCESS_TRACE_MODE_REAL_TIME |
                                  PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = &EtwProvider::etw_event_callback;

    consumer_handle_ = OpenTraceW(&logfile);
    if (consumer_handle_ == INVALID_PROCESSTRACE_HANDLE) {
        return false;
    }
    if (consumer_handle_ == INVALID_PROCESSTRACE_HANDLE) {
        std::cerr << "[GhostIT ETW] OpenTrace failed: " << GetLastError() << "\n";
        return false;
    }
    return true;
}

bool EtwProvider::enable_providers()
{
    ULONG status = EnableTraceEx2(
        session_handle_, &GHOST_ETW_TI_PROVIDER,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_VERBOSE, 0x141F, 0, 0, nullptr);
    ti_enabled_ = (status == ERROR_SUCCESS);
    if (status != ERROR_SUCCESS)
        std::cerr << "[GhostIT ETW] ETW-TI enable failed: " << status
                  << " (expected -- requires Microsoft ELAM/PPL certification, "
                  << "not obtainable without Microsoft partnership; "
                  << "falling back to Kernel-Process/Network/File coverage)\n";

    status = EnableTraceEx2(
        session_handle_, &GHOST_ETW_KERNEL_PROCESS,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_VERBOSE, 0xFFFF, 0, 0, nullptr);
    if (status != ERROR_SUCCESS) {
        std::cerr << "[GhostIT ETW] Kernel-Process enable failed: " << status << "\n";
        return false;
    }

    status = EnableTraceEx2(
        session_handle_, &GHOST_ETW_KERNEL_NETWORK,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_VERBOSE, 0xFFFF, 0, 0, nullptr);
    if (status != ERROR_SUCCESS)
        std::cerr << "[GhostIT ETW] Kernel-Network enable failed: " << status
                  << " (non-fatal)\n";

    // Kernel-File — required for real file write/delete detection (C15
    // ransomware). Kernel-Process alone only ever surfaces file OPEN
    // activity, confirmed via live testing — write/delete were never
    // captured at all before this provider was added.
    status = EnableTraceEx2(
        session_handle_, &GHOST_ETW_KERNEL_FILE,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_VERBOSE, 0xFFFF, 0, 0, nullptr);
    if (status != ERROR_SUCCESS)
        std::cerr << "[GhostIT ETW] Kernel-File enable failed: " << status
                  << " (non-fatal)\n";

    std::cout << "[GhostIT ETW] Providers enabled: "
              << (ti_enabled_ ? "TI + " : "(TI not enabled) ")
              << "Kernel-Process + Kernel-Network + Kernel-File\n";
    return true;
}

void EtwProvider::close_session()
{
    if (consumer_handle_ != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(consumer_handle_);
        consumer_handle_ = INVALID_PROCESSTRACE_HANDLE;
    }
    if (session_handle_ != INVALID_PROCESSTRACE_HANDLE) {
        const size_t props_sz = sizeof(EVENT_TRACE_PROPERTIES) +
                                (session_name_.size() + 1) * sizeof(wchar_t);
        auto props_buf = std::vector<BYTE>(props_sz, 0);
        auto* props    = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(props_sz);
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        std::wstring wname(session_name_.begin(), session_name_.end());
        StopTraceW(session_handle_, wname.c_str(), props);
        session_handle_ = INVALID_PROCESSTRACE_HANDLE;
    }
}

void EtwProvider::stop_stale_sessions()
{
    // ETW sessions outlive the process that started them; a killed run leaves GhostIT-ETW-* behind and several
    // leaked sessions degrade delivery. Stop any that exist before starting ours.
    constexpr ULONG kMax = 64;
    const ULONG one = sizeof(EVENT_TRACE_PROPERTIES) + 2 * 1024;
    std::vector<BYTE> buf(static_cast<size_t>(one) * kMax, 0);
    PEVENT_TRACE_PROPERTIES ptrs[kMax];
    for (ULONG i = 0; i < kMax; ++i) {
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data() + static_cast<size_t>(i) * one);
        p->Wnode.BufferSize = one;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ptrs[i] = p;
    }
    ULONG found = 0;
    if (QueryAllTracesW(ptrs, kMax, &found) != ERROR_SUCCESS) return;
    for (ULONG i = 0; i < found && i < kMax; ++i) {
        const wchar_t* name = reinterpret_cast<const wchar_t*>(
            reinterpret_cast<const BYTE*>(ptrs[i]) + ptrs[i]->LoggerNameOffset);
        if (wcsncmp(name, L"GhostIT-ETW-", 12) != 0) continue;
        std::wstring w(name);
        StopTraceW(0, w.c_str(), ptrs[i]);
        std::cout << "[GhostIT ETW] Stopped stale session from an earlier run: "
                  << std::string(w.begin(), w.end()) << "\n";
    }
}

std::string EtwProvider::generate_session_name()
{
    std::mt19937_64 rng(
        std::chrono::steady_clock::now().time_since_epoch().count());
    std::uniform_int_distribution<uint32_t> dist(0, 0xFFFFFFFF);
    std::ostringstream oss;
    oss << "GhostIT-ETW-"
        << std::hex << std::uppercase << std::setfill('0')
        << std::setw(8) << dist(rng);
    return oss.str();
}

void WINAPI EtwProvider::etw_event_callback(PEVENT_RECORD record)
{
    if (tl_instance_) tl_instance_->dispatch_event(record);
}

void EtwProvider::dispatch_event(PEVENT_RECORD record)
{
    if (!record) return;

    ghost_event_t evt{};
    bool parsed = false;

    const GUID& prov = record->EventHeader.ProviderId;

    if      (IsEqualGUID(prov, GHOST_ETW_TI_PROVIDER))      ++raw_ti_;
    else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_PROCESS))   ++raw_process_;
    else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_NETWORK))   ++raw_network_;
    else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_FILE))      ++raw_file_;
    else                                                    ++raw_other_;

    if (IsEqualGUID(prov, GHOST_ETW_TI_PROVIDER))
        parsed = parse_ti_event(record, evt);
    else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_PROCESS)) {
        USHORT eid = record->EventHeader.EventDescriptor.Id;
        // Event ID routing confirmed via schema-driven TaskName lookup
        // (not assumption): eid==1=ProcessStart, eid==2=ProcessStop,
        // eid==3=ThreadStart (fires on every new thread in any process --
        // NOT process creation; deliberately excluded here since routing
        // it caused svchost.exe/System to show inflated process_exec
        // counts). Other sub-events (ThreadSetPriority, WorkOnBehalf,
        // etc.) carry no process identity and are intentionally dropped.
        if (eid == ETW_IMAGE_LOAD)
            parsed = parse_image_load(record, evt);
        else if (eid == 1 || eid == 2)
            parsed = parse_process_event(record, evt);
    } else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_NETWORK))
        parsed = parse_network_event(record, evt);
    else if (IsEqualGUID(prov, GHOST_ETW_KERNEL_FILE))
        parsed = parse_file_event(record, evt);

    if (parsed) ++parsed_; else ++unparsed_;
    if (parsed) {
        // ALL parsed events go through the single queue -- the ETW
        // callback thread never calls on_event_() directly, and never
        // does any lookup work. This guarantees on_event_() is always
        // called from exactly one thread (the worker), same threading
        // guarantee it had before, just not the ETW thread. Confirmed
        // necessary: an earlier dual-path version (some events forwarded
        // directly, only ProcessStart queued) broke ALL event delivery,
        // not just process events -- almost certainly because on_event_()
        // was being called concurrently from two different threads and
        // whatever it does internally (socket writes, buffering) isn't
        // safe for that.
        bool needs_ppid = IsEqualGUID(prov, GHOST_ETW_KERNEL_PROCESS) &&
                           record->EventHeader.EventDescriptor.Id == 1;
        evt.reserved[0] = needs_ppid ? 1 : 0;  // worker checks this to decide whether to enrich
        enqueue_for_ppid_enrichment(evt);
    }
}

void EtwProvider::fill_common_fields(PEVENT_RECORD record, ghost_event_t& evt)
{
    ULARGE_INTEGER ft;
    ft.LowPart  = record->EventHeader.TimeStamp.LowPart;
    ft.HighPart = static_cast<ULONG>(record->EventHeader.TimeStamp.HighPart);
    evt.timestamp_ns  = (ft.QuadPart - 116444736000000000ULL) * 100;
    evt.pid = record->EventHeader.ProcessId;
    evt.tid = record->EventHeader.ThreadId;
}

// Permanent fix: resolve process identity via Win32 API, not ETW payload
// parsing. QueryFullProcessImageNameW has been stable since Vista and does
// not depend on ETW provider schema versions, which change across Windows
// builds and were the root cause of every parsing bug found tonight.
std::wstring EtwProvider::resolve_process_name(DWORD pid)
{
    std::wstring result;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return result; // process already exited — caller falls back

    WCHAR path[MAX_PATH];
    DWORD size = MAX_PATH;
    if (QueryFullProcessImageNameW(hProc, 0, path, &size)) {
        std::wstring full(path, size);
        auto pos = full.find_last_of(L'\\');
        result = (pos == std::wstring::npos) ? full : full.substr(pos + 1);
    }
    CloseHandle(hProc);
    return result;
}

// Rejects garbled/binary data from ever reaching out.comm, regardless of
// which parsing path produced it. This is what would have caught tonight's
// single-garbled-character bug automatically, on any event type.
bool EtwProvider::is_sane_process_name(const std::string& s)
{
    if (s.empty() || s.size() > 255) return false;
    for (unsigned char c : s) {
        // Real Windows filenames are ASCII-printable. Reject control
        // characters AND anything outside standard printable ASCII —
        // this catches UTF-8 replacement chars, private-use-area
        // characters, and other garbage from misparsed binary data,
        // none of which are valid in a real process image name.
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

// Live pid->ppid map, refreshed periodically on the worker thread itself
// (never on the ETW thread). Confirmed via live testing: any snapshot
// call or lock contention on the ETW real-time consumer thread causes
// ETW to silently drop events under backpressure -- this design has
// zero contact between the two threads' hot paths.
static std::mutex snapshot_map_mutex_;
static std::unordered_map<uint32_t, uint32_t> snapshot_map_;
// pid -> executable name, filled from the same process snapshot. Only ProcessStart events used to carry a name;
// file, network and exit events arrived with an empty comm, so rules that match on the process name never saw them.
static std::unordered_map<uint32_t, std::string> name_map_;

static std::string narrow_ascii(const wchar_t* w)
{
    std::string s;
    for (; *w; ++w) s += (*w > 0 && *w < 128) ? static_cast<char>(*w) : '?';
    return s;
}

static void refresh_snapshot_map()
{
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(PROCESSENTRY32W);
    std::unordered_map<uint32_t, uint32_t> fresh;
    std::unordered_map<uint32_t, std::string> fresh_names;
    if (Process32FirstW(hSnap, &pe)) {
        do {
            fresh[pe.th32ProcessID] = pe.th32ParentProcessID;
            fresh_names[pe.th32ProcessID] = narrow_ascii(pe.szExeFile);
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    std::lock_guard<std::mutex> lk(snapshot_map_mutex_);
    snapshot_map_ = std::move(fresh);
    // Keep names of processes that already exited since the last snapshot (their late file/exit events still
    // arrive); the cache is bounded.
    for (auto& kv : fresh_names) name_map_[kv.first] = std::move(kv.second);
    if (name_map_.size() > 20000) name_map_.clear();
}

// Called ONLY from dispatch_event() on the ETW thread. Does the absolute
// minimum: push a copy of the already-built event onto a queue and
// notify the worker. No lookups, no snapshot calls, no I/O -- just a
// mutex lock (uncontended almost always, since the worker only holds it
// briefly to pop) and a queue push.
void EtwProvider::enqueue_for_ppid_enrichment(ghost_event_t evt)
{
    {
        std::lock_guard<std::mutex> lk(ppid_queue_mutex_);
        // Bounded: if the sender stalls, drop the oldest queued event instead of growing without limit.
        // Size and shed order: queue_policy.h (defaults = the old fixed 20000 and "drop the oldest"). Drops are counted by kind.
        static const QueuePolicy policy = queue_policy_from(std::getenv("GHOST_QUEUE_MAX"), std::getenv("GHOST_QUEUE_SHED"));
        const QueueAction act = queue_decide(ppid_queue_.size(), policy, evt.event_type);
        if (act == QueueAction::DropNew) {
            ++queue_dropped_; ++queue_dropped_file_;
        } else {
            if (act == QueueAction::DropOldest) {
                if (is_file_noise(ppid_queue_.front().event_type)) ++queue_dropped_file_; else ++queue_dropped_other_;
                ppid_queue_.pop(); ++queue_dropped_;
            }
            ppid_queue_.push(evt);
        }
    }
    ppid_queue_cv_.notify_one();
}

// Runs entirely on its own thread -- never touches the ETW callback's
// state or timing. Refreshes the process snapshot map on its own
// schedule (independent of queue draining), and enriches + forwards
// queued events using whatever the map currently has (a few seconds
// of staleness is harmless -- parent-child relationships don't change
// after a process starts).
// Command line -> arguments only (what LOLBin / shadow-copy rules match, e.g. "delete shadows /all /quiet"); handles quoted and unquoted programs.
static std::string args_from_cmdline(const std::string& cmdline_utf8)
{
    size_t args_start = std::string::npos;
    if (!cmdline_utf8.empty() && cmdline_utf8[0] == '"') {
        size_t close_quote = cmdline_utf8.find('"', 1);
        if (close_quote != std::string::npos) args_start = close_quote + 1;
    } else {
        size_t space_pos = cmdline_utf8.find(" -");
        if (space_pos == std::string::npos) space_pos = cmdline_utf8.find(" /");
        if (space_pos == std::string::npos) space_pos = cmdline_utf8.find(' ');   // "vssadmin.exe delete shadows": no dash or slash before the first word
        if (space_pos != std::string::npos) args_start = space_pos;
    }
    std::string args_only = (args_start != std::string::npos && args_start < cmdline_utf8.size()) ? cmdline_utf8.substr(args_start) : cmdline_utf8;
    size_t first_nonspace = args_only.find_first_not_of(' ');
    if (first_nonspace != std::string::npos) args_only = args_only.substr(first_nonspace);
    return args_only;
}

void EtwProvider::ppid_worker_loop()
{
    auto last_refresh = std::chrono::steady_clock::now() - std::chrono::seconds(10);
    // Process starts still waiting for their Security 4688 command line (only used while that subscription is active); worker thread only.
    std::vector<std::pair<std::chrono::steady_clock::time_point, ghost_event_t>> deferred;
    while (ppid_worker_running_) {
        std::unique_lock<std::mutex> lk(ppid_queue_mutex_);
        ppid_queue_cv_.wait_for(lk, std::chrono::milliseconds(500),
            [this] { return !ppid_queue_.empty() || !ppid_worker_running_; });

        // Release deferred starts as soon as 4688 has reported their command line, or after 1.5 s.
        if (!deferred.empty()) {
            const auto t = std::chrono::steady_clock::now();
            for (size_t i = 0; i < deferred.size();) {
                std::string probe;
                if (t >= deferred[i].first || audit_.lookup(deferred[i].second.pid, probe)) {
                    deferred[i].second.reserved[2] = 9;   // already waited once: decide now
                    ppid_queue_.push(deferred[i].second);
                    deferred.erase(deferred.begin() + static_cast<long>(i));
                } else ++i;
            }
        }

        // Refresh the map at most once every 2 seconds, decoupled from
        // queue draining -- so a burst of processes doesn't trigger a
        // burst of snapshot calls.
        auto now = std::chrono::steady_clock::now();
        if (now - last_refresh > std::chrono::seconds(2)) {
            lk.unlock();
            refresh_snapshot_map();
            last_refresh = now;
            lk.lock();
        }

        while (!ppid_queue_.empty()) {
            ghost_event_t evt = ppid_queue_.front();
            ppid_queue_.pop();
            lk.unlock();

            // Only ProcessStart events (flagged in dispatch_event) get
            // ppid enrichment; every other event type passes through
            // unchanged, same as it did before this queue existed.
            // WIN-04: the ETW payload already carries the true parent (confirmed on Windows 11 with etw_ppid_probe:
            // ParentProcessID read by name equals the creating shell's pid). The snapshot is only a fallback for an
            // event where the read gave nothing or echoed the event's own pid; it used to overwrite the good value
            // with 0 for every process that had already exited by the time the snapshot was taken.
            if (evt.reserved[0] == 1 && (evt.ppid == 0 || evt.ppid == evt.pid)) {
                std::lock_guard<std::mutex> mlk(snapshot_map_mutex_);
                auto it = snapshot_map_.find(evt.pid);
                if (it != snapshot_map_.end() && it->second != evt.pid) evt.ppid = it->second;
            }
            // File, network and other events name only their own process. Give them the parent from the process snapshot when
            // it is known (field audit 28 Dec 2026: ppid was 0 on every non-start event). Unknown stays 0, never a guess.
            if (evt.reserved[0] != 1 && evt.ppid == 0 && evt.pid > 4) {
                std::lock_guard<std::mutex> mlk(snapshot_map_mutex_);
                auto it = snapshot_map_.find(evt.pid);
                if (it != snapshot_map_.end() && it->second != evt.pid) evt.ppid = it->second;
            }
            // Keep a CRITICAL priority set by the detectors (canary, ETW-TI, temp image loads); everything
            // else stays "high" as before. GHOST_LAYER_ETW (0x02) belongs in the layer field, not priority.
            // Name every event by its process, not just ProcessStart: use the cache, then the Win32 lookup.
            // Command line: Windows announces a process before its start-up parameters can always be read. Try once more here, a moment later,
            // while the process may still be running (a few-millisecond program is gone by then and stays without arguments).
            if (evt.reserved[0] == 1 && evt.reserved[1] != 1 && evt.pid > 4) {
                std::wstring cl = read_process_cmdline(evt.pid);
                if (!cl.empty()) {
                    std::string args = args_from_cmdline(wstr_to_utf8(cl));
                    strncpy(evt.path, args.c_str(), sizeof(evt.path) - 1);
                    evt.path[sizeof(evt.path) - 1] = 0;
                    evt.reserved[1] = 1;
                    ++cmdline_ok_retry_;
                } else {
                    // Still nothing: the program may be too short-lived for ETW. Windows (Security 4688) may know its command line.
                    std::string full;
                    if (audit_.lookup(evt.pid, full)) {
                        std::string args = args_from_cmdline(full);
                        strncpy(evt.path, args.c_str(), sizeof(evt.path) - 1);
                        evt.path[sizeof(evt.path) - 1] = 0;
                        evt.reserved[1] = 1;
                        ++cmdline_ok_audit_;
                    } else if (audit_.active() && evt.reserved[2] != 9) {
                        deferred.emplace_back(std::chrono::steady_clock::now() + std::chrono::milliseconds(1500), evt);
                        lk.lock();
                        continue;
                    } else {
                        ++cmdline_missing_;
                    }
                }
            } else if (evt.reserved[0] == 1 && evt.reserved[1] == 1) {
                ++cmdline_ok_first_;
            }
            // A ProcessStart names its own process: remember it, so file/network events that arrive after a fast exit still carry the name.
            if (evt.reserved[0] == 1 && evt.comm[0] != 0 && evt.pid > 4) {
                std::lock_guard<std::mutex> mlk(snapshot_map_mutex_);
                name_map_[evt.pid] = evt.comm;
            }
            if (evt.comm[0] == 0) {
                std::string nm;
                {
                    std::lock_guard<std::mutex> mlk(snapshot_map_mutex_);
                    auto it = name_map_.find(evt.pid);
                    if (it != name_map_.end()) nm = it->second;
                }
                if (nm.empty() && evt.pid > 4) {
                    std::string base = wstr_to_utf8(resolve_process_name(evt.pid));
                    if (is_sane_process_name(base)) nm = base;
                }
                if (!nm.empty()) {
                    strncpy(evt.comm, nm.c_str(), sizeof(evt.comm) - 1);
                    evt.comm[sizeof(evt.comm) - 1] = 0;
                    std::lock_guard<std::mutex> mlk(snapshot_map_mutex_);
                    name_map_[evt.pid] = nm;
                } else if (evt.pid == 4) {
                    snprintf(evt.comm, sizeof(evt.comm), "System");
                } else {
                    snprintf(evt.comm, sizeof(evt.comm), "pid_%u", evt.pid);
                }
            }
            // Which account the process runs as (see account_cache.h). Unknown stays uid 0 and is marked unknown downstream.
            if (evt.uid == 0 && evt.pid > 4) {
                AccountInfo acct;
                if (global_account_cache().get(evt.pid, evt.reserved[0] == 1, acct)) evt.uid = acct.uid;
            }
            // When the process and its parent started (start_cache.h); unknown stays absent. Worker thread only.
            if (evt.pid > 4) {
                StartInfo st;
                global_start_cache().get(evt.pid, evt.reserved[0] == 1, st);
                if (evt.ppid > 4 && evt.ppid != evt.pid) global_start_cache().get(evt.ppid, false, st);
            }
            if (evt.priority != GHOST_PRI_CRITICAL) evt.priority = GHOST_PRI_HIGH;
            if (evt.layer == 0) evt.layer = GHOST_LAYER_ETW;
            ++events_captured_;
            if (on_event_) on_event_(evt);

            lk.lock();
        }
    }
}

bool EtwProvider::parse_process_event(PEVENT_RECORD record, ghost_event_t& out)
{
    USHORT event_id = record->EventHeader.EventDescriptor.Id;
    fill_common_fields(record, out);
    out.event_type = GHOST_EVT_PROCESS_CREATE;

    // LC-02 (found by the lab capture, confirmed live with tools/etw_ppid_probe.exe): EventHeader.ProcessId of a ProcessStart event is
    // the process that CREATED the new one (probe: header.pid=32784, payload ProcessID=34552, ParentProcessID=32784). Using the header
    // id made every process_exec describe the PARENT: its name, its command line and (via the snapshot fallback) its grandparent as ppid.
    // A whoami.exe launched by powershell.exe was reported as powershell.exe, so short-lived programs never appeared under their own name.
    // The new process is the payload ProcessID. ProcessStop is handled the same way (its payload names the exiting process).
    if (event_id == 1 || event_id == 2) {
        const ULONG own = read_property_ulong(record, L"ProcessID");
        if (own > 0) out.pid = own;
    }

    // WIN-04 (resolved): ParentProcessID read by name with ArrayIndex 0 returns the true parent. This was
    // confirmed live with tools/etw_ppid_probe.cpp (child 8688, parent 17336, ETW value 17336). The worker uses
    // the process snapshot only when this value is missing or equals the event's own pid.
    if (event_id == 1) {
        out.ppid = static_cast<uint32_t>(read_property_ulong(record, L"ParentProcessID"));
        // The new process's own creation time (FILETIME) from the start event: correct even when the program has already exited by the
        // time the worker looks it up. Unreadable or implausible values are ignored (0 = not read) and the normal lookup decides.
        const ULONGLONG ft = read_property_ulong64(record, L"CreateTime");
        if (ft > 116444736000000000ULL && out.pid > 4) {
            const uint64_t create_ns = (ft - 116444736000000000ULL) * 100ULL;
            if (create_time_plausible(create_ns, out.timestamp_ns)) global_start_cache().seed(out.pid, create_ns);
        }
    }
    // CORRECTED (schema-driven TaskName lookup, not indirect inference):
    // event_id 1 = ProcessStart (real process creation)
    // event_id 2 = ProcessStop (process exit)
    // event_id 3 = ThreadStart (fires on EVERY new thread in ANY process --
    //   NOT process creation; previously misrouted here, causing
    //   svchost.exe/System(PID 4) to show wildly inflated "process_exec"
    //   counts since they spawn many internal threads). Dispatch now only
    //   routes eid==1||2 to this function -- eid==3 no longer reaches here.
    // Kernel-Process's standard schema does NOT expose CommandLine
    // (confirmed empty on real ProcessStart events) -- command-line
    // capture requires ETW-TI (permanently blocked without Microsoft
    // ELAM/PPL certification -- see known_issues.json) or PEB reading.
    if (event_id == 2) { out.event_type = GHOST_EVT_PROCESS_EXIT; return true; }

    // Permanent identity resolution: Win32 API first (stable across all
    // Windows builds), ETW ImageLoad schema as secondary source only when
    // the process has already exited before we could query it (race
    // condition on fast-spawning processes). Never trust ProcessStart's
    // own payload directly — its schema is version-fragile, which caused
    // every bug fixed earlier tonight.
    std::wstring name = resolve_process_name(out.pid);
    std::string img_path;

    if (!name.empty()) {
        std::string base = wstr_to_utf8(name);
        if (is_sane_process_name(base)) {
            strncpy(out.comm, base.c_str(), sizeof(out.comm)-1);
            out.comm[sizeof(out.comm)-1] = 0;
        }
    }

    // Secondary source: ETW ImageLoad-style ImageName, only used if the
    // Win32 lookup above found nothing (fast-exit race) AND this event's
    // schema actually contains ImageName (won't for ThreadStart/ProcessStop).
    // ProcessStart carries the new process's own ImageName; it is right even when the program has already exited, so it wins over the live lookup.
    if (event_id == 1 || out.comm[0] == 0) {
        ULONG schema_size = 0;
        TdhGetEventInformation(record, 0, nullptr, nullptr, &schema_size);
        if (schema_size > 0) {
            std::vector<BYTE> schema_buf(schema_size);
            auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(schema_buf.data());
            if (TdhGetEventInformation(record, 0, nullptr, info, &schema_size) == ERROR_SUCCESS) {
                std::string img = wstr_to_utf8(read_property_wstr(record, L"ImageName"));
                if (is_sane_process_name(img)) {
                    size_t pos = img.rfind('\\');
                    if (pos == std::string::npos) pos = img.rfind('/');
                    std::string base = (pos != std::string::npos) ? img.substr(pos+1) : img;
                    if (is_sane_process_name(base)) {
                        strncpy(out.comm, base.c_str(), sizeof(out.comm)-1);
                        out.comm[sizeof(out.comm)-1] = 0;
                    }
                    img_path = img;
                }
            }
        }
    }

    // Final fallback — only reached if BOTH sources above failed or
    // produced garbage. Never ships an unvalidated string.
    if (out.comm[0] == 0)
        snprintf(out.comm, sizeof(out.comm), "pid_%u", out.pid);

    // Command-line capture via PEB reading (independent of ETW-TI, which
    // is permanently blocked without Microsoft ELAM/PPL certification).
    // Reuses out.path since it's otherwise empty for real ProcessStart
    // events (img_path fallback above only fires when Win32 resolution
    // fails). Only attempted for genuine ProcessStart (event_id==1) --
    // ProcessStop has nothing meaningful to read.
    if (event_id == 1) {
        std::wstring cmdline = read_process_cmdline(out.pid);
        if (!cmdline.empty()) {
            std::string cmdline_utf8 = wstr_to_utf8(cmdline);
            std::string args_only = args_from_cmdline(cmdline_utf8);
            strncpy(out.path, args_only.c_str(), sizeof(out.path)-1);
            out.path[sizeof(out.path)-1] = 0;
            out.reserved[1] = 1;   // path holds the arguments
        }
        // The process was already gone (fast exit) so there is no command line to read: keep the image path from the event, as before.
        if (out.path[0] == 0 && !img_path.empty()) {
            strncpy(out.path, img_path.c_str(), sizeof(out.path)-1);
            out.path[sizeof(out.path)-1] = 0;
            out.reserved[1] = 2;   // path holds the image path (no arguments could be read yet)
        }
    }

    return true;
}

// FileObject/FileKey -> path cache. NameCreate carries the real filename
// and fires once per file handle; Write/SetDelete/Rename only carry the
// opaque FileKey, so we cache on NameCreate and look up by FileKey later.
// This matches how Sysmon/Procmon internally resolve Kernel-File identity.
// C15 Tier 2: verify whether a process's executable is Authenticode-signed
// by a trusted publisher. Result cached per-PID since signature checks are
// relatively expensive and a process's signature never changes during its
// lifetime. Returns a GHOST_INTEGRITY_* value: SYSTEM/HIGH for verified
// signed binaries, UNTRUSTED for unsigned or verification-failed processes.
// Reads a running process's command line via PEB inspection --
// OpenProcess -> NtQueryInformationProcess(ProcessBasicInformation) to
// get the PEB address -> ReadProcessMemory the PEB -> ReadProcessMemory
// the RTL_USER_PROCESS_PARAMETERS -> ReadProcessMemory the CommandLine
// UNICODE_STRING buffer. Same technique Task Manager/Process Explorer
// use. Independent of ETW-TI (permanently blocked, see known_issues.json)
// and does not rely on Kernel-Process's schema (which never exposes
// CommandLine, confirmed empty on real events).
std::wstring EtwProvider::read_process_cmdline(DWORD pid)
{
    std::wstring result;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return result;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) { CloseHandle(hProc); return result; }

    using NtQueryInformationProcessFn = NTSTATUS(WINAPI*)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);
    void* proc_addr = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueryInformationProcess"));
    auto NtQueryInformationProcess = reinterpret_cast<NtQueryInformationProcessFn>(proc_addr);
    if (!NtQueryInformationProcess) { CloseHandle(hProc); return result; }

    // PROCESS_BASIC_INFORMATION layout (undocumented but stable since XP)
    struct PROCESS_BASIC_INFORMATION_LOCAL {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        PVOID Reserved3;
    };

    PROCESS_BASIC_INFORMATION_LOCAL pbi{};
    ULONG returnLength = 0;
    NTSTATUS status = NtQueryInformationProcess(
        hProc, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &returnLength);
    if (status != 0 || !pbi.PebBaseAddress) { CloseHandle(hProc); return result; }

    // Minimal PEB layout, only up to ProcessParameters (offset 0x20 on x64)
    struct PEB_LOCAL {
        BYTE Reserved1[2];
        BYTE BeingDebugged;
        BYTE Reserved2[1];
        PVOID Reserved3[2];
        PVOID Ldr;
        PVOID ProcessParameters;
    };

    PEB_LOCAL peb{};
    if (!ReadProcessMemory(hProc, pbi.PebBaseAddress, &peb, sizeof(peb), nullptr)) {
        CloseHandle(hProc);
        return result;
    }

    // Minimal RTL_USER_PROCESS_PARAMETERS layout, only up to CommandLine
    struct RTL_USER_PROCESS_PARAMETERS_LOCAL {
        BYTE Reserved1[16];
        PVOID Reserved2[10];
        UNICODE_STRING ImagePathName;
        UNICODE_STRING CommandLine;
    };

    RTL_USER_PROCESS_PARAMETERS_LOCAL params{};
    if (!ReadProcessMemory(hProc, peb.ProcessParameters, &params, sizeof(params), nullptr)) {
        CloseHandle(hProc);
        return result;
    }

    if (params.CommandLine.Length == 0 || !params.CommandLine.Buffer) {
        CloseHandle(hProc);
        return result;
    }

    std::vector<WCHAR> buf(params.CommandLine.Length / sizeof(WCHAR) + 1, 0);
    if (ReadProcessMemory(hProc, params.CommandLine.Buffer, buf.data(),
                          params.CommandLine.Length, nullptr)) {
        result.assign(buf.data());
    }

    CloseHandle(hProc);
    return result;
}

uint8_t EtwProvider::check_process_trust(DWORD pid)
{
    {
        std::lock_guard<std::mutex> lk(pid_trust_cache_mutex_);
        auto it = pid_trust_cache_.find(pid);
        if (it != pid_trust_cache_.end()) return it->second;
    }

    uint8_t trust = GHOST_INTEGRITY_UNTRUSTED;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hProc) {
        WCHAR path[MAX_PATH];
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameW(hProc, 0, path, &size)) {
            WINTRUST_FILE_INFO fileInfo{};
            fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
            fileInfo.pcwszFilePath = path;

            WINTRUST_DATA trustData{};
            trustData.cbStruct = sizeof(WINTRUST_DATA);
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
            trustData.dwUnionChoice = WTD_CHOICE_FILE;
            trustData.pFile = &fileInfo;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;

            GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG status = WinVerifyTrust(nullptr, &action, &trustData);

            trust = (status == ERROR_SUCCESS) ? GHOST_INTEGRITY_HIGH : GHOST_INTEGRITY_UNTRUSTED;

            // Always close the trust data state, regardless of result
            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &action, &trustData);
        }
        CloseHandle(hProc);
    }

    {
        std::lock_guard<std::mutex> lk(pid_trust_cache_mutex_);
        if (pid_trust_cache_.size() >= PID_TRUST_CACHE_MAX) {
            pid_trust_cache_.erase(pid_trust_cache_.begin());
        }
        pid_trust_cache_[pid] = trust;
    }
    return trust;
}

bool EtwProvider::parse_file_event(PEVENT_RECORD record, ghost_event_t& out)
{
    USHORT eid = record->EventHeader.EventDescriptor.Id;
    fill_common_fields(record, out);



    ULONGLONG file_key = read_property_ulong64(record, L"FileKey");

    if (eid == 10) {  // NameCreate — carries the real filename
        std::wstring name = read_property_wstr(record, L"FileName");
        if (name.empty()) return false;

        // CONFIRMED via live test: SetInformation (eid=17, the actual
        // rename IRP) carries NO filename property at all (only Irp,
        // FileObject, FileKey, ExtraInformation, IssuingThreadId,
        // InfoClass) -- recovering the new name from that event is
        // structurally impossible. But a rename reliably triggers a
        // SECOND NameCreate for the same FileKey with the NEW name
        // (verified: same FileKey, old name then .locked name, both
        // NameCreate events). Detecting the name CHANGE here, at
        // NameCreate time, is the correct and only reliable signal --
        // more robust than depending on eid==17/19 event ordering.
        bool is_rename = false;
        {
            // Only names this agent can ever report (user-data folders, canary files) are cached. The machine
            // produces tens of thousands of NameCreate events an hour for system paths that are dropped later
            // anyway; caching them filled the cache, and the old eviction (erase(begin()) on an unordered_map,
            // i.e. an arbitrary entry, in practice the entry inserted a moment before) meant a user file's
            // name rarely survived until its rename. Measured: 1 of 300 renames to ".cfg.bak" was reported.
            // Eviction is now first-in-first-out, so the oldest names go first.
            const bool relevant = name_is_reportable(name);
            std::lock_guard<std::mutex> lk(file_key_cache_mutex_);
            auto it = file_key_cache_.find(file_key);
            if (it != file_key_cache_.end()) {
                if (it->second != name) is_rename = true;
                if (relevant) it->second = name;
                else file_key_cache_.erase(it);   // renamed out of scope: nothing more to track
            } else if (relevant) {
                while (file_key_cache_.size() >= FILE_KEY_CACHE_MAX && !file_key_order_.empty()) {
                    file_key_cache_.erase(file_key_order_.front());
                    file_key_order_.pop_front();
                }
                file_key_cache_[file_key] = name;
                file_key_order_.push_back(file_key);
            }
        }

        // Extension-based fallback: even if the cache never observed
        // this file's original name (e.g. right after an agent restart,
        // when the cache is cold -- confirmed real gap via live testing),
        // a NameCreate landing on a known ransomware extension is itself
        // a strong signal worth forwarding, without needing the
        // before/after comparison. This closes the post-restart blind
        // window documented in RENAME-DETECTION-CACHE-FRAGILITY-01.
        if (!is_rename) {
            std::string check_ext_path = wstr_to_utf8(name);
            size_t dot = check_ext_path.find_last_of('.');
            if (dot != std::string::npos) {
                std::string ext = check_ext_path.substr(dot);
                std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
                static const char* RANSOMWARE_EXT_FALLBACK[] = {
                    ".locked", ".encrypted", ".enc", ".crypto", ".crypt",
                    ".locky", ".cerber", ".wncry", ".wcry",
                };
                bool matches_ransom_ext = false;
                for (const char* rext : RANSOMWARE_EXT_FALLBACK) {
                    if (ext == rext) { matches_ransom_ext = true; break; }
                }
                if (!matches_ransom_ext) return false;  // genuinely first-time-seen, not suspicious
                // else: fall through and treat as rename-worth-reporting,
                // even without a prior cached name for comparison.
            } else {
                return false;
            }
        }

        // Emit a real FILE_RENAME event with the NEW name, going through
        // the same user-data scoping and trust-scoring as every other
        // file event below.
        std::string new_path_utf8 = wstr_to_utf8(name);
        size_t pos = new_path_utf8.find("\\Users\\");
        if (pos != std::string::npos) {
            new_path_utf8 = new_path_utf8.substr(pos + 1);
        } else {
            strip_device_prefix(new_path_utf8);
        }

        static const char* USER_DATA_MARKERS_RENAME[] = {
            "\\Documents\\", "\\Desktop\\", "\\Downloads\\",
            "\\Pictures\\", "\\Videos\\", "\\Music\\", "\\OneDrive\\",
        };
        bool rename_in_user_data = false;
        for (const char* marker : USER_DATA_MARKERS_RENAME) {
            if (new_path_utf8.find(marker) != std::string::npos) { rename_in_user_data = true; break; }
        }
        for (const std::string& marker : extra_markers().narrow) {
            if (rename_in_user_data) break;
            if (new_path_utf8.find(marker) != std::string::npos) rename_in_user_data = true;
        }
        if (!rename_in_user_data) return false;

        strncpy(out.path, new_path_utf8.c_str(), sizeof(out.path)-1);
        out.path[sizeof(out.path)-1] = 0;
        out.reserved[12] = 0;
        {
            float ent = 0.0f;
            if (sample_file_entropy_nt(name, ent)) {
                std::memcpy(&out.reserved[8], &ent, sizeof(ent));   // see event_serializer.cpp
                out.reserved[12] = 1;
            }
        }
        out.event_type = GHOST_EVT_FILE_RENAME;
        out.integrity = check_process_trust(out.pid);
        return true;
    }

    std::wstring path;
    {
        std::lock_guard<std::mutex> lk(file_key_cache_mutex_);
        auto it = file_key_cache_.find(file_key);
        if (it != file_key_cache_.end()) path = it->second;
    }

    if (path.empty()) {
        // Cache miss: this file's NameCreate happened before the agent
        // started (e.g. a pre-existing honeypot/canary file being read,
        // not created during this session) -- the FileKey cache can
        // never have it. Fall back to reading the filename directly off
        // this event, if the schema for this eid happens to carry one.
        // Confirmed necessary: canary-file reads produced zero events
        // otherwise, since Read/Cleanup events were unconditionally
        // dropped for lacking a cached path.
        std::wstring fallback_name = read_property_wstr(record, L"FileName");
        if (fallback_name.empty()) return false;
        path = fallback_name;
    }

    std::string path_utf8 = wstr_to_utf8(path);

    // Tier 1: scope to user-data directories — where ransomware actually
    // operates. Not a noise blocklist (which loses to every new app
    // forever) — a relevance filter based on what ransomware targets.
    static const char* USER_DATA_MARKERS[] = {
        "\\Documents\\", "\\Desktop\\", "\\Downloads\\",
        "\\Pictures\\", "\\Videos\\", "\\Music\\", "\\OneDrive\\",
    };
    bool in_user_data = false;
    for (const char* marker : USER_DATA_MARKERS) {
        if (path_utf8.find(marker) != std::string::npos) { in_user_data = true; break; }
    }
    for (const std::string& marker : extra_markers().narrow) {
        if (in_user_data) break;
        if (path_utf8.find(marker) != std::string::npos) in_user_data = true;
    }
    bool is_canary_path = (path_utf8.find("backup_creds") != std::string::npos ||
                            path_utf8.find("legacy_backup") != std::string::npos);
    if (!in_user_data && !is_canary_path) return false;

    // Strip the \Device\HarddiskVolumeN\ prefix — pure Windows-internal
    // noise that provides zero detection value, and was silently truncating
    // real paths before reaching the file extension (confirmed: a 67-char
    // path like Downloads\report.docx.locked got cut at 56 bytes to
    // "...Downloads\report", losing ".docx.locked" entirely — meaning
    // extension-based ransomware detection never worked for any Windows
    // path with this prefix, the entire session).
    {
        size_t pos = path_utf8.find("\\Users\\");
        if (pos != std::string::npos) {
            path_utf8 = path_utf8.substr(pos + 1); // keep leading backslash off "Users\..."
        } else {
            strip_device_prefix(path_utf8);
        }
    }
    strncpy(out.path, path_utf8.c_str(), sizeof(out.path)-1);
    out.path[sizeof(out.path)-1] = 0;

    // Tier 2: tag with the writing process's Authenticode trust level.
    // Signed, trusted-publisher processes get reduced downstream scoring
    // weight even within user-data directories, without needing to know
    // their name in advance — mirrors how CrowdStrike/SentinelOne reduce
    // false positives from legitimate high-volume writers.
    out.integrity = check_process_trust(out.pid);

    if (eid == 16) {
        out.event_type = GHOST_EVT_FILE_WRITE;
        return true;
    }
    if (eid == 18 || eid == 11) {
        out.event_type = GHOST_EVT_FILE_DELETE;
        return true;
    }
    // Canary/honeypot file access -- forward ANY event type (including
    // Read/Cleanup, normally dropped as noise) when the path matches a
    // known deception asset. A single touch of these files is always
    // suspicious by definition (C3's design principle: near-zero FP).
    if (path_utf8.find("backup_creds") != std::string::npos ||
        path_utf8.find("legacy_backup") != std::string::npos) {
        out.event_type = GHOST_EVT_FILE_OPEN;
        out.priority = GHOST_PRI_CRITICAL;
        return true;
    }
    // NOTE: eid==17 (SetInformation, the actual rename IRP) and eid==19
    // (Rename) are intentionally NOT handled here. Confirmed via live
    // testing: SetInformation carries no filename property at all, so
    // it can never report the new name -- and using the FileKey cache's
    // (stale, pre-rename) path here was the root cause of a real bug:
    // ransomware extension detection never worked because every event
    // after a rename kept reporting the OLD filename forever. The
    // correct, reliable rename signal is detected earlier in this
    // function, in the eid==10 (NameCreate) branch, which catches the
    // FileKey's name actually changing.
    return false;  // Other Kernel-File sub-events (Read, Cleanup, SetInformation, Rename, etc.) not forwarded here
}

bool EtwProvider::parse_network_event(PEVENT_RECORD record, ghost_event_t& out)
{
    USHORT event_id = record->EventHeader.EventDescriptor.Id;
    if (event_id != ETW_NETWORK_CONNECT && event_id != ETW_NETWORK_ACCEPT)
        return false;
    fill_common_fields(record, out);
    out.event_type = GHOST_EVT_NET_CONNECT;
    // Whose connection it is: the header names the kernel for many connects, the payload names the owner (field audit 28 Dec 2026).
    out.pid = ghost_net::owner_pid(out.pid, static_cast<uint32_t>(read_property_ulong(record, L"PID")));
    // Confirmed via live schema dump: real property names are lowercase
    // "daddr"/"dport"/"sport", not "DestAddress"/"DestPort"/"SourcePort"
    // -- this Kernel-Network schema uses different naming than the
    // standard MOF convention.
    // The provider reports ports in network byte order (found by the 28 Dec 2026 field audit: port 80 arrived as 20480).
    out.dst_port  = ghost_net::port_from_network_order(read_property_ulong(record, L"dport"));
    out.src_port  = ghost_net::port_from_network_order(read_property_ulong(record, L"sport"));
    std::string da = wstr_to_utf8(read_property_wstr(record, L"daddr"));
    strncpy_s(out.path, sizeof(out.path), da.c_str(), sizeof(out.path) - 1);
    return true;
}

bool EtwProvider::parse_ti_event(PEVENT_RECORD record, ghost_event_t& out)
{
    USHORT event_id = record->EventHeader.EventDescriptor.Id;
    fill_common_fields(record, out);

    switch (event_id) {
    case ETW_TI_ALLOCEXEC:
        out.event_type = GHOST_EVT_MEMORY_EXEC;
        out.priority = GHOST_PRI_CRITICAL;
        return true;
    case ETW_TI_MAPEXEC:
        out.event_type = GHOST_EVT_MEMORY_EXEC;
        out.priority = GHOST_PRI_CRITICAL;
        return true;
    case ETW_TI_QUEUEAPC:
        out.event_type = GHOST_EVT_THREAD_INJECT;
        out.priority = GHOST_PRI_CRITICAL;
        return true;
    case ETW_TI_SETTHREADCTX:
        out.event_type = GHOST_EVT_THREAD_INJECT;
        out.priority = GHOST_PRI_CRITICAL;
        return true;
    default:
        return false;
    }
}

bool EtwProvider::parse_image_load(PEVENT_RECORD record, ghost_event_t& out)
{
    fill_common_fields(record, out);
    out.event_type = GHOST_EVT_FILE_OPEN;

    std::string s = wstr_to_utf8(read_property_wstr(record, L"ImageName"));
    strncpy(out.path, s.c_str(), sizeof(out.path) - 1);

    std::string lower = s;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower.find("\\temp\\")      != std::string::npos ||
        lower.find("\\appdata\\")   != std::string::npos ||
        lower.find("\\downloads\\") != std::string::npos)
        out.priority = GHOST_PRI_CRITICAL;

    return true;
}

std::wstring EtwProvider::read_property_wstr(PEVENT_RECORD record,
                                              const wchar_t* prop_name)
{
    // Schema-driven lookup — replaces static TdhGetProperty, which fails
    // silently on Windows 11 v3/v4 event schemas. This resolves the
    // property by name against whatever schema THIS event actually uses,
    // so it works identically across Win10/Win11/Server versions.
    ULONG info_size = 0;
    TdhGetEventInformation(record, 0, nullptr, nullptr, &info_size);
    if (info_size == 0) {
        return L"";  // This event type's schema doesn't support size query — expected for many sub-events
    }

    std::vector<BYTE> info_buf(info_size);
    auto* info = reinterpret_cast<TRACE_EVENT_INFO*>(info_buf.data());
    ULONG s2 = TdhGetEventInformation(record, 0, nullptr, info, &info_size);
    if (s2 != ERROR_SUCCESS) {
        return L"";
    }

    ULONG prop_index = ULONG_MAX;
    for (ULONG i = 0; i < info->TopLevelPropertyCount; i++) {
        auto* name = reinterpret_cast<LPCWSTR>(
            info_buf.data() + info->EventPropertyInfoArray[i].NameOffset);
        if (_wcsicmp(name, prop_name) == 0) { prop_index = i; break; }
    }
    if (prop_index == ULONG_MAX) {
        return L"";  // Property doesn't exist in this event's schema — expected for many event types
    }

    // TdhFormatProperty gives no fixed byte offsets — properties must be
    // walked sequentially from the start of UserData, accumulating each
    // preceding property's consumed byte count, to find where our target
    // property actually begins. Previously this always read from byte 0
    // regardless of property index, which silently corrupted any property
    // that wasn't first in the schema (confirmed: FileName, which follows
    // FileKey, showed garbage-prefixed strings as a direct result).
    PBYTE user_data = reinterpret_cast<PBYTE>(record->UserData);
    USHORT remaining_len = static_cast<USHORT>(record->UserDataLength);

    for (ULONG i = 0; i < prop_index; i++) {
        auto& skip_prop = info->EventPropertyInfoArray[i];
        USHORT skip_consumed = 0;
        ULONG skip_out_size = 0;
        // TdhFormatProperty's "consumed" output is unreliable on the
        // size-query call (nullptr buffer) — confirmed live: it silently
        // returns 0, so the skip never actually advanced past FileKey,
        // and FileName reads picked up FileKey's raw 8 bytes as garbage
        // wide-char prefix. Must do the FULL two-call pattern (query size,
        // then actually format into a real buffer) even when skipping,
        // since only the second call populates consumed correctly.
        TdhFormatProperty(
            info, nullptr, sizeof(PVOID),
            skip_prop.nonStructType.InType, skip_prop.nonStructType.OutType,
            static_cast<USHORT>(skip_prop.length),
            remaining_len, user_data,
            &skip_out_size, nullptr, &skip_consumed);

        std::vector<WCHAR> skip_buf(skip_out_size / sizeof(WCHAR) + 1, 0);
        TdhFormatProperty(
            info, nullptr, sizeof(PVOID),
            skip_prop.nonStructType.InType, skip_prop.nonStructType.OutType,
            static_cast<USHORT>(skip_prop.length),
            remaining_len, user_data,
            &skip_out_size, skip_buf.data(), &skip_consumed);

        user_data      += skip_consumed;
        remaining_len  -= skip_consumed;
    }

    auto& prop = info->EventPropertyInfoArray[prop_index];
    USHORT consumed = 0;
    ULONG out_size = 0;
    ULONG status = TdhFormatProperty(
        info, nullptr, sizeof(PVOID),
        prop.nonStructType.InType, prop.nonStructType.OutType,
        static_cast<USHORT>(prop.length),
        remaining_len, user_data,
        &out_size, nullptr, &consumed);
    if (status != ERROR_INSUFFICIENT_BUFFER) return L"";

    std::vector<WCHAR> out_buf(out_size / sizeof(WCHAR) + 1, 0);
    status = TdhFormatProperty(
        info, nullptr, sizeof(PVOID),
        prop.nonStructType.InType, prop.nonStructType.OutType,
        static_cast<USHORT>(prop.length),
        remaining_len, user_data,
        &out_size, out_buf.data(), &consumed);
    if (status != ERROR_SUCCESS) return L"";

    return std::wstring(out_buf.data());
}
ULONG EtwProvider::read_property_ulong(PEVENT_RECORD record,
                                        const wchar_t* prop_name)
{
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(prop_name);
    // ArrayIndex=0 (not ULONG_MAX) for scalar properties -- ULONG_MAX
    // caused TdhGetProperty to return ERROR_SUCCESS but silently echo
    // back the wrong property's value (ParentProcessID == ProcessID)
    // on this schema. 0 is Microsoft's documented value for non-array
    // properties.
    desc.ArrayIndex   = 0;
    ULONG value    = 0;
    ULONG buf_size = sizeof(ULONG);
    TdhGetProperty(record, 0, nullptr, 1, &desc,
                   buf_size, reinterpret_cast<PBYTE>(&value));
    return value;
}

ULONGLONG EtwProvider::read_property_ulong64(PEVENT_RECORD record,
                                              const wchar_t* prop_name)
{
    // FileKey and similar Kernel-File properties are 64-bit (pointer-sized
    // kernel object references). Using the 32-bit read_property_ulong here
    // would silently truncate them, causing different files to collide to
    // the same cache key — wrong, not crashing, which is worse.
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(prop_name);
    desc.ArrayIndex   = 0;  // 0 = documented value for non-array properties (ULONG_MAX returned wrong values on this schema, see read_property_ulong)

    ULONGLONG value = 0;
    ULONG buf_size  = sizeof(ULONGLONG);
    TdhGetProperty(record, 0, nullptr, 1, &desc,
                   buf_size, reinterpret_cast<PBYTE>(&value));
    return value;
}

std::string EtwProvider::wstr_to_utf8(const std::wstring& ws)
{
    if (ws.empty()) return "";
    int sz = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1,
                                 nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return "";
    std::string out(sz - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), -1,
                        &out[0], sz, nullptr, nullptr);
    return out;
}

void EtwProvider::processing_loop()
{
    tl_instance_ = this;
    std::cout << "[GhostIT ETW] ProcessTrace() thread started.\n";

    ULONG status = ProcessTrace(&consumer_handle_, 1, nullptr, nullptr);
    if (status != ERROR_SUCCESS && running_)
        std::cerr << "[GhostIT ETW] ProcessTrace() exited: " << status << "\n";

    tl_instance_ = nullptr;
    std::cout << "[GhostIT ETW] ProcessTrace() thread exiting.\n";
}

void EtwProvider::watchdog_loop()
{
    std::cout << "[GhostIT ETW] Watchdog thread started.\n";

    while (watchdog_running_) {
        for (int i = 0; i < 5 && watchdog_running_; ++i)
            std::this_thread::sleep_for(std::chrono::seconds(1));
        if (!watchdog_running_) break;

        // Ask Windows about the session first: its own counters say how many events and buffers it dropped
        // before this process could read them (a burst can overrun the session's buffers).
        std::wstring wname(session_name_.begin(), session_name_.end());
        const size_t props_sz = sizeof(EVENT_TRACE_PROPERTIES) +
                                (session_name_.size() + 1) * sizeof(wchar_t);
        auto props_buf = std::vector<BYTE>(props_sz, 0);
        auto* props    = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(props_buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(props_sz);
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

        ULONG status = QueryTraceW(session_handle_, wname.c_str(), props);
        const bool have_counters = (status == ERROR_SUCCESS);
        // When the query failed these three are placeholders only: never reported as counts (the report below needs have_counters and the
        // log line prints "unavailable" through counter_text). A 0 here must not be read as "nothing was lost".
        const unsigned long events_lost = have_counters ? props->EventsLost : 0;
        const unsigned long rt_buffers_lost = have_counters ? props->RealTimeBuffersLost : 0;
        const unsigned long buffers_written = have_counters ? props->BuffersWritten : 0;

        const uint64_t raw_total = raw_ti_ + raw_process_ + raw_network_ + raw_file_ + raw_other_;
        if (raw_total != last_stats_total_ || last_stats_total_ == 0) {
            std::cout << "[GhostIT ETW] stats: raw ti=" << raw_ti_ << " process=" << raw_process_
                      << " network=" << raw_network_ << " file=" << raw_file_ << " other=" << raw_other_
                      << " | parsed=" << parsed_ << " dropped=" << unparsed_
                      << " | forwarded=" << events_captured_ << " queue_dropped=" << queue_dropped_
                      << " (file open/write=" << queue_dropped_file_ << " other=" << queue_dropped_other_ << ")"
                      << " | cmdline first=" << cmdline_ok_first_ << " retry=" << cmdline_ok_retry_ << " audit=" << cmdline_ok_audit_ << " missing=" << cmdline_missing_
                      << " | session events_lost=" << ghost_loss::counter_text(have_counters, events_lost)
                      << " rt_buffers_lost=" << ghost_loss::counter_text(have_counters, rt_buffers_lost)
                      << " buffers_written=" << ghost_loss::counter_text(have_counters, buffers_written) << "\n";
            last_stats_total_ = raw_total ? raw_total : 1;
        }

        // Loss goes to the platform as a durable critical event (once per interval, only when a counter moved), not just to the log.
        if (have_counters && loss_sink_) {
            const uint64_t now_s = GetTickCount64() / 1000;
            FILETIME lft; GetSystemTimePreciseAsFileTime(&lft);
            const uint64_t lticks = ((uint64_t)lft.dwHighDateTime << 32) | lft.dwLowDateTime;
            const uint64_t ts_ns = (lticks - 116444736000000000ULL) * 100ULL;
            const std::string line = loss_.tick(now_s, ts_ns, events_lost, rt_buffers_lost, queue_dropped_.load());
            if (!line.empty()) {
                std::cerr << "[GhostIT ETW] telemetry loss reported to the platform: " << line.substr(line.find("\"cmdline\":")) << "\n";
                loss_sink_(line);
            }
        }

        if (status == ERROR_WMI_INSTANCE_NOT_FOUND ||
            status == ERROR_BAD_LENGTH)
        {
            std::cerr << "[GhostIT ETW] ALERT: session killed externally — "
                      << "possible attacker tampering. Restarting…\n";
            {
                std::lock_guard<std::mutex> lk(session_mutex_);
                close_session();
                // The old ProcessTrace() returns once its session is closed; join it BEFORE open_session()
                // overwrites consumer_handle_.
                if (processing_thread_.joinable())
                    processing_thread_.join();
                session_name_ = generate_session_name();
                loss_.note_session_restart();   // the new session's counters start from zero
                std::cout << "[GhostIT ETW] New session: " << session_name_ << "\n";
                if (open_session() && enable_providers()) {
                    processing_thread_ = std::thread(
                        &EtwProvider::processing_loop, this);
                    std::cout << "[GhostIT ETW] Session restarted.\n";
                } else {
                    std::cerr << "[GhostIT ETW] Restart failed.\n";
                }
            }
        }
    }
    std::cout << "[GhostIT ETW] Watchdog thread exiting.\n";
}
