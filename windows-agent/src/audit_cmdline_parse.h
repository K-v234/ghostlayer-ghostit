// Windows Security event 4688 ("a new process has been created") carries the full command line, written by the kernel at creation time,
// so it cannot be missed by a program that exits in a few milliseconds (reading the process's memory afterwards can). LC-05.
// This header has no Windows code: the parser and the cache are tested on the host (tests/test_audit_cmdline.cpp).
#pragma once
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ghost_audit {

// The text of <Data Name='name'>...</Data> in an event's XML; false if the field is absent. Handles both quote styles and an empty element.
inline bool data_value(const std::string& xml, const char* name, std::string& out) {
    const std::string n(name);
    size_t at = xml.find("Name='" + n + "'");
    if (at == std::string::npos) at = xml.find("Name=\"" + n + "\"");
    if (at == std::string::npos) return false;
    size_t gt = xml.find('>', at);
    if (gt == std::string::npos) return false;
    out.clear();
    if (gt > 0 && xml[gt - 1] == '/') return true;                  // <Data Name='CommandLine'/>
    size_t end = xml.find("</Data>", gt + 1);
    if (end == std::string::npos) return false;
    std::string raw = xml.substr(gt + 1, end - gt - 1);
    static const struct { const char* from; const char* to; } ent[] = {
        {"&quot;", "\""}, {"&apos;", "'"}, {"&lt;", "<"}, {"&gt;", ">"}, {"&amp;", "&"}};   // &amp; last, so "&amp;lt;" stays "&lt;"
    for (const auto& e : ent) {
        size_t p = 0; const std::string f(e.from);
        while ((p = raw.find(f, p)) != std::string::npos) { raw.replace(p, f.size(), e.to); p += 1; }
    }
    out = raw;
    return true;
}

// NewProcessId (hex, "0x1a4") and CommandLine of a 4688 event. False when this is not such an event or the id is missing.
inline bool parse_4688(const std::string& xml, uint32_t& pid, std::string& cmdline) {
    if (xml.find("4688</EventID>") == std::string::npos) return false;
    std::string id;
    if (!data_value(xml, "NewProcessId", id) || id.empty()) return false;
    char* end = nullptr;
    const unsigned long v = std::strtoul(id.c_str(), &end, 0);
    if (end == id.c_str() || v == 0) return false;
    pid = static_cast<uint32_t>(v);
    if (!data_value(xml, "CommandLine", cmdline)) cmdline.clear();
    return true;
}

// pid -> command line of recent process creations. Process ids are reused, so an entry expires after ttl seconds; the cache is bounded.
class CmdlineCache {
public:
    explicit CmdlineCache(uint64_t ttl_s = 60, size_t max_entries = 8192) : ttl_(ttl_s), max_(max_entries) {}
    void put(uint32_t pid, const std::string& cmdline, uint64_t now_s) {
        std::lock_guard<std::mutex> lk(m_);
        if (m_map.size() >= max_) prune(now_s);
        if (m_map.size() >= max_) m_map.clear();
        m_map[pid] = {cmdline, now_s};
    }
    bool get(uint32_t pid, std::string& out, uint64_t now_s) {
        std::lock_guard<std::mutex> lk(m_);
        auto it = m_map.find(pid);
        if (it == m_map.end()) return false;
        if (now_s > it->second.second + ttl_) { m_map.erase(it); return false; }
        out = it->second.first;
        return !out.empty();
    }
private:
    void prune(uint64_t now_s) {
        for (auto it = m_map.begin(); it != m_map.end();) it = (now_s > it->second.second + ttl_) ? m_map.erase(it) : std::next(it);
    }
    std::mutex m_;
    std::unordered_map<uint32_t, std::pair<std::string, uint64_t>> m_map;
    uint64_t ttl_;
    size_t max_;
};

}  // namespace ghost_audit
