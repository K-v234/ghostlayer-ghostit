#include "event_serializer.h"
#include "account_cache.h"
#include "start_cache.h"
#include "net_fields.h"
#include <nlohmann/json.hpp>
#include <cstring>
#include <windows.h>

using json = nlohmann::json;

static std::string get_machine_hostname() {
    static std::string cached;
    if (!cached.empty()) return cached;
    char buf[256] = {0};
    DWORD size = sizeof(buf);
    if (GetComputerNameA(buf, &size)) {
        cached = std::string(buf, size);
    } else {
        cached = "unknown-host";
    }
    return cached;
}

// Convert dst_ip uint32 to dotted-decimal string
static std::string ip_to_str(uint32_t ip) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
        (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
        (ip >>  8) & 0xFF,  ip        & 0xFF);
    return std::string(buf);
}

// Map event_type byte to human-readable string
static const char* event_type_str(uint8_t t) {
    switch (t) {
    case GHOST_EVT_PROCESS_CREATE:  return "process_exec";
    case GHOST_EVT_PROCESS_EXIT:    return "process_exit";
    case GHOST_EVT_FILE_OPEN:       return "file_open";
    case GHOST_EVT_FILE_WRITE:      return "file_write";
    case GHOST_EVT_FILE_DELETE:     return "file_delete";
    case GHOST_EVT_FILE_RENAME:      return "file_rename";
    case GHOST_EVT_NET_CONNECT:     return "net_connect";
    case GHOST_EVT_NET_LISTEN:      return "net_listen";
    case GHOST_EVT_THREAD_CREATE:   return "thread_create";
    case GHOST_EVT_THREAD_INJECT:   return "thread_inject";
    case GHOST_EVT_MODULE_LOAD:     return "module_load";
    case GHOST_EVT_MEMORY_EXEC:     return "memory_exec";
    case GHOST_EVT_CANARY_HIT:      return "canary_hit";
    case GHOST_EVT_LAYER_DIVERGE:   return "layer_diverge";
    case GHOST_EVT_TOKEN_ELEVATE:   return "token_elevate";
    case GHOST_EVT_SERVICE_INSTALL: return "service_install";
    case GHOST_EVT_SCHEDULED_TASK:  return "scheduled_task";
    default:                        return "unknown";
    }
}

static const char* priority_str(uint8_t p) {
    switch (p) {
    case GHOST_PRI_CRITICAL: return "critical";
    case GHOST_PRI_HIGH:     return "high";
    case GHOST_PRI_MEDIUM:   return "medium";
    default:                 return "low";
    }
}

std::string serialize_event(const ghost_event_t& evt) {
    json j;
    j["ts"]         = evt.timestamp_ns;
    j["pid"]        = evt.pid;
    j["ppid"]       = evt.ppid;
    j["tid"]        = evt.tid;
    j["uid"]        = evt.uid;
    if (evt.uid != 0) {
        AccountInfo acct;   // filled when the event was collected; never looked up here
        if (global_account_cache().peek(evt.pid, acct)) j["user"] = acct.name;
    }
    // Process start time (WI-ID-03): cached answers only, never looked up here. A start later than the event, or a parent that started after
    // its child, is not sent (the field stays absent = unknown). The sender mapper reads these two keys; 0/absent means missing.
    {
        StartInfo own, par;
        if (evt.pid > 4 && global_start_cache().peek(evt.pid, own) && start_plausible_for_event(own.start_ns, evt.timestamp_ns)) {
            j["start_time_ns"] = own.start_ns;
            if (evt.ppid > 4 && evt.ppid != evt.pid && global_start_cache().peek(evt.ppid, par) && parent_start_plausible(par.start_ns, own.start_ns))
                j["parent_start_time_ns"] = par.start_ns;
        }
    }
    j["type"]       = event_type_str(evt.event_type);
    j["priority"]   = priority_str(evt.priority);
    j["integrity"]  = evt.integrity;
    j["layer"]      = evt.layer;
    j["comm"]       = std::string(evt.comm, strnlen(evt.comm, sizeof(evt.comm)));
    // nlohmann auto-escapes backslashes in std::string
    std::string path_str(evt.path, strnlen(evt.path, sizeof(evt.path)));
    j["path"]       = path_str;
    // LC-05: for a process start whose command-line arguments were read (reserved[1]==1), path holds the arguments. The platform maps the
    // "cmdline" field to the stored args; the old pipeline copied path into args, the new sender/gateway path does not.
    if (evt.event_type == GHOST_EVT_PROCESS_CREATE && evt.reserved[1] == 1 && !path_str.empty()) j["cmdline"] = path_str;
    j["agent"]      = "windows-c9";
    j["machine_id"]  = get_machine_hostname();
    if (evt.event_type == GHOST_EVT_FILE_RENAME && evt.reserved[12] == 1) {
        float ent; std::memcpy(&ent, &evt.reserved[8], sizeof(ent));   // set by EtwProvider (bits per byte, first 4 KB)
        j["entropy"] = ent;
    }
    if (evt.dst_ip != 0)   j["daddr"]    = ip_to_str(evt.dst_ip);
    else if (evt.event_type == GHOST_EVT_NET_CONNECT) {
        // The collector stores the destination as text in path (it can be IPv6). Send it as daddr too, so the platform can group
        // by destination; path is left as it was.
        const std::string d = ghost_net::dest_text(path_str);
        if (!d.empty()) j["daddr"] = d;
    }
    if (evt.dst_port != 0) j["dport"]    = evt.dst_port;
    if (evt.src_port != 0) j["sport"]    = evt.src_port;
    // replace invalid UTF-8 (e.g. a path cut mid-character at the 55-byte limit) instead of throwing
    return j.dump(-1, ' ', false, json::error_handler_t::replace);
}
