// Subscribes to Security event 4688 and keeps the command line of each new process for a short time (LC-05).
// Nothing arrives until Windows process-creation auditing and "include command line" are switched on; until then it is simply silent.
#pragma once
#include <atomic>
#include <cstdint>
#include <string>

class AuditCmdline {
public:
    ~AuditCmdline() { stop(); }
    bool start();                                   // false if the Security log cannot be subscribed to (not running as SYSTEM / no access)
    void stop();
    bool active() const { return active_.load(); }  // subscribed
    bool lookup(uint32_t pid, std::string& cmdline);   // full command line of the process just created, if 4688 reported it
    uint64_t events_seen() const { return seen_.load(); }
private:
    static unsigned long __stdcall on_event(int action, void* ctx, void* event);
    void handle(void* event);
    void* sub_ = nullptr;
    std::atomic<bool> active_{false};
    std::atomic<uint64_t> seen_{0};
};
