#include "audit_cmdline.h"
#include "audit_cmdline_parse.h"
#include <windows.h>
#include <winevt.h>
#include <chrono>
#include <iostream>
#include <vector>

static ghost_audit::CmdlineCache& cache() { static ghost_audit::CmdlineCache c(60, 8192); return c; }
static uint64_t now_s() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

bool AuditCmdline::start() {
    if (sub_) return true;
    EVT_HANDLE h = EvtSubscribe(nullptr, nullptr, L"Security", L"*[System[(EventID=4688)]]", nullptr, this,
                                reinterpret_cast<EVT_SUBSCRIBE_CALLBACK>(&AuditCmdline::on_event), EvtSubscribeToFutureEvents);
    if (!h) {
        std::cerr << "[GhostIT audit] cannot subscribe to the Security log (error " << GetLastError() << "); command lines come from ETW only\n";
        return false;
    }
    sub_ = h;
    active_ = true;
    std::cout << "[GhostIT audit] subscribed to Security event 4688 (command lines for short-lived programs)\n";
    return true;
}

void AuditCmdline::stop() {
    active_ = false;
    if (sub_) { EvtClose(static_cast<EVT_HANDLE>(sub_)); sub_ = nullptr; }
}

bool AuditCmdline::lookup(uint32_t pid, std::string& cmdline) { return cache().get(pid, cmdline, now_s()); }

unsigned long __stdcall AuditCmdline::on_event(int action, void* ctx, void* event) {
    if (action == EvtSubscribeActionDeliver && ctx && event) static_cast<AuditCmdline*>(ctx)->handle(event);
    return 0;
}

void AuditCmdline::handle(void* event) {
    DWORD used = 0, props = 0;
    EvtRender(nullptr, static_cast<EVT_HANDLE>(event), EvtRenderEventXml, 0, nullptr, &used, &props);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > (1u << 20)) return;
    std::vector<wchar_t> buf(used / sizeof(wchar_t) + 1, 0);
    if (!EvtRender(nullptr, static_cast<EVT_HANDLE>(event), EvtRenderEventXml, used, buf.data(), &used, &props)) return;
    int n = WideCharToMultiByte(CP_UTF8, 0, buf.data(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return;
    std::string xml(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, buf.data(), -1, &xml[0], n, nullptr, nullptr);
    uint32_t pid = 0; std::string cl;
    if (ghost_audit::parse_4688(xml, pid, cl) && !cl.empty()) { cache().put(pid, cl, now_s()); ++seen_; }
}
