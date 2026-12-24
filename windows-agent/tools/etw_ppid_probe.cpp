// etw_ppid_probe.cpp: WIN-04 diagnostic. Not part of the agent. Prints, for every ProcessStart event of Microsoft-Windows-Kernel-Process
// whose image name contains the filter text, the three places a parent process id could come from:
//   header = EventHeader.ProcessId (the process that GENERATED the event; for ProcessStart this may be the creator),
//   byname = payload "ProcessID" and "ParentProcessID" read through TDH by name (what etw_provider.cpp does today),
//   raw    = the same two fields read straight from UserData at their documented offsets (ProcessID at 0, ParentProcessID at 12).
// Run elevated for 20 seconds (or the number of seconds in argv[2]) and start a process from a shell whose PID you know:
//   .\etw_ppid_probe.exe cmd.exe 20      then, in another window:   $p = Start-Process cmd.exe -ArgumentList '/c exit' -PassThru; "child=$($p.Id) parent=$PID"
// It reads nothing from disk, writes nothing, and removes its trace session when it ends.
// Build (Linux, mingw-w64):  x86_64-w64-mingw32-g++ -O2 -static -o etw_ppid_probe.exe etw_ppid_probe.cpp -ltdh -ladvapi32
#define INITGUID
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

static const GUID KERNEL_PROCESS = {0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}};
static const wchar_t* SESSION = L"GhostPpidProbe";
static std::wstring g_filter;

static ULONG prop_ulong(PEVENT_RECORD r, const wchar_t* name, bool* ok)
{
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = reinterpret_cast<ULONGLONG>(name);
    d.ArrayIndex = 0;
    ULONG v = 0;
    ULONG st = TdhGetProperty(r, 0, nullptr, 1, &d, sizeof(v), reinterpret_cast<PBYTE>(&v));
    *ok = (st == ERROR_SUCCESS);
    return v;
}

static std::wstring prop_str(PEVENT_RECORD r, const wchar_t* name)
{
    PROPERTY_DATA_DESCRIPTOR d{};
    d.PropertyName = reinterpret_cast<ULONGLONG>(name);
    d.ArrayIndex = 0;
    ULONG size = 0;
    if (TdhGetPropertySize(r, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || size == 0 || size > 4096) return L"";
    std::vector<BYTE> buf(size + 2, 0);
    if (TdhGetProperty(r, 0, nullptr, 1, &d, size, buf.data()) != ERROR_SUCCESS) return L"";
    return std::wstring(reinterpret_cast<wchar_t*>(buf.data()));
}

static void WINAPI on_event(PEVENT_RECORD r)
{
    if (!IsEqualGUID(r->EventHeader.ProviderId, KERNEL_PROCESS)) return;
    if (r->EventHeader.EventDescriptor.Id != 1) return;   // ProcessStart
    std::wstring img = prop_str(r, L"ImageName");
    if (!g_filter.empty() && img.find(g_filter) == std::wstring::npos) return;
    bool ok1 = false, ok2 = false;
    ULONG n_pid = prop_ulong(r, L"ProcessID", &ok1);
    ULONG n_ppid = prop_ulong(r, L"ParentProcessID", &ok2);
    ULONG raw_pid = 0, raw_ppid = 0;
    bool raw_ok = r->UserDataLength >= 16;
    if (raw_ok) {
        memcpy(&raw_pid, static_cast<BYTE*>(r->UserData) + 0, 4);
        memcpy(&raw_ppid, static_cast<BYTE*>(r->UserData) + 12, 4);
    }
    printf("header.pid=%lu header.tid=%lu | byname ProcessID=%lu%s ParentProcessID=%lu%s | raw ProcessID=%lu ParentProcessID=%lu%s | image=%ls\n",
           (unsigned long)r->EventHeader.ProcessId, (unsigned long)r->EventHeader.ThreadId,
           (unsigned long)n_pid, ok1 ? "" : "(read failed)", (unsigned long)n_ppid, ok2 ? "" : "(read failed)",
           (unsigned long)raw_pid, (unsigned long)raw_ppid, raw_ok ? "" : "(too short)", img.c_str());
    fflush(stdout);
}

int wmain(int argc, wchar_t** argv)
{
    g_filter = argc > 1 ? argv[1] : L"";
    int seconds = argc > 2 ? _wtoi(argv[2]) : 20;
    if (seconds < 1 || seconds > 300) seconds = 20;

    size_t sz = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(SESSION) + 1) * sizeof(wchar_t);
    std::vector<BYTE> buf(sz, 0);
    auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data());
    p->Wnode.BufferSize = static_cast<ULONG>(sz);
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    TRACEHANDLE session = 0;
    ULONG st = StartTraceW(&session, SESSION, p);
    if (st == ERROR_ALREADY_EXISTS) {   // a leftover from an earlier run: stop it and start again
        ControlTraceW(0, SESSION, p, EVENT_TRACE_CONTROL_STOP);
        std::fill(buf.begin(), buf.end(), 0);
        p->Wnode.BufferSize = static_cast<ULONG>(sz);
        p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p->Wnode.ClientContext = 1;
        p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        st = StartTraceW(&session, SESSION, p);
    }
    if (st != ERROR_SUCCESS) { fprintf(stderr, "StartTrace failed: %lu (run elevated)\n", (unsigned long)st); return 2; }

    st = EnableTraceEx2(session, &KERNEL_PROCESS, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x10, 0, 0, nullptr);
    if (st != ERROR_SUCCESS) { fprintf(stderr, "EnableTrace failed: %lu\n", (unsigned long)st); ControlTraceW(session, SESSION, p, EVENT_TRACE_CONTROL_STOP); return 2; }

    EVENT_TRACE_LOGFILEW lf{};
    lf.LoggerName = const_cast<LPWSTR>(SESSION);
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = on_event;
    TRACEHANDLE consumer = OpenTraceW(&lf);
    if (consumer == INVALID_PROCESSTRACE_HANDLE) { fprintf(stderr, "OpenTrace failed: %lu\n", GetLastError()); ControlTraceW(session, SESSION, p, EVENT_TRACE_CONTROL_STOP); return 2; }

    printf("listening for %d s, filter=\"%ls\"; start a process now\n", seconds, g_filter.c_str());
    fflush(stdout);
    // ProcessTrace blocks until the session is stopped: a timer thread stops it.
    HANDLE t = CreateThread(nullptr, 0, [](LPVOID a) -> DWORD {
        Sleep(static_cast<DWORD>(reinterpret_cast<uintptr_t>(a)) * 1000);
        size_t sz2 = sizeof(EVENT_TRACE_PROPERTIES) + 1024;
        std::vector<BYTE> b(sz2, 0);
        auto* q = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(b.data());
        q->Wnode.BufferSize = static_cast<ULONG>(sz2);
        ControlTraceW(0, SESSION, q, EVENT_TRACE_CONTROL_STOP);
        return 0;
    }, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(seconds)), 0, nullptr);
    ProcessTrace(&consumer, 1, nullptr, nullptr);
    CloseTrace(consumer);
    if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
    printf("done\n");
    return 0;
}
