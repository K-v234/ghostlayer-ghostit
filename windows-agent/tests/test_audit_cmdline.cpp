// Host test: g++ -std=c++17 -pthread -I src tests/test_audit_cmdline.cpp -o /tmp/t && /tmp/t
#include "audit_cmdline_parse.h"
#include <cstdio>
#define CHECK(c) do { if (!(c)) { std::printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)
int main() {
    using namespace ghost_audit;
    uint32_t pid = 0; std::string cl;
    const std::string ev =
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4688</EventID></System><EventData>"
        "<Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='NewProcessId'>0x1a4c</Data>"
        "<Data Name='NewProcessName'>C:\\Windows\\System32\\vssadmin.exe</Data>"
        "<Data Name='CommandLine'>vssadmin.exe delete shadows /all /quiet</Data></EventData></Event>";
    CHECK(parse_4688(ev, pid, cl) && pid == 0x1a4c && cl == "vssadmin.exe delete shadows /all /quiet");
    // XML escapes are undone, and &amp;lt; stays "&lt;"
    CHECK(parse_4688("<EventID>4688</EventID><Data Name='NewProcessId'>0x10</Data><Data Name='CommandLine'>a &quot;b&quot; &amp;lt; &lt;c&gt;</Data>", pid, cl)
          && cl == "a \"b\" &lt; <c>");
    // double-quoted attributes, an empty command line (auditing of command lines is off), an empty element
    CHECK(parse_4688("<EventID>4688</EventID><Data Name=\"NewProcessId\">0x20</Data><Data Name=\"CommandLine\"></Data>", pid, cl) && pid == 0x20 && cl.empty());
    CHECK(parse_4688("<EventID>4688</EventID><Data Name='NewProcessId'>0x21</Data><Data Name='CommandLine'/>", pid, cl) && pid == 0x21 && cl.empty());
    CHECK(parse_4688("<EventID>4688</EventID><Data Name='NewProcessId'>0x22</Data>", pid, cl) && pid == 0x22 && cl.empty());
    // not a 4688 event, no process id, a zero or garbage id
    CHECK(!parse_4688("<EventID>4624</EventID><Data Name='NewProcessId'>0x10</Data>", pid, cl));
    CHECK(!parse_4688("<EventID>4688</EventID><Data Name='CommandLine'>x</Data>", pid, cl));
    CHECK(!parse_4688("<EventID>4688</EventID><Data Name='NewProcessId'>0x0</Data>", pid, cl));
    CHECK(!parse_4688("<EventID>4688</EventID><Data Name='NewProcessId'>zz</Data>", pid, cl));
    // cache: found, expires (process ids get reused), empty command lines are not "found", bounded
    CmdlineCache c(60, 4);
    std::string out;
    c.put(7, "a.exe -x", 100);
    CHECK(c.get(7, out, 120) && out == "a.exe -x");
    CHECK(!c.get(7, out, 161));                       // older than 60 s
    c.put(8, "", 100);
    CHECK(!c.get(8, out, 100));
    for (uint32_t i = 100; i < 110; ++i) c.put(i, "x y", 200);
    int found = 0; for (uint32_t i = 100; i < 110; ++i) found += c.get(i, out, 200) ? 1 : 0;
    CHECK(found >= 1 && found <= 4);
    c.put(9, "new.exe /q", 300);
    CHECK(c.get(9, out, 300) && out == "new.exe /q");  // the newest entry for a reused id wins
    std::printf("ok\n");
    return 0;
}
