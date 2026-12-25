// Host test for file_log.h: lines get a time stamp, a long line stays one line, rotation keeps two files and no line is split or lost.
// Build: g++ -std=c++17 -I windows-agent/src windows-agent/tests/test_file_log.cpp -o /tmp/tfl && /tmp/tfl
#include "file_log.h"

#include <cassert>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

static std::string slurp(const std::string& p)
{
    std::ifstream f(p, std::ios::binary);
    std::stringstream s;
    s << f.rdbuf();
    return s.str();
}

int main()
{
    const std::string dir = (std::filesystem::temp_directory_path() / "ghost_file_log_test").string();
    std::filesystem::remove_all(dir);
    const std::string path = dir + "/sub/collector.log";

    // 1. A small limit so the test rotates. Parent folders are created.
    ghost_log::FileBuf buf(path, 2000);
    assert(buf.open());
    std::ostream out(&buf);
    out << "first line\n";
    out << "part one, " << "part two\n";
    {
        const std::string t = slurp(path);
        assert(t.find("first line\n") != std::string::npos);
        // every line starts with "YYYY-MM-DD HH:MM:SS.mmmZ "
        std::istringstream in(t);
        std::string l;
        int n = 0;
        while (std::getline(in, l)) {
            assert(l.size() > 25 && l[4] == '-' && l[10] == ' ' && l[13] == ':' && l[19] == '.' && l[23] == 'Z' && l[24] == ' ');
            ++n;
        }
        assert(n == 2);
        assert(t.find("part one, part two\n") != std::string::npos);   // pieces written separately stay on one line
    }

    // 2. Four threads write 600 lines each: nothing is split, and with a 2000-byte limit the file rotates many times.
    std::vector<std::thread> th;
    for (int t = 0; t < 4; ++t)
        th.emplace_back([&, t] {
            for (int i = 0; i < 600; ++i) out << "thread " << t << " line " << i << " end\n";
        });
    for (auto& x : th) x.join();

    // At most two files exist, neither is much larger than the limit, and every line in them is whole.
    assert(std::filesystem::exists(path));
    assert(std::filesystem::exists(path + ".1"));
    assert(!std::filesystem::exists(path + ".2"));
    for (const std::string& p : {path, path + ".1"}) {
        const std::string t = slurp(p);
        assert(t.size() < 2000 + 200);
        std::istringstream in(t);
        std::string l;
        while (std::getline(in, l)) {
            assert(l.size() > 25 && l[24] == ' ');
            const std::string body = l.substr(25);
            assert(body.rfind("thread ", 0) == 0 || body == "first line" || body == "part one, part two");
            assert((body.size() >= 3 && body.compare(body.size() - 3, 3, "end") == 0) || body == "first line" || body == "part one, part two");
        }
    }

    // 3. An unwritable place does not throw and install() reports false without touching std::cout.
    auto* before = std::cout.rdbuf();
    assert(!ghost_log::install(std::string(dir + "/sub/collector.log/not_a_dir/x.log")));
    assert(std::cout.rdbuf() == before);

    std::filesystem::remove_all(dir);
    std::cout << "file_log: all checks passed\n";
    return 0;
}
