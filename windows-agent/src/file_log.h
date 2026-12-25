// file_log.h: a log file for the collector when it runs as a service (nobody sees its console there).
//
// Everything the agent writes to std::cout and std::cerr goes to the file instead, one line at a time with a UTC time in front, flushed
// at the end of each line (so the last lines survive a crash). When the file reaches the size limit it is renamed to <name>.1 (the older
// <name>.1 is removed): at most two files, so the log cannot fill the disk. Header only, no Windows code, so it is tested on any machine
// (tests/test_file_log.cpp).
//
// The agent prints counts and state, never event contents or keys; keep it that way when adding log lines.
#pragma once

#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <streambuf>
#include <string>

namespace ghost_log {

class FileBuf : public std::streambuf {
public:
    FileBuf(std::string path, size_t max_bytes) : path_(std::move(path)), max_bytes_(max_bytes) {}
    ~FileBuf() override { if (f_) std::fclose(f_); }

    bool open()
    {
        std::lock_guard<std::mutex> lk(m_);
        return open_locked();
    }

protected:
    int_type overflow(int_type c) override
    {
        if (c == traits_type::eof()) return traits_type::not_eof(c);
        char ch = static_cast<char>(c);
        put(&ch, 1);
        return c;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override
    {
        put(s, static_cast<size_t>(n));
        return n;
    }

private:
    bool open_locked()
    {
        std::error_code ec;
        std::filesystem::path p(path_);
        if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
        f_ = std::fopen(path_.c_str(), "ab");
        if (!f_) return false;
        std::fseek(f_, 0, SEEK_END);
        long pos = std::ftell(f_);
        size_ = pos > 0 ? static_cast<size_t>(pos) : 0;
        at_line_start_ = true;
        return true;
    }

    static std::string stamp()
    {
        using namespace std::chrono;
        const auto now = system_clock::now();
        const std::time_t t = system_clock::to_time_t(now);
        const int ms = static_cast<int>(duration_cast<milliseconds>(now.time_since_epoch()).count() % 1000);
        std::tm tmv{};
#ifdef _WIN32
        gmtime_s(&tmv, &t);
#else
        gmtime_r(&t, &tmv);
#endif
        char b[96];
        std::snprintf(b, sizeof b, "%04d-%02d-%02d %02d:%02d:%02d.%03dZ ", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour,
                      tmv.tm_min, tmv.tm_sec, ms);
        return b;
    }

    void rotate_locked()
    {
        if (f_) { std::fclose(f_); f_ = nullptr; }
        std::error_code ec;
        const std::string old = path_ + ".1";
        std::filesystem::remove(old, ec);
        std::filesystem::rename(path_, old, ec);
        open_locked();
    }

    // Each thread collects the pieces of its own line (an ostream writes "a" << 5 << "b" as three pieces) and the whole line is written
    // under the lock when its newline arrives, so lines from different threads never mix. A line that grows past 64 KB without a newline
    // is written as it is.
    struct Pending {
        const FileBuf* owner = nullptr;
        std::string text;
    };
    static Pending& pending()
    {
        thread_local Pending p;
        return p;
    }

    void put(const char* s, size_t n)
    {
        Pending& pd = pending();
        if (pd.owner && pd.owner != this && !pd.text.empty()) {   // another log object was used last by this thread: finish its text first
            const_cast<FileBuf*>(pd.owner)->write_whole(pd.text);
            pd.text.clear();
        }
        pd.owner = this;
        for (size_t i = 0; i < n; ++i) {
            pd.text.push_back(s[i]);
            if (s[i] == '\n' || pd.text.size() >= 65536) {
                write_whole(pd.text);
                pd.text.clear();
            }
        }
    }

    void write_whole(const std::string& text)
    {
        std::lock_guard<std::mutex> lk(m_);
        if (!f_ && !open_locked()) return;   // never let a logging problem stop the agent
        // Time stamp at the start of every line of the text (normally one line).
        size_t i = 0;
        while (i < text.size()) {
            if (at_line_start_) {
                if (size_ >= max_bytes_) rotate_locked();
                if (!f_) return;
                const std::string ts = stamp();
                std::fwrite(ts.data(), 1, ts.size(), f_);
                size_ += ts.size();
                at_line_start_ = false;
            }
            size_t nl = text.find('\n', i);
            const size_t end = nl == std::string::npos ? text.size() : nl + 1;
            std::fwrite(text.data() + i, 1, end - i, f_);
            size_ += end - i;
            if (nl != std::string::npos) {
                at_line_start_ = true;
                std::fflush(f_);
            }
            i = end;
        }
    }

    std::mutex m_;
    std::string path_;
    size_t max_bytes_;
    std::FILE* f_ = nullptr;
    size_t size_ = 0;
    bool at_line_start_ = true;
};

// Sends std::cout and std::cerr to `path`. Returns false (and changes nothing) when the file cannot be opened. The buffer lives for the
// rest of the process on purpose: static destruction order must not cut off the last log lines.
inline bool install(const std::string& path, size_t max_bytes = 20u * 1024 * 1024)
{
    static FileBuf* buf = nullptr;
    if (buf) return true;
    auto* b = new FileBuf(path, max_bytes);
    if (!b->open()) { delete b; return false; }
    buf = b;
    std::cout.rdbuf(buf);
    std::cerr.rdbuf(buf);
    std::cout.setf(std::ios::unitbuf);
    std::cerr.setf(std::ios::unitbuf);
    return true;
}

}  // namespace ghost_log
