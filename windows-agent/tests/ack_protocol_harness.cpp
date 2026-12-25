// Cross-language protocol test: the collector's real protocol code (src/ack_window.h) against the real Rust sidecar connection
// handler, with the sidecar killed (SIGKILL) in the middle of a stream. Not part of the Windows build; run on Linux:
//   (cd agent/winsidecar && cargo build --examples)
//   g++ -std=c++17 -O1 -I windows-agent/src windows-agent/tests/ack_protocol_harness.cpp -o /tmp/ackh
//   /tmp/ackh agent/winsidecar/target/debug/examples/ack_server agent/winsidecar/target/debug/examples/ack_dump [rounds]
// It follows the same steps as PipelineForwarder: key line, #HELLO, wait for #READY, count every event line in an AckWindow, apply
// #ACK lines, and when the connection dies take the unconfirmed lines out and replay them on a new connection.
#include "ack_window.h"
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace ghost_ack;
static int failures = 0;
#define CHECK(c, ...) do { if (!(c)) { std::printf("FAIL line %d: %s  ", __LINE__, #c); std::printf(__VA_ARGS__); std::printf("\n"); ++failures; } } while (0)

static pid_t start_server(const char* bin, int port, const std::string& dir)
{
    pid_t p = fork();
    if (p == 0) {
        std::string ps = std::to_string(port);
        int dn = open("/dev/null", O_WRONLY);
        dup2(dn, 1);
        execl(bin, bin, ps.c_str(), dir.c_str(), (char*)nullptr);
        _exit(127);
    }
    return p;
}

static int connect_retry(int port, int ms)
{
    for (int waited = 0; waited < ms; waited += 20) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET; a.sin_port = htons(port); inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(fd, (sockaddr*)&a, sizeof a) == 0) return fd;
        close(fd);
        usleep(20000);
    }
    return -1;
}

// Key line (empty, like a default config), #HELLO, wait up to 1 s for #READY. Returns the fd, or -1.
static int open_session(int port, bool& ack)
{
    int fd = connect_retry(port, 5000);
    if (fd < 0) return -1;
    send(fd, "\n", 1, MSG_NOSIGNAL);
    send(fd, HELLO_LINE, strlen(HELLO_LINE), MSG_NOSIGNAL);
    LineSplitter sp; std::vector<std::string> lines; ack = false;
    for (int i = 0; i < 20 && !ack; ++i) {
        fd_set rs; FD_ZERO(&rs); FD_SET(fd, &rs); timeval tv{0, 50000};
        if (select(fd + 1, &rs, nullptr, nullptr, &tv) <= 0) continue;
        char b[256]; ssize_t n = recv(fd, b, sizeof b, 0);
        if (n <= 0) { close(fd); return -1; }
        sp.feed(b, (size_t)n, lines);
        for (auto& l : lines) if (is_ready(l)) ack = true;
        lines.clear();
    }
    return fd;
}

// Applies whatever acknowledgements are waiting. Returns false when the peer is gone.
static bool drain_acks(int fd, LineSplitter& sp, AckWindow& w, int wait_us)
{
    for (;;) {
        fd_set rs; FD_ZERO(&rs); FD_SET(fd, &rs); timeval tv{0, wait_us};
        if (select(fd + 1, &rs, nullptr, nullptr, &tv) <= 0) return true;
        char b[1024]; ssize_t n = recv(fd, b, sizeof b, 0);
        if (n == 0) return false;
        if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK;
        std::vector<std::string> lines; sp.feed(b, (size_t)n, lines);
        for (auto& l : lines) { uint64_t k; if (parse_ack(l, k)) w.ack(k); }
        wait_us = 0;
    }
}

static std::string evl(unsigned pid)
{
    return "{\"ts\":1790000000000000000,\"type\":\"process_exit\",\"pid\":" + std::to_string(pid) + "}";
}

static std::string dump(const char* bin, const std::string& dir, unsigned n)
{
    std::string cmd = std::string(bin) + " " + dir + " " + std::to_string(n) + " 2>/dev/null";
    std::string out; FILE* f = popen(cmd.c_str(), "r");
    char b[512]; while (f && fgets(b, sizeof b, f)) out += b;
    if (f) pclose(f);
    return out;
}

int main(int argc, char** argv)
{
    if (argc < 3) { std::printf("usage: %s <ack_server> <ack_dump> [rounds]\n", argv[0]); return 2; }
    const char* server = argv[1]; const char* dumpbin = argv[2];
    const int rounds = argc > 3 ? atoi(argv[3]) : 12;
    const unsigned N = 3000;
    signal(SIGPIPE, SIG_IGN);

    for (int round = 0; round < rounds; ++round) {
        char tmpl[] = "/tmp/ackh.XXXXXX"; std::string dir = mkdtemp(tmpl);
        const int port = 19100 + round;
        pid_t srv = start_server(server, port, dir);

        bool ack = false;
        int fd = open_session(port, ack);
        CHECK(fd >= 0 && ack, "round %d: no acknowledged session", round);
        if (fd < 0) { kill(srv, SIGKILL); waitpid(srv, nullptr, 0); continue; }

        AckWindow w; LineSplitter sp;
        const unsigned kill_at = 200 + (unsigned)((round * 331) % 2400);   // a different moment every round
        unsigned next = 1; bool alive = true; bool killed = false;
        for (; next <= N; ++next) {
            if (next == kill_at) { kill(srv, SIGKILL); waitpid(srv, nullptr, 0); killed = true; }
            std::string line = evl(next);
            w.add(line, AckWindow::Clock::now());
            std::string wire = line + "\n";
            if (send(fd, wire.data(), wire.size(), MSG_NOSIGNAL) != (ssize_t)wire.size()) { alive = false; ++next; break; }
            if ((next & 15) == 0) { usleep(2000); drain_acks(fd, sp, w, 0); }
        }
        (void)alive;
        // What the sidecar had confirmed before it died (data already in our receive buffer is still readable).
        for (int i = 0; i < 20 && drain_acks(fd, sp, w, 10000); ++i) {}
        close(fd);
        if (!killed) { kill(srv, SIGKILL); waitpid(srv, nullptr, 0); }
        const uint64_t acked = w.acked();
        std::vector<std::string> pending = w.take_all();   // sent but never confirmed

        // The property: nothing the sidecar confirmed is missing from its outbox, although it was killed at once.
        if (acked > 0) {
            std::string d = dump(dumpbin, dir, (unsigned)acked);
            CHECK(d.find("missing=[]") != std::string::npos, "round %d: acked %llu but the outbox is missing some: %s", round, (unsigned long long)acked, d.c_str());
        }

        // New sidecar (same outbox), new connection: replay what was unconfirmed, then the events never sent.
        srv = start_server(server, port, dir);
        fd = open_session(port, ack);
        CHECK(fd >= 0 && ack, "round %d: no session after restart", round);
        if (fd >= 0) {
            AckWindow w2; LineSplitter sp2;
            for (auto& l : pending) { w2.add(l, AckWindow::Clock::now()); std::string wire = l + "\n"; send(fd, wire.data(), wire.size(), MSG_NOSIGNAL); }
            for (unsigned p = next; p <= N; ++p) { std::string l = evl(p); w2.add(l, AckWindow::Clock::now()); std::string wire = l + "\n"; send(fd, wire.data(), wire.size(), MSG_NOSIGNAL); }
            for (int i = 0; i < 400 && w2.size() > 0; ++i) drain_acks(fd, sp2, w2, 25000);
            CHECK(w2.size() == 0, "round %d: %zu events never confirmed after the replay", round, w2.size());
            close(fd);
        }
        kill(srv, SIGKILL); waitpid(srv, nullptr, 0);
        std::string d = dump(dumpbin, dir, N);
        char want[64]; std::snprintf(want, sizeof want, "distinct=%u ", N);
        CHECK(d.find(want) != std::string::npos && d.find("missing=[]") != std::string::npos, "round %d: lost events: %s", round, d.c_str());
        unsigned total = 0; if (auto p = d.find("total=")) total = (unsigned)atoi(d.c_str() + p + 6);
        CHECK(total >= N && total - N <= pending.size(), "round %d: %u stored for %u events with %zu replayed", round, total, N, pending.size());
        std::printf("round %2d: killed at event %4u, confirmed before the kill %4llu, replayed %4zu, stored %u (duplicates %u)\n",
                    round, kill_at, (unsigned long long)acked, pending.size(), total, total - N);
        std::string rm = "rm -rf " + dir; (void)!system(rm.c_str());
    }
    if (failures == 0) std::printf("ok\n");
    return failures == 0 ? 0 : 1;
}
