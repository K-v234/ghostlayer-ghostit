// STATUS: implemented, not production-validated (not built or tested in CI; see the code review notes)
//                heartbeat every 30s, reconnect flush, V0-compatible format
// pipeline_forwarder.cpp
// GhostIT C9 — Windows Agent → Ubuntu Pipeline Forwarder
// Ghost Layer Technologies · Chennai · June 2026

#include <atomic>
#include "pipeline_forwarder.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <io.h>
#include <errno.h>

#include <iostream>
#include <sstream>
#include <filesystem>
#include <chrono>
#include <thread>
#include <ctime>
#include <cstring>

namespace fs = std::filesystem;

static std::string iso8601_now()
{
    std::time_t t = std::time(nullptr);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
    return std::string(buf);
}

static std::string make_heartbeat_json()
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t ts_ns = (ticks - 116444736000000000ULL) * 100ULL;
    std::string s = "{";
    s += "\"type\":\"heartbeat\",";
    s += "\"agent\":\"windows-c9\",";
    s += "\"ts\":";
    s += std::to_string(ts_ns);
    s += "}";
    return s;
}

// Read host/port from C:\ProgramData\GhostIT\ghost_config.ini
// Falls back to compiled-in defaults if file missing or unparseable
static std::pair<std::string,int> read_pipeline_config(
    const std::string& default_host, int default_port)
{
    std::string host = default_host;
    int         port = default_port;
    std::ifstream f("C:\\ProgramData\\GhostIT\\ghost_config.ini");
    if (!f.is_open()) return {host, port};
    std::string line;
    bool in_pipeline = false;
    while (std::getline(f, line)) {
        if (line == "[pipeline]") { in_pipeline = true; continue; }
        if (!line.empty() && line[0] == '[') { in_pipeline = false; continue; }
        if (!in_pipeline) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        if (key == "host" && !val.empty()) host = val;
        if (key == "port" && !val.empty()) {
            try { port = std::stoi(val); } catch (...) {}
        }
    }
    return {host, port};
}

static std::string read_api_key_from_config(const std::string& default_key)
{
    std::string key = default_key;
    // sidecar.key (written by scripts/windows/register_tasks.ps1, readable only by SYSTEM and Administrators) wins over the ini value;
    // the sidecar reads the same file (GHOST_SIDECAR_KEY_FILE), so both sides always agree and no secret sits in the ini.
    {
        std::ifstream kf("C:\\ProgramData\\GhostIT\\sidecar.key");
        std::string k;
        if (kf.is_open() && std::getline(kf, k)) {
            while (!k.empty() && (k.back() == '\r' || k.back() == ' ' || k.back() == '\t')) k.pop_back();
            if (!k.empty()) return k;
        }
    }
    std::ifstream f("C:\\ProgramData\\GhostIT\\ghost_config.ini");
    if (!f.is_open()) return key;
    std::string line;
    bool in_pipeline = false;
    while (std::getline(f, line)) {
        if (line == "[pipeline]") { in_pipeline = true; continue; }
        if (!line.empty() && line[0] == '[') { in_pipeline = false; continue; }
        if (!in_pipeline) continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if (k == "api_key" && !v.empty()) key = v;
    }
    return key;
}
PipelineForwarder::PipelineForwarder(const std::string& host, int port, const std::string& api_key)
    : host_([&]{ return read_pipeline_config(host, port).first; }())
    , port_([&]{ return read_pipeline_config(host, port).second; }())
    , socket_fd_(-1)
    , api_key_([&]{ return read_api_key_from_config(api_key); }())
    , connected_(false)
    , running_(false)
    , missed_hb_(0)
    , backoff_ms_(BACKOFF_BASE_MS)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);
}

PipelineForwarder::~PipelineForwarder()
{
    stop();
}

bool PipelineForwarder::start()
{
    connect_with_backoff();
    running_ = true;
    // The ack reader must run before the first flush: a flush in acknowledged mode waits for confirmations.
    ack_thread_ = std::thread(&PipelineForwarder::ack_loop, this);
    if (connected_ && has_buffered_events()) {
        flush_offline_buffer();   // also picks up a half-finished flush left by a crash
    }
    heartbeat_thread_ = std::thread(&PipelineForwarder::heartbeat_loop, this);
    std::cout << "[GhostIT C9] PipelineForwarder started → "
              << host_ << ":" << port_ << "\n";
    return true;
}

void PipelineForwarder::stop()
{
    running_ = false;
    if (heartbeat_thread_.joinable()) {
        heartbeat_thread_.join();
    }
    if (ack_thread_.joinable()) {
        ack_thread_.join();
    }
    tcp_disconnect();   // events not yet confirmed go to the offline buffer and are replayed after the next start
    std::cout << "[GhostIT C9] PipelineForwarder stopped.\n";
}

bool PipelineForwarder::send_event(const std::string& event)
{
    // Name the event here, once. Everything after this (the unconfirmed window, the offline buffer, the replay) moves this exact text.
    const std::string json_event = stamper_.stamp(event);
    switch (send_tracked(json_event)) {
        case Sent::Yes:  return true;
        case Sent::Held: return false;   // already in the offline buffer together with the other unconfirmed events
        case Sent::No:   break;
    }
    // Never reconnect here. This runs on the single ETW worker thread; a reconnect with backoff blocked it for
    // up to a minute per event while the sidecar was down (live test: 572 events parsed, 2 forwarded). The
    // heartbeat thread owns reconnecting and flushing the offline buffer; here the event only goes to disk.
    buffer_to_disk(json_event);
    return false;
}

bool PipelineForwarder::send_batch(const std::vector<std::string>& batch)
{
    bool all_ok = true;
    for (const auto& event : batch) {
        if (!send_event(event)) {
            all_ok = false;
        }
    }
    return all_ok;
}

bool PipelineForwarder::is_connected() const
{
    return connected_.load();
}

int PipelineForwarder::missed_heartbeats() const
{
    return missed_hb_.load();
}

bool PipelineForwarder::tcp_connect()
{
    tcp_disconnect();   // closes any old socket and writes events it never confirmed to the offline buffer

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "[GhostIT C9] socket() failed: " << std::to_string(WSAGetLastError()).c_str() << "\n";
        return false;
    }

    // On Windows SO_SNDTIMEO and SO_RCVTIMEO take a DWORD of MILLISECONDS, not the struct timeval of Linux. A timeval of {5, 0} was
    // read as the number 5, so every send gave up after 5 ms: any short pause of the sidecar broke the connection (error 10060 after
    // 8 to 18 ms in the live log), the whole unconfirmed window went back to disk, and the replay produced the duplicate storms.
    DWORD timeout_ms = SOCKET_TIMEOUT_MS;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout_ms, sizeof(timeout_ms));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout_ms, sizeof(timeout_ms));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(static_cast<uint16_t>(port_));

    if (inet_pton(AF_INET, host_.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "[GhostIT C9] inet_pton failed for host: " << host_ << "\n";
        closesocket(fd);
        return false;
    }

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "[GhostIT C9] connect() to "
                  << host_ << ":" << port_
                  << " failed: " << std::to_string(WSAGetLastError()).c_str() << "\n";
        closesocket(fd);
        return false;
    }

    // Until this function finishes the socket is only known here (socket_fd_ is still -1, connected_ false), so no other thread
    // can send on it.
    {
        std::string auth_line = api_key_ + "\n";
        int sent = ::send(fd, auth_line.c_str(), (int)auth_line.size(), 0);
        if (sent <= 0) {
            std::cerr << "[GhostIT C9] Failed to send API key -- connection unusable\n";
            closesocket(fd);
            return false;
        }
    }

    // Ask for acknowledged delivery. A sidecar that does not know the protocol counts #HELLO as one bad line and stays silent; after
    // ACK_HANDSHAKE_MS the connection then works exactly as before. A sidecar that closes the connection (for example a wrong key)
    // shows up here as a closed socket instead of looking connected.
    bool ack = false;
    if (::send(fd, ghost_ack::HELLO_LINE, (int)std::strlen(ghost_ack::HELLO_LINE), 0) > 0) {
        ghost_ack::LineSplitter split(256);
        std::vector<std::string> lines;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ACK_HANDSHAKE_MS);
        while (!ack && std::chrono::steady_clock::now() < deadline) {
            fd_set rs;
            FD_ZERO(&rs);
            FD_SET(static_cast<SOCKET>(fd), &rs);
            timeval wait { 0, 100000 };
            if (::select(0, &rs, nullptr, nullptr, &wait) <= 0) continue;
            char b[512];
            int n = ::recv(fd, b, sizeof(b), 0);
            if (n <= 0) {
                std::cerr << "[GhostIT C9] sidecar closed the connection during the handshake\n";
                closesocket(fd);
                return false;
            }
            split.feed(b, static_cast<size_t>(n), lines);
            for (const auto& l : lines) if (ghost_ack::is_ready(l)) ack = true;
            lines.clear();
        }
    } else {
        std::cerr << "[GhostIT C9] Failed to send hello -- connection unusable\n";
        closesocket(fd);
        return false;
    }

    {
        std::lock_guard<std::mutex> ak(ack_mutex_);
        {
            std::lock_guard<std::mutex> lk(socket_mutex_);
            socket_fd_ = fd;
        }
        window_.reset();
        rx_split_.clear();
        ack_mode_  = ack;
        connected_ = true;
    }
    missed_hb_  = 0;
    backoff_ms_ = BACKOFF_BASE_MS;

    std::cout << "[GhostIT C9] Connected to pipeline at "
              << host_ << ":" << port_
              << (ack ? " (delivery is acknowledged)\n" : " (sidecar does not acknowledge: send-and-forget)\n");
    return true;
}

// Closes the socket and returns the events the sidecar never confirmed, oldest first. Caller holds ack_mutex_.
std::vector<std::string> PipelineForwarder::teardown_locked()
{
    {
        std::lock_guard<std::mutex> lk(socket_mutex_);
        if (socket_fd_ >= 0) {
            closesocket(socket_fd_);
            socket_fd_ = -1;
        }
    }
    connected_ = false;
    std::vector<std::string> pending = window_.take_all();
    window_.reset();
    rx_split_.clear();
    ack_mode_ = false;
    return pending;
}

void PipelineForwarder::drop_connection()
{
    std::vector<std::string> pending;
    {
        std::lock_guard<std::mutex> ak(ack_mutex_);
        pending = teardown_locked();
    }
    spill(pending);
}

void PipelineForwarder::tcp_disconnect()
{
    drop_connection();
}

// Writes events to the offline buffer in one open/append, oldest first. Same size cap as buffer_to_disk.
void PipelineForwarder::spill(const std::vector<std::string>& lines)
{
    if (lines.empty()) return;
    if (offline_buffer_size_mb() >= OFFLINE_BUFFER_MAX_MB) {
        std::cerr << "[GhostIT C9] WARNING: offline buffer full (" << OFFLINE_BUFFER_MAX_MB
                  << "MB) — dropping " << lines.size() << " unconfirmed event(s).\n";
        return;
    }
    std::lock_guard<std::mutex> lk(buffer_mutex_);
    std::ofstream ofs(OFFLINE_BUFFER_PATH, std::ios::app | std::ios::out);
    if (!ofs.is_open()) {
        std::cerr << "[GhostIT C9] ERROR: cannot open offline buffer at " << OFFLINE_BUFFER_PATH
                  << " — " << lines.size() << " unconfirmed event(s) lost\n";
        return;
    }
    for (const auto& l : lines) ofs << l << "\n";
    ofs.flush();
    if (ofs.fail())
        std::cerr << "[GhostIT C9] ERROR: write to offline buffer failed at " << OFFLINE_BUFFER_PATH << "\n";
    else
        std::cerr << "[GhostIT C9] " << lines.size() << " unconfirmed event(s) kept in the offline buffer for replay.\n";
}

PipelineForwarder::Sent PipelineForwarder::send_tracked(const std::string& json_event)
{
    std::vector<std::string> pending;
    Sent result = Sent::No;
    long long send_ms = 0;
    std::string state;
    {
        // Counting a line and putting it on the wire must be one step, or the sidecar's count and ours drift apart.
        std::lock_guard<std::mutex> ak(ack_mutex_);
        if (!connected_) return Sent::No;
        if (ack_mode_ && !window_.add(json_event, ghost_ack::AckWindow::Clock::now())) {
            return Sent::No;   // window full (sidecar slow): this one goes to disk, nothing is sent twice
        }
        const auto t0 = std::chrono::steady_clock::now();
        if (tcp_send(json_event + "\n")) return Sent::Yes;
        send_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        if (ack_mode_) {
            // The connection is broken: everything not confirmed, including this event, goes to disk in order.
            state = window_state_locked();
            pending = teardown_locked();
            result = Sent::Held;
        } else {
            connected_ = false;   // as before: the event is buffered by the caller and the heartbeat thread reconnects
        }
    }
    std::cerr << "[GhostIT C9] Send failed after " << send_ms << " ms — buffering to disk. "
              << (state.empty() ? std::string("(no acknowledgements on this connection)") : state)
              << " unconfirmed_to_disk=" << pending.size() << "\n";
    spill(pending);
    return result;
}

// Reads the sidecar's #ACK lines and detects a dead or hung sidecar. Runs on its own thread; nothing here touches the ETW thread.
void PipelineForwarder::ack_loop()
{
    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(ACK_POLL_MS));
        poll_acks();
        log_delivery_stats();
    }
}

std::string PipelineForwarder::window_state_locked() const
{
    const auto now = std::chrono::steady_clock::now();
    const long long since = last_ack_at_.time_since_epoch().count() == 0
        ? -1 : std::chrono::duration_cast<std::chrono::milliseconds>(now - last_ack_at_).count();
    return "window=" + std::to_string(window_.size()) + " sent=" + std::to_string(window_.sent()) + " acked=" + std::to_string(window_.acked())
         + " oldest_ms=" + std::to_string(window_.oldest_age_ms(now)) + " since_ack_ms=" + std::to_string(since)
         + " acks_seen=" + std::to_string(acks_seen_);
}

// One status line every 10 s while events wait for confirmation or sit in the offline buffer, and one every 5 minutes otherwise, so a
// log shows how delivery behaves over time (backlog growing, acknowledgements stopping) without a line per event.
void PipelineForwarder::log_delivery_stats()
{
    const auto now = std::chrono::steady_clock::now();
    const bool first = last_stats_at_.time_since_epoch().count() == 0;
    const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - last_stats_at_).count();
    if (!first && age < 10) return;
    std::string state;
    bool busy = false;
    {
        std::lock_guard<std::mutex> ak(ack_mutex_);
        busy = connected_ && ack_mode_ && window_.size() > 0;
        state = connected_ ? (ack_mode_ ? window_state_locked() : std::string("connected, no acknowledgements")) : std::string("not connected");
    }
    std::error_code ec;
    const std::string work = std::string(OFFLINE_BUFFER_PATH) + ".flush";
    const auto main_kb = fs::exists(OFFLINE_BUFFER_PATH, ec) ? fs::file_size(OFFLINE_BUFFER_PATH, ec) / 1024 : 0;
    const auto work_kb = fs::exists(work, ec) ? fs::file_size(work, ec) / 1024 : 0;
    busy = busy || main_kb > 0 || work_kb > 0;
    if (!first && !busy && age < 300) return;
    last_stats_at_ = now;
    std::cout << "[GhostIT C9] delivery: " << state << " buffer_kb=" << main_kb << " flush_kb=" << work_kb << "\n";
}

void PipelineForwarder::poll_acks()
{
    std::vector<std::string> pending;
    {
        std::lock_guard<std::mutex> ak(ack_mutex_);
        if (!connected_ || !ack_mode_) return;
        bool dead = false;
        for (int round = 0; round < 8 && !dead; ++round) {
            char b[1024];
            int n = 0;
            {
                std::lock_guard<std::mutex> lk(socket_mutex_);
                if (socket_fd_ < 0) { dead = true; break; }
                fd_set rs;
                FD_ZERO(&rs);
                FD_SET(static_cast<SOCKET>(socket_fd_), &rs);
                timeval none { 0, 0 };
                if (::select(0, &rs, nullptr, nullptr, &none) <= 0) break;   // nothing to read right now
                n = ::recv(socket_fd_, b, sizeof(b), 0);
            }
            if (n == 0) { dead = true; std::cerr << "[GhostIT C9] sidecar closed the connection.\n"; break; }
            if (n < 0) {
                int e = WSAGetLastError();
                if (e != WSAEWOULDBLOCK && e != WSAETIMEDOUT) {
                    dead = true;
                    std::cerr << "[GhostIT C9] sidecar connection error " << e << ".\n";
                }
                break;
            }
            std::vector<std::string> lines;
            rx_split_.feed(b, static_cast<size_t>(n), lines);
            for (const auto& l : lines) {
                uint64_t k = 0;
                if (ghost_ack::parse_ack(l, k)) {
                    window_.ack(k);
                    last_ack_at_ = std::chrono::steady_clock::now();
                    ++acks_seen_;
                }
            }
        }
        if (!dead && window_.overdue(ghost_ack::AckWindow::Clock::now(), std::chrono::milliseconds(ACK_TIMEOUT_MS))) {
            dead = true;
            std::cerr << "[GhostIT C9] sidecar has not confirmed events for " << ACK_TIMEOUT_MS / 1000
                      << " s — reconnecting and replaying. " << window_state_locked() << "\n";
        }
        if (dead) {
            if (window_.size() > 0) std::cerr << "[GhostIT C9] connection closed with " << window_.size() << " unconfirmed event(s): " << window_state_locked() << "\n";
            pending = teardown_locked();
        }
    }
    spill(pending);
}

// A flush in acknowledged mode must not outrun the confirmations: wait until the window is at most half full.
bool PipelineForwarder::wait_for_window_room()
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ACK_TIMEOUT_MS);
    for (;;) {
        {
            std::lock_guard<std::mutex> ak(ack_mutex_);
            if (!connected_) return false;
            if (!ack_mode_) return true;
            if (window_.size() < window_.max_events() / 2) return true;
        }
        if (std::chrono::steady_clock::now() > deadline || !running_) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

bool PipelineForwarder::has_buffered_events() const
{
    std::error_code ec;
    const std::string work = std::string(OFFLINE_BUFFER_PATH) + ".flush";
    return (fs::exists(OFFLINE_BUFFER_PATH, ec) && fs::file_size(OFFLINE_BUFFER_PATH, ec) > 0) || fs::exists(work, ec);
}

bool PipelineForwarder::connect_with_backoff()
{
    // Guards the entire reconnect sequence as a single atomic
    // operation. Without this, send_event() (main thread) and
    // heartbeat_loop() could both call this concurrently -- confirmed
    // via live testing: 12 simultaneous ESTABLISHED connections to the
    // pipeline from a single agent process, since each thread's
    // reconnect attempt raced the other, each opening its own socket
    // via tcp_connect() before the losing thread's fd was ever tracked
    // for cleanup. This mutex was already declared (reconnect_mutex_)
    // with a comment describing this exact bug, but never actually
    // locked anywhere -- completing that fix here.
    std::lock_guard<std::mutex> reconnect_lk(reconnect_mutex_);
    if (is_connected()) return true;
    backoff_ms_ = BACKOFF_BASE_MS;   // a fresh sequence starts short; the old value grew to 60 s and never reset

    // Bounded: callers (send_event on the ETW worker, the heartbeat) must get control back so the event
    // can be buffered to disk instead of blocking while the sidecar is down.
    constexpr int MAX_CONNECT_ATTEMPTS = 3;
    int attempts = 0;
    while (running_ || !is_connected()) {
        if (tcp_connect()) return true;
        if (++attempts >= MAX_CONNECT_ATTEMPTS) break;

        std::cerr << "[GhostIT C9] Retrying in " << backoff_ms_ << "ms …\n";
        std::this_thread::sleep_for(std::chrono::milliseconds(backoff_ms_));
        backoff_ms_ = std::min(backoff_ms_ * 2, BACKOFF_MAX_MS);

        if (!running_) break;
    }
    return is_connected();
}

bool PipelineForwarder::tcp_send(const std::string& data)
{
    std::lock_guard<std::mutex> lk(socket_mutex_);
    if (socket_fd_ < 0) return false;

    size_t total_sent = 0;
    while (total_sent < data.size()) {
        int sent = ::send(
            socket_fd_,
            data.c_str() + total_sent,
            data.size()  - total_sent,
            0
        );
        if (sent <= 0) {
            std::cerr << "[GhostIT C9] tcp_send() error: " << std::to_string(WSAGetLastError()).c_str() << "\n";
            return false;
        }
        total_sent += static_cast<size_t>(sent);
    }
    return true;
}

void PipelineForwarder::heartbeat_loop()
{
    std::cout << "[GhostIT C9] Heartbeat thread started "
              << "(interval: " << HEARTBEAT_INTERVAL_SEC << "s, reconnect every " << RECONNECT_INTERVAL_SEC << "s)\n";

    while (running_) {
        // While the sidecar is away try again every few seconds (it used to be the 30 s heartbeat, so a sidecar restart cost
        // half a minute of delayed delivery); while it is up, one heartbeat per interval.
        // The interval is looked at again every second: a sidecar that dies just after a 30 s wait began must not wait out the rest.
        for (int waited = 0; running_;) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            ++waited;
            if (waited >= (is_connected() ? HEARTBEAT_INTERVAL_SEC : RECONNECT_INTERVAL_SEC)) break;
        }
        if (!running_) break;
        send_heartbeat();
    }

    std::cout << "[GhostIT C9] Heartbeat thread exiting.\n";
}

void PipelineForwarder::send_heartbeat()
{
    if (!is_connected()) {
        if (connect_with_backoff()) {
            flush_offline_buffer();
            missed_hb_ = 0;
        } else {
            int missed = ++missed_hb_;
            if (missed == 1 || missed % 12 == 0)   // about once a minute, not on every 5 s attempt
                std::cerr << "[GhostIT C9] HEARTBEAT MISSED (" << missed << "), reconnecting every "
                          << RECONNECT_INTERVAL_SEC << " s\n";
            if (missed == MAX_MISSED_HEARTBEATS) {
                std::cerr << "[GhostIT C9] ALERT: pipeline unreachable — "
                          << "events buffered offline.\n";
            }
        }
        return;
    }

    std::string hb = make_heartbeat_json() + "\n";
    if (!tcp_send(hb)) {
        drop_connection();   // closes the socket and keeps events the sidecar never confirmed
        int missed = ++missed_hb_;
        std::cerr << "[GhostIT C9] HEARTBEAT FAILED ("
                  << missed << "/" << MAX_MISSED_HEARTBEATS << ")\n";
        if (missed >= MAX_MISSED_HEARTBEATS) {
            std::cerr << "[GhostIT C9] ALERT: pipeline connection lost — "
                      << "buffering events to disk.\n";
        }
    } else {
        missed_hb_ = 0;
        std::cout << "[GhostIT C9] Heartbeat OK → " << host_ << ":" << port_ << "\n";
        // Events set aside while the sidecar was slow or the window was full wait here until the next heartbeat.
        if (has_buffered_events()) flush_offline_buffer();
    }
}

void PipelineForwarder::buffer_to_disk(const std::string& json_event)
{
    if (offline_buffer_size_mb() >= OFFLINE_BUFFER_MAX_MB) {
        std::cerr << "[GhostIT C9] WARNING: offline buffer full ("
                  << OFFLINE_BUFFER_MAX_MB << "MB) — dropping event.\n";
        return;
    }

    std::lock_guard<std::mutex> lk(buffer_mutex_);
    std::ofstream ofs(OFFLINE_BUFFER_PATH, std::ios::app | std::ios::out);
    if (!ofs.is_open()) {
        std::cerr << "[GhostIT C9] ERROR: cannot open offline buffer at "
                  << OFFLINE_BUFFER_PATH << "\n";
        return;
    }
    ofs << json_event << "\n";
    ofs.flush();
    if (ofs.fail()) {
        std::cerr << "[GhostIT C9] ERROR: write to offline buffer failed at "
                  << OFFLINE_BUFFER_PATH << "\n";
    } else {
        static std::atomic<uint64_t> buffered{0};
        const uint64_t n = ++buffered;
        if (n == 1 || n % 1000 == 0)
            std::cerr << "[GhostIT C9] Buffered " << n << " event(s) to disk so far ("
                      << OFFLINE_BUFFER_PATH << ")\n";
    }
}

// Replays the offline buffer. The file is first renamed to <buffer>.flush, so the buffer lock is only held for that rename and the
// ETW worker can keep writing new events to a fresh buffer while the replay runs (it used to block for the whole replay). Lines that
// could not be sent stay in the .flush file for the next attempt; a crash in the middle leaves it too and the next start resumes.
void PipelineForwarder::flush_offline_buffer()
{
    std::lock_guard<std::mutex> one_at_a_time(flush_mutex_);
    const std::string main_path = OFFLINE_BUFFER_PATH;
    const std::string work_path = main_path + ".flush";

    {
        std::lock_guard<std::mutex> lk(buffer_mutex_);
        std::error_code ec;
        const bool has_main = fs::exists(main_path, ec) && fs::file_size(main_path, ec) > 0;
        const bool has_work = fs::exists(work_path, ec);
        if (!has_main && !has_work) { fs::remove(main_path, ec); return; }
        if (has_main && !has_work) {
            fs::rename(main_path, work_path, ec);
        } else if (has_main && has_work) {
            std::ofstream out(work_path, std::ios::app | std::ios::binary);
            std::ifstream in(main_path, std::ios::binary);
            if (!out.is_open() || !in.is_open()) { std::cerr << "[GhostIT C9] ERROR: cannot merge the offline buffer\n"; return; }
            out << in.rdbuf();
            out.close();
            in.close();
            fs::remove(main_path, ec);
        }
        if (ec) { std::cerr << "[GhostIT C9] ERROR: cannot prepare the offline buffer for replay: " << ec.message() << "\n"; return; }
    }

    std::ifstream ifs(work_path);
    if (!ifs.is_open()) return;

    const auto flush_start = std::chrono::steady_clock::now();
    {
        std::error_code ec2;
        std::cout << "[GhostIT C9] Flushing offline buffer → pipeline… (" << fs::file_size(work_path, ec2) / 1024 << " KB)\n";
    }
    std::string stop_reason;
    std::vector<std::string> rest;   // lines the connection could not take
    std::string line;
    size_t sent_count = 0;
    bool stopped = false;
    while (std::getline(ifs, line)) {
        if (line.empty()) continue;
        if (!stopped) {
            Sent r = Sent::No;
            for (int attempt = 0; attempt < 50 && is_connected(); ++attempt) {
                if (!wait_for_window_room()) {
                    stop_reason = is_connected() ? "the delivery window did not drain (sidecar not acknowledging)" : "connection lost while waiting for window room";
                    break;
                }
                r = send_tracked(line);
                if (r != Sent::No) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
            if (r == Sent::Yes) { ++sent_count; continue; }
            if (r == Sent::Held) { ++sent_count; stopped = true; stop_reason = "send failed (see the line above)"; continue; }   // the line itself is already back in the buffer
            if (stop_reason.empty()) stop_reason = is_connected() ? "no room in the delivery window" : "not connected";
            stopped = true;
        }
        rest.push_back(line);
    }
    ifs.close();

    std::error_code ec;
    if (rest.empty()) {
        fs::remove(work_path, ec);
        std::cout << "[GhostIT C9] Offline buffer flushed: " << sent_count << " events sent in "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - flush_start).count() << " ms.\n";
    } else {
        const std::string tmp = work_path + ".tmp";
        {
            std::ofstream ofs(tmp, std::ios::trunc | std::ios::out);
            for (const auto& l : rest) ofs << l << "\n";
        }
        fs::rename(tmp, work_path, ec);   // replaces the old .flush file
        std::cerr << "[GhostIT C9] Partial flush: " << sent_count << " sent, " << rest.size() << " kept for the next attempt. reason: "
                  << stop_reason << "; took "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - flush_start).count() << " ms\n";
    }
}

size_t PipelineForwarder::offline_buffer_size_mb() const
{
    if (!fs::exists(OFFLINE_BUFFER_PATH)) return 0;
    auto sz = fs::file_size(OFFLINE_BUFFER_PATH);
    return static_cast<size_t>(sz / (1024 * 1024));
}
