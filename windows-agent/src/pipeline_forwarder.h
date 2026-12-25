#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
// STATUS: implemented, not production-validated (not built or tested in CI; see the code review notes)
// pipeline_forwarder.h
// GhostIT C9 — Windows Agent → Ubuntu Pipeline Forwarder
// Target: ghostit-winsidecar on loopback 127.0.0.1:9100 (it delivers over mTLS gRPC)
// Ghost Layer Technologies · Chennai · June 2026

#pragma once

#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <fstream>
#include <functional>
#include "ack_window.h"
#include "source_stamp.h"

// Config file: C:\ProgramData\GhostIT\ghost_config.ini
// [pipeline]
// host=127.0.0.1
// port=9100
static constexpr const char* PIPELINE_HOST         = "127.0.0.1";
static constexpr int         PIPELINE_PORT          = 9100;
static constexpr int         HEARTBEAT_INTERVAL_SEC = 30;
static constexpr int         MAX_MISSED_HEARTBEATS  = 3;
static constexpr int         BACKOFF_BASE_MS        = 500;
static constexpr int         BACKOFF_MAX_MS         = 60000;
static constexpr size_t      OFFLINE_BUFFER_MAX_MB  = 512;
// Acknowledged delivery (WIN-07): see ack_window.h for the protocol.
static constexpr int         RECONNECT_INTERVAL_SEC = 5;       // while disconnected, try again this often (was the 30 s heartbeat)
static constexpr int         ACK_HANDSHAKE_MS       = 1000;    // wait this long for #READY, then treat the sidecar as an old one
static constexpr unsigned long SOCKET_TIMEOUT_MS = 5000;   // a send or receive that makes no progress for this long fails (milliseconds, a DWORD on Windows)
static constexpr int         ACK_POLL_MS            = 50;
static constexpr int         ACK_TIMEOUT_MS         = 15000;   // an event unacknowledged this long means a hung sidecar: reconnect and replay
static constexpr size_t      ACK_WINDOW_MAX_EVENTS  = 20000;
static constexpr size_t      ACK_WINDOW_MAX_BYTES   = 32u * 1024 * 1024;
// Fixed absolute path, not relative -- a relative path resolves to
// whatever the process's current working directory happens to be at
// launch time, which varies depending on how/where the binary is run
// from (different Downloads subfolders when testing, vs the actual
// working directory when run as a service). Confirmed via live
// testing: the offline buffer file was never found anywhere on disk
// despite "buffering to disk" being logged repeatedly, strongly
// suggesting write failures were also happening silently to a
// directory the process may not have had write access to.
static constexpr const char* OFFLINE_BUFFER_PATH    = "C:\\ProgramData\\GhostIT\\ghost_offline_buffer.jsonl";

class PipelineForwarder {
public:
    explicit PipelineForwarder(
        const std::string& host = PIPELINE_HOST,
        int                port = PIPELINE_PORT,
        const std::string& api_key = ""
    );
    ~PipelineForwarder();

    PipelineForwarder(const PipelineForwarder&)            = delete;
    PipelineForwarder& operator=(const PipelineForwarder&) = delete;

    bool start();
    void stop();

    bool send_event(const std::string& json_event);
    bool send_batch(const std::vector<std::string>& batch);

    bool is_connected() const;
    int  missed_heartbeats() const;

private:
    // Result of handing one event to the connection.
    enum class Sent {
        Yes,   // written to the socket (and, with acknowledgements on, kept until the sidecar confirms it)
        Held,  // the connection broke while sending; the event is already in the offline buffer with the other unconfirmed ones
        No     // nothing was sent and nothing was kept: the caller must buffer the event
    };

    bool tcp_connect();
    void tcp_disconnect();
    Sent send_tracked(const std::string& json_event);
    std::vector<std::string> teardown_locked();   // ack_mutex_ held; closes the socket, returns unconfirmed events, oldest first
    void drop_connection();                       // teardown plus writing the unconfirmed events to the offline buffer
    void spill(const std::vector<std::string>& lines);
    void ack_loop();
    void poll_acks();
    bool wait_for_window_room();
    std::string window_state_locked() const;   // ack_mutex_ held: "window=N sent=N acked=N oldest_ms=N since_ack_ms=N" for the log
    void log_delivery_stats();                 // one line now and then while events wait for acknowledgements
    bool has_buffered_events() const;
    bool connect_with_backoff();
    bool tcp_send(const std::string& data);

    void heartbeat_loop();
    void send_heartbeat();

    void   buffer_to_disk(const std::string& json_event);
    void   flush_offline_buffer();
    size_t offline_buffer_size_mb() const;

    std::string        host_;
    int                port_;
    std::string        api_key_;
    int                socket_fd_;

    std::mutex         socket_mutex_;
    // Guards the entire reconnect sequence (tcp_connect/tcp_disconnect)
    // as a single atomic operation. Without this, send_event() and
    // heartbeat_loop() could both call connect_with_backoff()
    // concurrently -- confirmed via live testing: 12 simultaneous
    // ESTABLISHED connections to the pipeline from a single agent
    // process, since each thread's reconnect attempt raced the other,
    // opening a new socket before the previous one (from the "losing"
    // thread) was ever tracked for cleanup.
    std::mutex         reconnect_mutex_;
    // Names each event once, at creation ("src" in the line). A replay sends the stored line again, so it keeps its name.
    ghost_src::SourceStamper stamper_{(uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count()};
    std::atomic<bool>  connected_;
    std::atomic<bool>  running_;
    std::atomic<int>   missed_hb_;

    std::thread        heartbeat_thread_;
    std::thread        ack_thread_;

    // Acknowledged delivery. ack_mutex_ is taken before socket_mutex_ and buffer_mutex_ is never taken while holding it.
    std::mutex                ack_mutex_;
    bool                      ack_mode_ = false;          // this connection's sidecar answered #HELLO
    ghost_ack::AckWindow      window_{ACK_WINDOW_MAX_EVENTS, ACK_WINDOW_MAX_BYTES};
    ghost_ack::LineSplitter   rx_split_{256};
    std::chrono::steady_clock::time_point last_ack_at_{};     // when the last #ACK was read on this connection (ack_mutex_)
    uint64_t                  acks_seen_ = 0;                  // #ACK lines read since the process started (ack_mutex_)
    std::chrono::steady_clock::time_point last_stats_at_{};   // ack thread only
    std::mutex                flush_mutex_;
    int                backoff_ms_;
    std::mutex         buffer_mutex_;
};
