//! Ghost IT C1 — eBPF Ring Buffer Reader
//! Loads BPF, attaches 47 programs, reads ring buffers,
//! forwards events to pipeline via channel.

use anyhow::{Result, Context};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn, info, error};
use crate::config::AgentConfig;
use crate::pipeline::PipelineForwarder;
use libbpf_rs::{ObjectBuilder, RingBufferBuilder, MapCore};
use std::mem;
use std::sync::mpsc;
use std::time::Duration;

// Event types
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[repr(u8)]
pub enum EventType {
    Unknown = 0,
    Exec = 1, Open = 2, Connect = 3, Clone = 4, Unlink = 5,
    Setuid = 6, Setgid = 7, Ptrace = 8, Capset = 9,
    MmapExec = 10, Mprotect = 11, Bind = 12, Listen = 13,
    Accept = 14, Sendto = 15, Openat2 = 16, Rename = 17,
    Chmod = 18, Chown = 19, Exit = 20, Prctl = 21,
    Fork = 22, Vfork = 23, Read = 24, Write = 25,
    Sendmsg = 26, Recvfrom = 27, Recvmsg = 28,
    Setreuid = 29, Setregid = 30, Setns = 31,
    EntropyRead = 32, CapCheck = 33, LsmOpen = 34,
    Socket = 35, Accept4 = 36, Dup2 = 37, Dup3 = 38,
    Kill = 39, Tgkill = 40, TcpConnect = 41, TcpAccept = 42,
    TcpClose = 43, UdpSend = 44, UdpRecv = 45,
    InodePerm = 46, PerfOpen = 47, DnsQuery = 48,
}

impl EventType {
    fn from_u8(v: u8) -> Self {
        match v {
            1=>Self::Exec, 2=>Self::Open, 3=>Self::Connect,
            4=>Self::Clone, 5=>Self::Unlink, 6=>Self::Setuid,
            7=>Self::Setgid, 8=>Self::Ptrace, 9=>Self::Capset,
            10=>Self::MmapExec, 11=>Self::Mprotect, 12=>Self::Bind,
            13=>Self::Listen, 14=>Self::Accept, 15=>Self::Sendto,
            16=>Self::Openat2, 17=>Self::Rename, 18=>Self::Chmod,
            19=>Self::Chown, 20=>Self::Exit, 21=>Self::Prctl,
            22=>Self::Fork, 23=>Self::Vfork, 24=>Self::Read,
            25=>Self::Write, 26=>Self::Sendmsg, 27=>Self::Recvfrom,
            28=>Self::Recvmsg, 29=>Self::Setreuid, 30=>Self::Setregid,
            31=>Self::Setns, 32=>Self::EntropyRead, 33=>Self::CapCheck,
            34=>Self::LsmOpen, 35=>Self::Socket, 36=>Self::Accept4,
            37=>Self::Dup2, 38=>Self::Dup3, 39=>Self::Kill,
            40=>Self::Tgkill, 41=>Self::TcpConnect, 42=>Self::TcpAccept,
            43=>Self::TcpClose, 44=>Self::UdpSend, 45=>Self::UdpRecv,
            46=>Self::InodePerm, 47=>Self::PerfOpen, 48=>Self::DnsQuery,
            _ => Self::Unknown,
        }
    }
    fn as_str(&self) -> &'static str {
        match self {
            Self::Exec=>"exec", Self::Open=>"open", Self::Connect=>"connect",
            Self::Clone=>"clone", Self::Unlink=>"unlink", Self::Setuid=>"setuid",
            Self::Setgid=>"setgid", Self::Ptrace=>"ptrace", Self::Capset=>"capset",
            Self::MmapExec=>"mmap_exec", Self::Mprotect=>"mprotect",
            Self::Bind=>"bind", Self::Listen=>"listen", Self::Accept=>"accept",
            Self::Sendto=>"sendto", Self::Openat2=>"openat2", Self::Rename=>"rename",
            Self::Chmod=>"chmod", Self::Chown=>"chown", Self::Exit=>"exit",
            Self::Prctl=>"prctl", Self::Fork=>"fork", Self::Vfork=>"vfork",
            Self::Read=>"read", Self::Write=>"write", Self::Sendmsg=>"sendmsg",
            Self::Recvfrom=>"recvfrom", Self::Recvmsg=>"recvmsg",
            Self::Setreuid=>"setreuid", Self::Setregid=>"setregid",
            Self::Setns=>"setns", Self::EntropyRead=>"entropy_read",
            Self::CapCheck=>"cap_check", Self::LsmOpen=>"lsm_open",
            Self::Socket=>"socket", Self::Accept4=>"accept4",
            Self::Dup2=>"dup2", Self::Dup3=>"dup3", Self::Kill=>"kill",
            Self::Tgkill=>"tgkill", Self::TcpConnect=>"tcp_connect",
            Self::TcpAccept=>"tcp_accept", Self::TcpClose=>"tcp_close",
            Self::UdpSend=>"udp_send", Self::UdpRecv=>"udp_recv",
            Self::InodePerm=>"inode_perm", Self::PerfOpen=>"perf_open",
            Self::DnsQuery=>"dns_query",
            Self::Unknown=>"unknown",
        }
    }
}

// Kernel event struct — must match ghost_agent.h exactly (128 bytes packed)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct RawGhostEvent {
    pub timestamp_ns: u64,
    pub pid:          u32,
    pub tgid:         u32,
    pub uid:          u32,
    pub gid:          u32,
    pub parent_pid:   u64,
    pub event_type:   u8,
    pub priority:     u8,
    pub flags:        u16,
    pub comm:         [u8; 16],
    pub path:         [u8; 64],
    pub _pad:         [u8; 12],
}
// TLS ClientHello capture struct -- must match struct tls_hello_event
// in ghost_agent.h exactly. Deliberately separate from RawGhostEvent
// (see the C-side struct's own comment for why: real ClientHello
// bytes don't fit path[64], and growing the shared struct would
// affect every other event type).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct RawTlsHelloEvent {
    pub timestamp_ns: u64,
    pub pid:          u32,
    pub uid:          u32,
    pub comm:         [u8; 16],
    pub dst_ip:       [u8; 4],
    pub dst_port:     u16,
    pub hello_len:    u16,
    pub hello:        [u8; 2048],
}
const RAW_TLS_HELLO_SIZE: usize = 8 + 4 + 4 + 16 + 4 + 2 + 2 + 2048;

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

const RAW_EVENT_SIZE: usize = 128;

#[derive(Debug, Clone, Serialize)]
pub struct GhostEvent {
    pub ts:         u64,
    pub pid:        u32,
    pub ppid:       u64,
    pub uid:        u32,
    pub gid:        u32,
    pub comm:       String,
    pub event_type: String,
    pub priority:   u8,
    pub path:       Option<String>,
    pub flags:      u16,
    pub score:      u8,
}

impl GhostEvent {
    fn from_raw(raw: &RawGhostEvent) -> Option<Self> {
        static SELF_PID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        let self_pid = *SELF_PID.get_or_init(|| std::process::id());
        if raw.pid == self_pid {
            return None;
        }
        let comm = std::str::from_utf8(&raw.comm)
            .unwrap_or("").trim_end_matches('\0').to_string();
        let et = EventType::from_u8(raw.event_type);
        let score = if raw.priority == 1 { 60 } else { 10 };

        // For connect/sendto events, path[0..5] contains raw IP+port bytes
        // not a UTF-8 string — decode as A.B.C.D:PORT
        let path = match et {
            EventType::Connect | EventType::TcpConnect | EventType::Sendto => {
                let p = &raw.path;
                if p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0 {
                    None
                } else {
                    let port = ((p[4] as u16) << 8) | (p[5] as u16);
                    Some(format!("{}.{}.{}.{}:{}", p[0], p[1], p[2], p[3], port))
                }
            }
            _ => {
                let path_str = std::str::from_utf8(&raw.path)
                    .unwrap_or("").trim_end_matches('\0').to_string();
                if path_str.is_empty() { None } else { Some(path_str) }
            }
        };

        let path = if path.is_none() && matches!(et, EventType::Read | EventType::Write | EventType::Open) {
            let fd = raw.flags;
            let real_pid = raw.pid;
            std::fs::read_link(format!("/proc/{}/fd/{}", real_pid, fd))
                .ok()
                .and_then(|p| p.to_str().map(|s| s.to_string()))
        } else {
            path
        };
        Some(GhostEvent {
            ts: raw.timestamp_ns, pid: raw.pid, ppid: raw.parent_pid,
            uid: raw.uid, gid: raw.gid, comm,
            event_type: et.as_str().to_string(),
            priority: raw.priority,
            path, flags: raw.flags, score,
        })
    }
}

fn bpf_obj_path() -> String {
    std::env::var("GHOST_BPF_OBJ").unwrap_or_else(|_|
        format!("{}/ghostlayer/agent/ebpf/ghost_agent.bpf.o",
            std::env::var("HOME").unwrap_or_else(|_| "/home/keerthivahanan".to_string()))
    )
}

pub async fn run_event_loop(
    mut pipeline: PipelineForwarder,
    _config: &AgentConfig,
) -> Result<()> {
    let bpf_path = bpf_obj_path();
    info!(path = %bpf_path, "Loading BPF object");

    // std channel: ring buffer thread -> async task
    let (tx_critical, rx_critical) = mpsc::sync_channel::<serde_json::Value>(50000); // critical: large buffer, never drop
    let (tx_standard, rx_standard) = mpsc::sync_channel::<serde_json::Value>(10000); // standard: drop if full

    // Spawn std thread for BPF polling (not async — avoids runtime conflict)
    // One BPF session = load, attach, poll until asked to stop, detach. Restartable by the command channel.
    fn bpf_session(
        bpf_path: String,
        tx_crit_clone: mpsc::SyncSender<serde_json::Value>,
        tx_std_clone: mpsc::SyncSender<serde_json::Value>,
    ) {
        let mut builder = ObjectBuilder::default();
        let mut obj = match builder.open_file(&bpf_path) {
            Ok(o) => match o.load() {
                Ok(loaded) => loaded,
                Err(e) => { error!("BPF load failed: {}", e); return; }
            },
            Err(e) => { error!("BPF open failed: {}", e); return; }
        };

        // Attach all programs
        let mut attached = 0usize;
        let mut links = Vec::new();
        for prog in obj.progs_mut() {
            match prog.attach() {
                Ok(link) => { links.push(link); attached += 1; }
                Err(e) => warn!("Cannot attach {}: {}", prog.name().to_string_lossy(), e),
            }
        }
        info!(attached, "BPF programs attached");

        // Build ring buffer
        let all_maps: Vec<_> = obj.maps().collect();
        let mut rb_builder = RingBufferBuilder::new();

        for map in &all_maps {
            let name = map.name().to_string_lossy().to_string();
            if name == "critical_rb" {
                let t = tx_crit_clone.clone();
                if let Err(e) = rb_builder.add(map, move |data: &[u8]| {
                    if data.len() >= RAW_EVENT_SIZE {
                        let raw = unsafe { &*(data.as_ptr() as *const RawGhostEvent) };
                        if let Some(event) = GhostEvent::from_raw(raw) {
                            if let Ok(json) = serde_json::to_value(&event) {
                                // Critical events: blocking send — never drop
                                let _ = t.send(json);
                            }
                        }
                    }
                    0
                }) {
                    warn!("Failed to add {}: {}", name, e);
                } else {
                    info!("Subscribed to critical_rb");
                }
            } else if name == "standard_rb" {
                let t = tx_std_clone.clone();
                if let Err(e) = rb_builder.add(map, move |data: &[u8]| {
                    if data.len() >= RAW_EVENT_SIZE {
                        let raw = unsafe { &*(data.as_ptr() as *const RawGhostEvent) };
                        if let Some(event) = GhostEvent::from_raw(raw) {
                            if let Ok(json) = serde_json::to_value(&event) {
                                let _ = t.try_send(json);
                            }
                        }
                    }
                    0
                }) {
                    warn!("Failed to add {}: {}", name, e);
                } else {
                    info!("Subscribed to standard_rb");
                }
            } else if name == "tls_hello_rb" {
                let t = tx_std_clone.clone();
                if let Err(e) = rb_builder.add(map, move |data: &[u8]| {
                    if data.len() >= RAW_TLS_HELLO_SIZE {
                        let raw = unsafe { &*(data.as_ptr() as *const RawTlsHelloEvent) };
                        let comm = std::str::from_utf8(&raw.comm)
                            .unwrap_or("").trim_end_matches('\0').to_string();
                        let hello_len = (raw.hello_len as usize).min(2048);
                        let hello_hex = hex_encode(&raw.hello[..hello_len]);
                        let dst_ip = format!("{}.{}.{}.{}", raw.dst_ip[0], raw.dst_ip[1], raw.dst_ip[2], raw.dst_ip[3]);
                        let raw_ts = raw.timestamp_ns;
                        let raw_pid = raw.pid;
                        let raw_uid = raw.uid;
                        let raw_dport = raw.dst_port;
                        let event = serde_json::json!({
                            "ts": raw_ts,
                            "pid": raw_pid,
                            "uid": raw_uid,
                            "comm": comm,
                            "type": "tls_client_hello",
                            "daddr": dst_ip,
                            "dport": raw_dport,
                            "file": hello_hex,
                            "score": 0,
                        });
                        let _ = t.try_send(event);
                    }
                    0
                }) {
                    warn!("Failed to add {}: {}", name, e);
                } else {
                    info!("Subscribed to tls_hello_rb");
                }
            }
        }
        let rb = match rb_builder.build() {
            Ok(r) => r,
            Err(e) => { error!("Ring buffer build failed: {}", e); return; }
        };

        info!("Ring buffer polling started");
        ghostit_control::VITALS.collector_started(attached as u32);
        loop {
            if ghostit_control::VITALS.stop_requested() {
                info!("BPF session stopping: detaching programs");
                break;
            }
            if let Err(e) = rb.poll(Duration::from_millis(100)) {
                error!("Poll error: {}", e);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        drop(rb);
        drop(links);
        ghostit_control::VITALS.collector_exited();
    }
    {
        let (bp, tc, ts) = (bpf_path.clone(), tx_critical.clone(), tx_standard.clone());
        std::thread::spawn(move || bpf_session(bp, tc, ts));
    }

    // Async task: drain both channels and forward to pipeline
    // Critical channel drained first on every tick — exec, privilege, memory events
    info!("Event forwarder ready");
    let mut count = 0u64;

    loop {
        // restart_collector: wait for the old session to detach, then start a new one
        if ghostit_control::VITALS.take_restart_request() {
            info!("Collector restart requested");
            for _ in 0..100 {
                if !ghostit_control::VITALS.collector_up() { break; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            ghostit_control::VITALS.clear_stop();
            let (bp, tc, ts) = (bpf_path.clone(), tx_critical.clone(), tx_standard.clone());
            std::thread::spawn(move || bpf_session(bp, tc, ts));
        }
        // Drain critical channel first — always
        loop {
            match rx_critical.try_recv() {
                Ok(event) => {
                    pipeline.forward_critical(event).await?;
                    ghostit_control::VITALS.note_event();
                    count += 1;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    error!("Critical BPF channel disconnected");
                    return Ok(());
                }
            }
        }
        // Drain standard channel
        loop {
            match rx_standard.try_recv() {
                Ok(event) => {
                    pipeline.forward(event).await?;
                    ghostit_control::VITALS.note_event();
                    count += 1;
                    if count % 1000 == 0 {
                        debug!(count, "Events forwarded");
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    error!("Standard BPF channel disconnected");
                    return Ok(());
                }
            }
        }
        // Yield to tokio runtime briefly
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}
