//! Ghost IT C1 — eBPF Ring Buffer Reader
//! Loads BPF, attaches the programs found in the object, reads ring buffers,
//! forwards events to pipeline via channel.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn, info, error};
use crate::config::AgentConfig;
use crate::pipeline::PipelineForwarder;
#[cfg(target_os = "linux")]
use libbpf_rs::{ObjectBuilder, RingBufferBuilder, MapCore, MapFlags};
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
    pub start_time_ns:        u64, // ns since boot (0 = unknown); with boot_id it identifies a process across PID reuse
    pub parent_start_time_ns: u64,
    /// Executable path, resolved only when the kernel task name is just digits (started through a file descriptor).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// Number of identical occurrences this record stands for (set only on a coalesced summary; absent means 1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coalesced: Option<u32>,
    /// True on an exec event whose process sits in the cgroup of one of Ghost IT's own containers (health checks, container
    /// start-up). Set only when the cgroup could be read and matched; any failure leaves it false, so the detection engine
    /// never skips an event for lack of data. The event itself is still reported.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub platform_container: bool,
    /// Shannon entropy (bits per byte, 0..8) of the first bytes of a renamed file, measured by the agent. Absent when the file
    /// could not be sampled (relative or truncated path, not a regular file, too small, unreadable, or the per-second budget
    /// was used up). Encrypted data is close to 8; text and ordinary backups are far lower.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f32>,
    /// Id of the host-automation entry (see automation.rs) that covers this exec; absent for everything else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_automation: Option<String>,
    /// Setuid events only: true when `exe` (the real program behind the process, read from /proc/<pid>/exe, which a process
    /// cannot rename the way it can its task name) is a regular file owned by root, not writable by group or others, in a
    /// directory with the same properties. Set only when all of that was checked; any failure leaves it false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exe_trusted: bool,
    /// Exec events only: the redacted arguments (after the program name), when the optional exec-argv capture saw this exec. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,
}

/// A connect's destination, from the first six path bytes (IPv4 address, big-endian port).
/// Only an AF_INET socket address (family 2) carries those bytes; for AF_UNIX, AF_INET6 and the like the kernel
/// program leaves the buffer untouched, so what is there is stale ring-buffer content, not an address.
fn decode_ip_port(plain_connect: bool, flags: u16, p: &[u8]) -> Option<String> {
    if plain_connect && flags != 2 {
        return None;
    }
    if p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0 {
        return None;
    }
    let port = ((p[4] as u16) << 8) | (p[5] as u16);
    Some(format!("{}.{}.{}.{}:{}", p[0], p[1], p[2], p[3], port))
}

/// Reads that are only the platform's own plumbing: anonymous pipes, sockets and eventfds (socket traffic
/// is already reported by recvmsg/sendmsg) and the container runtime's stream files read by containerd,
/// dockerd and runc. They were ~90% of all events and starved real detection. Reads of real files are kept.
fn is_plumbing_read(is_read: bool, comm: &str, path: Option<&str>) -> bool {
    if !is_read {
        return false;
    }
    let p = match path {
        Some(p) => p,
        None => return false,
    };
    if p.starts_with("pipe:[") || p.starts_with("socket:[") || p.starts_with("anon_inode:") {
        return true;
    }
    let runtime = comm.starts_with("containerd") || comm == "dockerd" || comm.starts_with("runc");
    runtime
        && (p.starts_with("/var/run/docker/containerd/")
            || p.starts_with("/run/docker/containerd/")
            || p.starts_with("/run/containerd/")
            || p.starts_with("/var/run/containerd/"))
}

/// Cgroup ids of Ghost IT's own containers, as last read from the root-owned list (same ids the kernel-side filter uses).
static PLATFORM_CGROUPS: std::sync::OnceLock<std::sync::RwLock<std::collections::HashSet<u64>>> = std::sync::OnceLock::new();

pub fn publish_platform_cgroups(ids: &std::collections::HashSet<u64>) {
    let lock = PLATFORM_CGROUPS.get_or_init(|| std::sync::RwLock::new(std::collections::HashSet::new()));
    if let Ok(mut g) = lock.write() {
        *g = ids.clone();
    }
}

/// The cgroup v2 path from the contents of /proc/<pid>/cgroup ("0::/system.slice/docker-<id>.scope"), if present.
pub fn cgroup_v2_path(content: &str) -> Option<String> {
    content.lines().find_map(|l| l.strip_prefix("0::")).map(|p| p.trim().to_string()).filter(|p| p.starts_with('/'))
}

/// True when `pid` runs inside one of Ghost IT's own containers. Any failure (process already gone, no cgroup v2, path outside
/// the cgroup root) is false: an event is never marked on guesswork.
fn in_platform_container(pid: u32) -> bool {
    let set = match PLATFORM_CGROUPS.get().and_then(|l| l.read().ok()) {
        Some(g) if !g.is_empty() => g,
        _ => return false,
    };
    let Ok(content) = std::fs::read_to_string(format!("/proc/{}/cgroup", pid)) else { return false };
    let Some(path) = cgroup_v2_path(&content) else { return false };
    if path.split('/').any(|c| c == "..") {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(md) = std::fs::metadata(format!("/sys/fs/cgroup{}", path)) {
            return set.contains(&md.ino());
        }
    }
    false
}

/// Shannon entropy in bits per byte of `data`.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f32;
    let mut h = 0.0f32;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f32 / n;
            h -= p * p.log2();
        }
    }
    h
}

const ENTROPY_SAMPLE_BYTES: usize = 4096;
const ENTROPY_MIN_BYTES: usize = 256; // below this the estimate is meaningless
const ENTROPY_BUDGET_PER_SEC: u64 = 300;
static ENTROPY_WINDOW_START: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENTROPY_WINDOW_USED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static ENT_OK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENT_NO_BUDGET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENT_OPEN_FAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENT_NOT_FILE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENT_TOO_SMALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static ENT_LAST_LOG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// One line a minute: how many rename samples worked and why the others did not (only when sampling was attempted).
pub fn log_entropy_stats_if_due() {
    use std::sync::atomic::Ordering::Relaxed;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let last = ENT_LAST_LOG.load(Relaxed);
    if now.saturating_sub(last) < 60 || ENT_LAST_LOG.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
        return;
    }
    let (ok, nb, of, nf, ts) = (ENT_OK.swap(0, Relaxed), ENT_NO_BUDGET.swap(0, Relaxed), ENT_OPEN_FAIL.swap(0, Relaxed),
        ENT_NOT_FILE.swap(0, Relaxed), ENT_TOO_SMALL.swap(0, Relaxed));
    if ok + nb + of + nf + ts > 0 {
        tracing::info!(sampled = ok, no_budget = nb, open_failed = of, not_regular = nf, too_small = ts, "rename entropy sampling, last minute");
    }
}

/// True while the per-second sampling budget lasts. Sampling is best effort and must never slow the event path.
fn entropy_budget_ok() -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if ENTROPY_WINDOW_START.swap(now, Relaxed) != now {
        ENTROPY_WINDOW_USED.store(0, Relaxed);
    }
    ENTROPY_WINDOW_USED.fetch_add(1, Relaxed) < ENTROPY_BUDGET_PER_SEC
}

/// Entropy of the first bytes of the regular file at the absolute `path`; None on any doubt. The open never blocks (a FIFO or
/// device planted under a ransomware-looking name cannot stall the agent) and never follows a final symlink.
#[cfg(unix)]
pub fn sample_file_entropy(path: &str) -> Option<f32> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::Ordering::Relaxed;
    if !path.starts_with('/') {
        return None;
    }
    if !entropy_budget_ok() {
        ENT_NO_BUDGET.fetch_add(1, Relaxed);
        return None;
    }
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(_) => {
            ENT_OPEN_FAIL.fetch_add(1, Relaxed);
            return None;
        }
    };
    if !f.metadata().ok()?.is_file() {
        ENT_NOT_FILE.fetch_add(1, Relaxed);
        return None;
    }
    let mut buf = vec![0u8; ENTROPY_SAMPLE_BYTES];
    let mut got = 0;
    while got < buf.len() {
        match f.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => return None,
        }
    }
    if got < ENTROPY_MIN_BYTES {
        ENT_TOO_SMALL.fetch_add(1, Relaxed);
        return None;
    }
    ENT_OK.fetch_add(1, Relaxed);
    Some(shannon_entropy(&buf[..got]))
}
#[cfg(not(unix))]
pub fn sample_file_entropy(_path: &str) -> Option<f32> { None }
#[cfg(not(unix))]
pub fn log_entropy_stats_if_due() {}

/// A relative rename path (an `mv a b` run from the file's folder, or ransomware walking a tree) is resolved against the caller's
/// working directory, read from /proc at the time of the event. Any doubt (the process already exited, a `..` component, a
/// non-UTF-8 cwd) means no sample, never a guessed path.
#[cfg(unix)]
pub fn sample_file_entropy_for(pid: u32, path: &str) -> Option<f32> {
    if path.starts_with('/') {
        return sample_file_entropy(path);
    }
    if path.is_empty() || path.split('/').any(|c| c == "..") {
        return None;
    }
    let cwd = std::fs::read_link(format!("/proc/{}/cwd", pid)).ok()?;
    let cwd = cwd.to_str()?;
    if !cwd.starts_with('/') {
        return None;
    }
    sample_file_entropy(&format!("{}/{}", cwd.trim_end_matches('/'), path.trim_start_matches("./")))
}
#[cfg(not(unix))]
pub fn sample_file_entropy_for(_pid: u32, _path: &str) -> Option<f32> { None }



/// The host-automation list (see automation.rs), reloaded with the cgroup list. None until a valid file has been read.
static AUTOMATION: std::sync::OnceLock<std::sync::RwLock<crate::automation::Policy>> = std::sync::OnceLock::new();
static AUTOMATION_WARNED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn refresh_automation() {
    let file = std::env::var("GHOST_AUTOMATION_POLICY_FILE").unwrap_or_else(|_| "/etc/ghostit/automation_policy.json".to_string());
    let lock = AUTOMATION.get_or_init(|| std::sync::RwLock::new(crate::automation::Policy::default()));
    let path = std::path::Path::new(&file);
    let result = if path.exists() { crate::automation::load(path, crate::automation::today_days()) } else { Ok(crate::automation::Policy::default()) };
    match result {
        Ok(p) => {
            if let Ok(mut g) = lock.write() {
                if g.entries.len() != p.entries.len() {
                    info!(entries = p.entries.len(), "host automation list updated");
                }
                *g = p;
            }
            if let Ok(mut w) = AUTOMATION_WARNED.lock() { *w = None; }
        }
        Err(e) => {
            // an unreadable or untrusted list means no exemptions at all
            if let Ok(mut g) = lock.write() { *g = crate::automation::Policy::default(); }
            if let Ok(mut w) = AUTOMATION_WARNED.lock() {
                if w.as_deref() != Some(e.as_str()) {
                    warn!("host automation list not applied: {}", e);
                    *w = Some(e);
                }
            }
        }
    }
}

/// Entry id when this exec (caller `pid`, program `target`) is covered by the host-automation list. Reads the caller's executable
/// and command line from /proc, which at the moment of the exec event still describe the caller; any failure means None.
fn read_proc_identity(pid: u32) -> Option<(String, Vec<String>)> {
    let exe = std::fs::read_link(format!("/proc/{}/exe", pid)).ok()?.to_str()?.to_string();
    let raw = std::fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
    let cmdline = raw.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).to_string()).collect();
    Some((exe, cmdline))
}

/// Which automation entry (if any) covers this exec. The caller is checked first. A shell started by a script is usually a
/// short-lived child that has already become the NEW program by the time we read /proc (its exe and arguments are then the new
/// program's, not the script's), so when the caller does not match, its parent (the script's own long-lived process) is checked
/// the same way. Anything unreadable or unmatched yields None and the event alerts as before.
/// True when `exe` can be trusted as a program that only root could have installed. A replaced or removed file ("... (deleted)")
/// and anything that cannot be checked are not trusted.
pub fn exe_is_root_installed(exe: &str) -> bool {
    !exe.ends_with(" (deleted)") && crate::automation::script_trusted(exe)
}

fn host_automation_with(
    read: &dyn Fn(u32) -> Option<(String, Vec<String>)>,
    pid: u32,
    ppid: u32,
    target: &str,
    policy: &crate::automation::Policy,
    script_ok: &dyn Fn(&str) -> bool,
) -> Option<String> {
    for p in [pid, ppid] {
        if p == 0 {
            continue;
        }
        if let Some((exe, cmdline)) = read(p) {
            if let Some(id) = policy.matching(&exe, &cmdline, target, script_ok) {
                return Some(id.to_string());
            }
        }
    }
    None
}

static AUTO_MARKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUTO_UNREADABLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUTO_UNMATCHED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUTO_RETRIED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUTO_RETRY_WINDOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static AUTO_RETRY_USED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// At most 100 re-reads a second, in total.
fn automation_retry_budget_ok() -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if AUTO_RETRY_WINDOW.swap(now, Relaxed) != now {
        AUTO_RETRY_USED.store(0, Relaxed);
    }
    AUTO_RETRY_USED.fetch_add(1, Relaxed) < 100
}
static AUTO_LAST_LOG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// What the last unmatched interpreter caller looked like: its exe path and, when argv[1] is an absolute path, that path.
/// Never other arguments (they can hold secrets).
static AUTO_SAMPLE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn automation_sample(exe: &str, cmdline: &[String], target: &str) -> String {
    let script: String = cmdline.iter().skip(1).take(2).find(|a| a.starts_with('/')).map(|a| a.chars().take(100).collect()).unwrap_or_else(|| "-".to_string());
    format!("caller_exe={} argc={} script_arg={} target={}", exe, cmdline.len(), script, target.chars().take(60).collect::<String>())
}

/// One line a minute when any exec was checked against the automation list: how many were marked, how many callers could not be
/// read (already gone), and how many were readable but matched no entry, with one sample of the latter.
pub fn log_automation_stats_if_due() {
    use std::sync::atomic::Ordering::Relaxed;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let last = AUTO_LAST_LOG.load(Relaxed);
    if now.saturating_sub(last) < 60 || AUTO_LAST_LOG.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
        return;
    }
    let (m, u, n) = (AUTO_MARKED.swap(0, Relaxed), AUTO_UNREADABLE.swap(0, Relaxed), AUTO_UNMATCHED.swap(0, Relaxed));
    if m + u + n > 0 {
        let sample = AUTO_SAMPLE.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default();
        let r = AUTO_RETRIED.swap(0, Relaxed);
        tracing::info!(marked = m, caller_unreadable = u, unmatched = n, reread = r, sample = %sample, "host automation matching, last minute");
    }
}

fn host_automation_for(pid: u32, ppid: u32, target: &str) -> Option<String> {
    use std::sync::atomic::Ordering::Relaxed;
    let guard = AUTOMATION.get()?.read().ok()?;
    if guard.entries.is_empty() {
        return None;
    }
    // Only starts of shells and python are sampled (the events the identity rule can alert on), and only when left unmarked.
    let shell_start = ["bash", "sh", "dash", "python3"].contains(&target.rsplit('/').next().unwrap_or(""));
    let seen: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    let seen_exe: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
    let read = |p: u32| {
        let r = read_proc_identity(p);
        if p == pid {
            match &r {
                None => {
                    AUTO_UNREADABLE.fetch_add(1, Relaxed);
                    *seen.borrow_mut() = Some(format!("caller_gone target={}", target.chars().take(40).collect::<String>()));
                }
                Some((exe, cmdline)) => {
                    *seen_exe.borrow_mut() = Some(exe.clone());
                    *seen.borrow_mut() = Some(automation_sample(exe, cmdline, target));
                }
            }
        }
        r
    };
    // A caller in the middle of execve shows an empty or cut-off command line for a moment, so a covered-looking caller that did
    // not match is read again a few times, briefly, within a small per-second budget so a burst of execs can never slow the path.
    let mut res = host_automation_with(&read, pid, ppid, target, &guard, &crate::automation::script_trusted);
    let mut tries = 0;
    while res.is_none() && tries < 3 {
        let worth = match seen_exe.take() {
            Some(exe) => guard.could_match(&exe, target) && automation_retry_budget_ok(),
            None => false,
        };
        if !worth {
            break;
        }
        tries += 1;
        AUTO_RETRIED.fetch_add(1, Relaxed);
        std::thread::sleep(std::time::Duration::from_micros(150));
        seen.borrow_mut().take();
        res = host_automation_with(&read, pid, ppid, target, &guard, &crate::automation::script_trusted);
    }
    if res.is_some() {
        AUTO_MARKED.fetch_add(1, Relaxed);
    } else {
        AUTO_UNMATCHED.fetch_add(1, Relaxed);
        if shell_start {
            if let (Some(text), Ok(mut g)) = (seen.take(), AUTO_SAMPLE.lock()) {
                if g.len() < 600 && !g.contains(&text) {
                    if !g.is_empty() { g.push_str(" | "); }
                    g.push_str(&text);
                }
            }
        }
    }
    res
}

static PLUMBING_DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod plumbing_tests {
    use super::is_plumbing_read;
    #[test]
    fn drops_pipes_sockets_eventfd() {
        assert!(is_plumbing_read(true, "x", Some("pipe:[726152]")));
        assert!(is_plumbing_read(true, "x", Some("socket:[37297]")));
        assert!(is_plumbing_read(true, "x", Some("anon_inode:[eventfd]")));
    }
    #[test]
    fn drops_runtime_streams_only_for_runtime_comms() {
        let p = "/var/run/docker/containerd/28b6d8/init-stdout";
        assert!(is_plumbing_read(true, "containerd-shim", Some(p)));
        assert!(is_plumbing_read(true, "runc", Some("/run/containerd/io.containerd/x")));
        assert!(!is_plumbing_read(true, "sh", Some(p)));
    }
    #[test]
    fn keeps_real_files_and_other_types() {
        assert!(!is_plumbing_read(true, "sh", Some("/tmp/x.sh")));
        assert!(!is_plumbing_read(true, "cat", Some("/etc/shadow")));
        assert!(!is_plumbing_read(true, "x", None));
        assert!(!is_plumbing_read(false, "x", Some("pipe:[1]")));
    }
}

/// The text in a fixed-size kernel buffer: the bytes up to the first NUL. The kernel side does not zero these
/// buffers, so stale bytes follow the string; converting the whole array failed on them and produced "" (an
/// empty file name on random open/read/exec events). Invalid bytes inside the string become U+FFFD, never "".
fn cstr_lossy(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[cfg(test)]
mod cstr_tests {
    use super::cstr_lossy;
    #[test]
    fn plain_and_nul_terminated() {
        assert_eq!(cstr_lossy(b"/tmp/x.sh\0\0\0"), "/tmp/x.sh");
        assert_eq!(cstr_lossy(b"sh"), "sh");
        assert_eq!(cstr_lossy(b""), "");
        assert_eq!(cstr_lossy(b"\0abc"), "");
    }
    #[test]
    fn stale_bytes_after_nul_are_ignored() {
        let mut b = [0u8; 16];
        b[..9].copy_from_slice(b"/tmp/a.sh");
        b[10] = 0xff; b[11] = 0xfe; b[12] = 0xc0;
        assert_eq!(cstr_lossy(&b), "/tmp/a.sh");
    }
    #[test]
    fn invalid_bytes_inside_the_string_do_not_blank_it() {
        let s = cstr_lossy(b"/tmp/\xffbad\0zzz");
        assert!(s.starts_with("/tmp/") && s.ends_with("bad") && !s.is_empty());
    }
}

/// A path the kernel-side fd cache handed over is only trusted if it is printable text. That cache is keyed by
/// process id, so threads of one process (dockerd, containerd-shim) overwrite each other's entries and the value
/// can be junk; such a path counts as unknown and the caller resolves /proc/<pid>/fd/<n> instead.
fn is_clean_path(p: &str) -> bool {
    !p.is_empty() && p.chars().all(|c| !c.is_control() && c != '\u{FFFD}')
}

#[cfg(test)]
mod clean_path_tests {
    use super::is_clean_path;
    #[test]
    fn accepts_real_paths() {
        assert!(is_clean_path("/tmp/x.sh"));
        assert!(is_clean_path("/home/user/My Docs/\u{00e9}t\u{00e9}.txt"));
        assert!(is_clean_path("pipe:[726152]"));
    }
    #[test]
    fn rejects_junk() {
        assert!(!is_clean_path(""));
        assert!(!is_clean_path("\u{FFFD}\t"));
        assert!(!is_clean_path("/tmp/a\nb"));
        assert!(!is_clean_path("/tmp/a\u{7f}"));
        assert!(!is_clean_path("\u{1}abc"));
    }
}

impl GhostEvent {
    fn from_raw(raw: &RawGhostEvent) -> Option<Self> {
        static SELF_PID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
        let self_pid = *SELF_PID.get_or_init(|| std::process::id());
        if raw.pid == self_pid {
            return None;
        }
        let comm = cstr_lossy(&raw.comm);
        let et = EventType::from_u8(raw.event_type);
        let score = if raw.priority == 1 { 60 } else { 10 };

        // For connect/sendto events, path[0..5] contains raw IP+port bytes
        // not a UTF-8 string — decode as A.B.C.D:PORT
        let path = match et {
            EventType::Connect | EventType::TcpConnect | EventType::Sendto => {
                decode_ip_port(matches!(et, EventType::Connect), raw.flags, &raw.path)
            }
            _ => {
                let path_str = cstr_lossy(&raw.path);
                if path_str.is_empty() || !is_clean_path(&path_str) { None } else { Some(path_str) }
            }
        };

        let path = if path.is_none() && matches!(et, EventType::Read | EventType::Write) {
            // flags holds the fd for read/write only (for open it holds the open flags, not an fd)
            let fd = raw.flags;
            let real_pid = raw.pid;
            std::fs::read_link(format!("/proc/{}/fd/{}", real_pid, fd))
                .ok()
                .and_then(|p| p.to_str().map(|s| s.to_string()))
        } else {
            path
        };
        if is_plumbing_read(matches!(et, EventType::Read), &comm, path.as_deref()) {
            let n = PLUMBING_DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if n % 100_000 == 0 {
                info!(dropped = n, "plumbing reads (pipes, sockets, containerd streams) not forwarded");
            }
            return None;
        }
        let (pid32, ppid64) = (raw.pid, raw.parent_pid);
        if matches!(et, EventType::Exec | EventType::Clone | EventType::Fork | EventType::Vfork | EventType::Exit) {
            crate::proc_start::forget(pid32);
        }
        let start_time_ns = crate::proc_start::lookup(pid32);
        let parent_start_time_ns = crate::proc_start::lookup(ppid64 as u32);
        if matches!(et, EventType::Exit) {
            crate::proc_start::forget(pid32);
        }
        let exe_pid = raw.pid; // copy: the raw struct is packed, a reference to a field is not allowed
        let exe = if matches!(et, EventType::Setuid) || (!comm.is_empty() && comm.bytes().all(|b| b.is_ascii_digit())) {
            std::fs::read_link(format!("/proc/{}/exe", exe_pid)).ok().and_then(|p| p.to_str().map(|s| s.to_string()))
        } else { None };
        let exe_trusted = matches!(et, EventType::Setuid) && exe.as_deref().map(exe_is_root_installed).unwrap_or(false);
        let exe_ppid = u32::try_from(raw.parent_pid).unwrap_or(0); // copy: packed struct; 0 = no parent to check
        let host_automation = if matches!(et, EventType::Exec) { path.as_deref().and_then(|t| host_automation_for(exe_pid, exe_ppid, t)) } else { None };
        let entropy = if matches!(et, EventType::Rename) { path.as_deref().and_then(|p| sample_file_entropy_for(exe_pid, p)) } else { None };
        Some(GhostEvent {
            ts: raw.timestamp_ns, pid: raw.pid, ppid: raw.parent_pid,
            uid: raw.uid, gid: raw.gid, comm,
            event_type: et.as_str().to_string(),
            priority: raw.priority,
            path, flags: raw.flags, score,
            start_time_ns, parent_start_time_ns, exe, coalesced: None,
            platform_container: matches!(et, EventType::Exec) && in_platform_container(exe_pid),
            entropy,
            host_automation,
            exe_trusted,
            cmdline: if matches!(et, EventType::Exec) { crate::exec_argv::lookup(exe_pid, { raw.timestamp_ns }) } else { None },
        })
    }
}

#[cfg(target_os = "linux")]
fn bpf_obj_path() -> String {
    std::env::var("GHOST_BPF_OBJ").unwrap_or_else(|_|
        // Installed agents get GHOST_BPF_OBJ from the unit; manual runs default to the installer's location.
        match std::env::var("HOME") {
            Ok(h) if !h.is_empty() => format!("{}/ghostlayer/agent/ebpf/ghost_agent.bpf.o", h),
            _ => "/opt/ghostit/ghost_agent.bpf.o".to_string(),
        }
    )
}

#[cfg(not(target_os = "linux"))]
pub async fn run_event_loop(_pipeline: PipelineForwarder, _config: &AgentConfig) -> Result<()> {
    anyhow::bail!("no kernel collector on this platform yet (eBPF is Linux-only; the Windows ETW collector is not built)")
}

#[cfg(target_os = "linux")]
pub async fn run_event_loop(
    mut pipeline: PipelineForwarder,
    _config: &AgentConfig,
) -> Result<()> {
    let bpf_path = bpf_obj_path();
    info!(path = %bpf_path, "Loading BPF object");
    crate::exec_argv::start_from_env();   // optional (GHOST_EXEC_ARGV_OBJ); never affects the main collector

    // std channel: ring buffer thread -> async task
    let (tx_critical, rx_critical) = mpsc::sync_channel::<serde_json::Value>(50000); // critical: large buffer, never drop
    let std_cap = std_channel_capacity();
    info!(slots = std_cap, "standard channel size");
    let (tx_standard, rx_standard) = mpsc::sync_channel::<serde_json::Value>(std_cap); // standard: drop if full

    // Spawn std thread for BPF polling (not async — avoids runtime conflict)
    // One BPF session = load, attach, poll until asked to stop, detach. Restartable by the command channel.
    fn bpf_session(
        bpf_path: String,
        tx_crit_clone: mpsc::SyncSender<serde_json::Value>,
        tx_std_clone: mpsc::SyncSender<serde_json::Value>,
    ) {
        // Kernels with the "stale head" syscall-tracing backport (Ubuntu 7.0.0-38 and later, LP#2170225) run a BPF
        // program on a faultable syscall tracepoint only on CPUs that have a perf event for that tracepoint, and
        // libbpf opens exactly one, on CPU 0. Open a plain counting event (no sampling, no buffer) on every other
        // CPU, the way `perf stat -a` does, so the program runs everywhere. The fds live as long as the session.
        fn open_tp_counters(prog: &libbpf_rs::ProgramMut<'_>, fds: &mut Vec<(u64, i32, std::os::fd::OwnedFd)>, ids: &mut Vec<u64>) -> Option<usize> {
            if !matches!(prog.prog_type(), libbpf_rs::ProgramType::Tracepoint) {
                return None;
            }
            let sec = prog.section().to_string_lossy().to_string();
            let mut it = sec.splitn(3, '/');
            let kind = it.next()?;
            if kind != "tp" && kind != "tracepoint" {
                return None;
            }
            let cat = it.next()?;
            let name = it.next()?;
            let id: u64 = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
                .iter()
                .find_map(|b| std::fs::read_to_string(format!("{}/events/{}/{}/id", b, cat, name)).ok())
                .and_then(|s| s.trim().parse().ok())?;
            let ncpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
            if ncpu < 2 {
                return None;
            }
            ids.push(id);
            let mut opened = 0usize;
            for cpu in 1..ncpu as i32 {
                if let Some(fd) = open_tp_counter(id, cpu) {
                    fds.push((id, cpu, fd));
                    opened += 1;
                }
            }
            Some(opened)
        }

        let mut builder = ObjectBuilder::default();
        let obj = match builder.open_file(&bpf_path) {
            Ok(o) => match o.load() {
                Ok(loaded) => loaded,
                Err(e) => { error!("BPF load failed: {}", e); return; }
            },
            Err(e) => { error!("BPF open failed: {}", e); return; }
        };

        // Attach all programs
        let mut attached = 0usize;
        let mut links = Vec::new();
        let mut tp_fds: Vec<(u64, i32, std::os::fd::OwnedFd)> = Vec::new();
        let mut tp_ids: Vec<u64> = Vec::new();
        for prog in obj.progs_mut() {
            let _ = open_tp_counters(&prog, &mut tp_fds, &mut tp_ids);
            match prog.attach() {
                Ok(link) => { links.push(link); attached += 1; }
                Err(e) => warn!("Cannot attach {}: {}", prog.name().to_string_lossy(), e),
            }
        }
        info!(attached, "BPF programs attached");
        info!(counters = tp_fds.len(), "per-CPU tracepoint counters opened (syscall-tracepoint CPU workaround)");
        let mut online_prev = online_cpus();
        let mut online_checked = std::time::Instant::now();

        // Build ring buffer
        let all_maps: Vec<_> = obj.maps().collect();
        let mut rb_builder = RingBufferBuilder::new();
        // Kernel-side filters: the agent's own pid, the ignored-cgroup refresh, and the ring overflow counters.
        if let Some(m) = all_maps.iter().find(|m| m.name().to_string_lossy() == "ghost_config") {
            // Key 0 = minimum uid for noisy read/write/open events. Set only when GHOST_MIN_UID is given explicitly;
            // the default stays 0 (no uid filter), so unset deployments behave as before.
            if let Some(min_uid) = std::env::var("GHOST_MIN_UID").ok().and_then(|v| v.trim().parse::<u32>().ok()) {
                if let Err(e) = m.update(&0u32.to_ne_bytes(), &min_uid.to_ne_bytes(), MapFlags::ANY) {
                    warn!("min uid not set in the kernel filter: {}", e);
                }
            }
            if let Err(e) = m.update(&1u32.to_ne_bytes(), &std::process::id().to_ne_bytes(), MapFlags::ANY) {
                warn!("agent pid not set in the kernel filter: {}", e);
            }
        }
        let cg_map = all_maps.iter().find(|m| m.name().to_string_lossy() == "ignored_cgroups");
        let drops_map = all_maps.iter().find(|m| m.name().to_string_lossy() == "ghost_drops");
        let mut cgx_state = cgx::State::new();
        let coalescer = std::sync::Arc::new(std::sync::Mutex::new(crate::coalesce::Coalescer::from_env()));
        let limiter = std::sync::Arc::new(std::sync::Mutex::new(crate::ratelimit::RateLimiter::from_env()));

        for map in &all_maps {
            let name = map.name().to_string_lossy().to_string();
            if name == "critical_rb" {
                let t = tx_crit_clone.clone();
                if let Err(e) = rb_builder.add(map, move |data: &[u8]| {
                    if data.len() >= RAW_EVENT_SIZE {
                        let raw = unsafe { &*(data.as_ptr() as *const RawGhostEvent) };
                        if let Some(event) = GhostEvent::from_raw(raw) {
                            if let Ok(json) = serde_json::to_value(&event) {
                                // Critical events: never dropped. When the channel is full the send waits (the kernel ring buffer then
                                // fills), and that wait is counted and reported so the pressure is visible.
                                send_critical(&t, json);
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
                let co = coalescer.clone();
                let rl = limiter.clone();
                if let Err(e) = rb_builder.add(map, move |data: &[u8]| {
                    if data.len() >= RAW_EVENT_SIZE {
                        let raw = unsafe { &*(data.as_ptr() as *const RawGhostEvent) };
                        if let Some(event) = GhostEvent::from_raw(raw) {
                            // duplicate suppression for high-volume, low-information types (off unless GHOST_COALESCE_WINDOW_MS > 0)
                            let out = {
                                let mut c = co.lock().unwrap_or_else(|p| p.into_inner());
                                c.push(event, std::time::Instant::now())
                            };
                            for ev in out {
                                // per-process rate limit (off unless GHOST_RATE_LIMIT_PER_PID > 0)
                                let fwd = {
                                    let mut l = rl.lock().unwrap_or_else(|p| p.into_inner());
                                    l.push(ev, std::time::Instant::now())
                                };
                                for ev in fwd {
                                    if let Ok(json) = serde_json::to_value(&ev) {
                                        send_std(&t, json);
                                    }
                                }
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
                        let comm = cstr_lossy(&raw.comm);
                        let hello_len = (raw.hello_len as usize).min(2048);
                        let hello_hex = hex_encode(&raw.hello[..hello_len]);
                        // The kernel side does not know the destination (the hello is captured at sendto/sendmsg entry), so dst_ip is
                        // zero-filled; report "" rather than a made-up 0.0.0.0 address.
                        let dst_ip = if raw.dst_ip == [0u8; 4] { String::new() }
                            else { format!("{}.{}.{}.{}", raw.dst_ip[0], raw.dst_ip[1], raw.dst_ip[2], raw.dst_ip[3]) };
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
                        send_std(&t, event);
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
            if cgx_state.due() { cgx_tick(&mut cgx_state, cg_map, drops_map); }
            if let Ok(mut c) = coalescer.lock() {
                let now = std::time::Instant::now();
                for ev in c.sweep(now) {
                    if let Ok(json) = serde_json::to_value(&ev) {
                        send_std(&tx_std_clone, json);
                    }
                }
                c.log_stats_if_due(now);
            }
            if let Ok(mut l) = limiter.lock() {
                let now = std::time::Instant::now();
                for ev in l.sweep(now) {
                    if let Ok(json) = serde_json::to_value(&ev) {
                        send_std(&tx_std_clone, json);
                    }
                }
                l.log_stats_if_due(now);
            }
            // CPU hotplug: the kernel retires the per-CPU counters of a CPU that went offline, so a CPU that comes back
            // runs no syscall probe until it gets fresh counters. Checked every 2 s; open the new ones before dropping the old.
            if online_checked.elapsed() >= Duration::from_secs(2) {
                online_checked = std::time::Instant::now();
                let now_on = online_cpus();
                if now_on != online_prev {
                    let mut reopened = 0usize;
                    for &cpu in now_on.iter().filter(|c| **c != 0 && !online_prev.contains(c)) {
                        let fresh: Vec<_> = tp_ids.iter().filter_map(|&id| open_tp_counter(id, cpu).map(|fd| (id, cpu, fd))).collect();
                        tp_fds.retain(|(_, c, _)| *c != cpu);
                        reopened += fresh.len();
                        tp_fds.extend(fresh);
                    }
                    info!(online = now_on.len(), reopened, "CPUs changed: per-CPU tracepoint counters re-opened for CPUs that came online");
                    online_prev = now_on;
                }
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
        // Drain the critical channel first, but at most CRITICAL_BATCH events per round, so a long burst of critical events cannot
        // keep the standard lane from ever being served. The rest of the burst is taken on the next round (1 ms later).
        let mut crit_this_round = 0usize;
        loop {
            if crit_this_round >= CRITICAL_BATCH {
                break;
            }
            match rx_critical.try_recv() {
                Ok(event) => {
                    pipeline.forward_critical(event).await?;
                    ghostit_control::VITALS.note_event();
                    count += 1;
                    crit_this_round += 1;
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

// ---- cgroup exclusion + kernel drop counters (slice: self-noise fix) ----
#[cfg(target_os = "linux")]
fn cgx_tick<M: MapCore>(st: &mut cgx::State, cg: Option<&M>, drops: Option<&M>) {
    refresh_automation();
    log_entropy_stats_if_due();
    log_automation_stats_if_due();
    if let (Some(m), Ok(file)) = (cg, std::env::var("GHOST_IGNORE_CGROUPS_FILE")) {
        match cgx::desired(std::path::Path::new(&file)) {
            Ok(want) => {
                st.warned = None;
                let cur: std::collections::HashSet<u64> = m
                    .keys()
                    .filter_map(|k| <[u8; 8]>::try_from(k.as_slice()).ok().map(u64::from_ne_bytes))
                    .collect();
                let (add, del) = cgx::plan(&want, &cur);
                for id in &add {
                    if let Err(e) = m.update(&id.to_ne_bytes(), &[1u8], MapFlags::ANY) {
                        warn!("ignored_cgroups: adding {} failed: {}", id, e);
                    }
                }
                for id in &del {
                    if let Err(e) = m.delete(&id.to_ne_bytes()) {
                        warn!("ignored_cgroups: removing {} failed: {}", id, e);
                    }
                }
                if st.last_ids.as_ref() != Some(&want) {
                    publish_platform_cgroups(&want);
                    info!(count = want.len(), added = add.len(), removed = del.len(), "ignored cgroups updated");
                    st.last_ids = Some(want);
                }
            }
            Err(e) => {
                if st.warned.as_deref() != Some(e.as_str()) {
                    warn!("ignored cgroups not applied: {}", e);
                    st.warned = Some(e);
                }
            }
        }
    }
    if let Some(m) = drops {
        for (i, ring) in ["critical", "standard"].iter().enumerate() {
            if let Ok(Some(v)) = m.lookup(&(i as u32).to_ne_bytes(), MapFlags::ANY) {
                if let Ok(b) = <[u8; 8]>::try_from(v.as_slice()) {
                    let n = u64::from_ne_bytes(b);
                    crate::lossreport::RING[i].store(n, std::sync::atomic::Ordering::Relaxed);
                    if n > st.last_drops[i] {
                        warn!(ring = *ring, dropped = n - st.last_drops[i], total = n, "ring buffer overflow: events were lost in the kernel");
                        st.last_drops[i] = n;
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod cgx {
    //! Kernel-side exclusion of Ghost IT's own containers (by cgroup id, never by process name).
    //! The list file names cgroup directories; their ids go into the BPF map `ignored_cgroups`, which `should_drop()` consults.
    //! The file is only trusted if it is a regular file owned by root and not writable by group or others: an attacker who can edit
    //! it could otherwise hide their own cgroup from the agent.
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path};
    use std::time::{Duration, Instant};

    pub const MAX_ENTRIES: usize = 256;
    pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    pub const INTERVAL: Duration = Duration::from_secs(15);

    pub struct State {
        next: Instant,
        pub last_drops: [u64; 2],
        pub last_ids: Option<HashSet<u64>>,
        pub warned: Option<String>,
    }

    impl State {
        pub fn new() -> Self {
            State { next: Instant::now(), last_drops: [0, 0], last_ids: None, warned: None }
        }
        /// True once per INTERVAL (and immediately on the first call).
        pub fn due(&mut self) -> bool {
            let now = Instant::now();
            if now >= self.next {
                self.next = now + INTERVAL;
                true
            } else {
                false
            }
        }
    }

    /// Cgroup ids listed in `file`, one directory per line (blank lines and '#' comments ignored). Each directory must lie under
    /// `root` (no '..'); missing directories are skipped (containers come and go). On cgroup v2 the id is the directory's inode.
    pub fn desired_in(file: &Path, root: &Path, owner_uid: u32) -> Result<HashSet<u64>, String> {
        let md = std::fs::metadata(file).map_err(|e| format!("{}: {}", file.display(), e))?;
        if !md.is_file() {
            return Err(format!("{}: not a regular file", file.display()));
        }
        if md.uid() != owner_uid {
            return Err(format!("{}: not owned by uid {}, refusing to trust it", file.display(), owner_uid));
        }
        if md.mode() & 0o022 != 0 {
            return Err(format!("{}: writable by group or others, refusing to trust it", file.display()));
        }
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {}", file.display(), e))?;
        let mut ids = HashSet::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let p = Path::new(line);
            if !p.starts_with(root) || p.components().any(|c| c == Component::ParentDir) {
                return Err(format!("{}: '{}' is not a path under {}", file.display(), line, root.display()));
            }
            match std::fs::metadata(p) {
                Ok(m) if m.is_dir() => {
                    ids.insert(m.ino());
                }
                _ => continue,
            }
            if ids.len() > MAX_ENTRIES {
                return Err(format!("{}: more than {} cgroups listed", file.display(), MAX_ENTRIES));
            }
        }
        Ok(ids)
    }

    pub fn desired(file: &Path) -> Result<HashSet<u64>, String> {
        desired_in(file, Path::new(CGROUP_ROOT), 0) // production: only root may define what the agent ignores
    }

    /// (to add, to remove) to turn `current` into `desired`; both sorted.
    pub fn plan(desired: &HashSet<u64>, current: &HashSet<u64>) -> (Vec<u64>, Vec<u64>) {
        let mut add: Vec<u64> = desired.difference(current).copied().collect();
        let mut del: Vec<u64> = current.difference(desired).copied().collect();
        add.sort_unstable();
        del.sort_unstable();
        (add, del)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        fn tmp(name: &str) -> std::path::PathBuf {
            let d = std::env::temp_dir().join(format!("cgx-{}-{}", name, std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            d
        }
        fn me(dir: &Path) -> u32 { fs::metadata(dir).unwrap().uid() }   // whoever runs the tests owns the files they create
        fn list(dir: &Path, body: &str, mode: u32) -> std::path::PathBuf {
            let f = dir.join("list");
            fs::write(&f, body).unwrap();
            fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
            f
        }

        #[test]
        fn plan_adds_and_removes_exactly_the_difference() {
            let d: HashSet<u64> = [1, 2, 3].into();
            let c: HashSet<u64> = [3, 4].into();
            assert_eq!(plan(&d, &c), (vec![1, 2], vec![4]));
            assert_eq!(plan(&d, &d), (vec![], vec![]));
            assert_eq!(plan(&HashSet::new(), &c), (vec![], vec![3, 4]));
        }

        #[test]
        fn reads_ids_from_directories_skipping_missing_comments_and_blanks() {
            let root = tmp("ok");
            let a = root.join("a.scope"); let b = root.join("b.scope");
            fs::create_dir(&a).unwrap(); fs::create_dir(&b).unwrap();
            let f = list(&root, &format!("# stack\n\n{}\n{}\n{}/gone.scope\n", a.display(), b.display(), root.display()), 0o644);
            let got = desired_in(&f, &root, me(&root)).unwrap();
            let want: HashSet<u64> = [fs::metadata(&a).unwrap().ino(), fs::metadata(&b).unwrap().ino()].into();
            assert_eq!(got, want);
            assert_eq!(got.len(), 2);
        }

        #[test]
        fn rejects_a_list_that_group_or_others_can_write() {
            let root = tmp("perm");
            for mode in [0o664, 0o646, 0o666, 0o620] {
                let f = list(&root, "", mode);
                assert!(desired_in(&f, &root, me(&root)).unwrap_err().contains("writable"), "mode {:o}", mode);
            }
            assert!(desired_in(&list(&root, "", 0o600), &root, me(&root)).is_ok());
        }

        #[test]
        fn rejects_a_list_owned_by_anyone_but_the_trusted_user() {
            let root = tmp("own");
            let f = list(&root, "", 0o644);
            let got = desired_in(&f, &root, me(&root) + 1).unwrap_err();
            assert!(got.contains("not owned by uid"), "{}", got);
            assert!(desired_in(&f, &root, me(&root)).is_ok());
        }

        #[test]
        fn rejects_paths_outside_the_cgroup_root_and_traversal() {
            let root = tmp("esc");
            let outside = tmp("outside");
            let f = list(&root, &format!("{}\n", outside.display()), 0o644);
            assert!(desired_in(&f, &root, me(&root)).unwrap_err().contains("not a path under"));
            let f = list(&root, &format!("{}/../{}\n", root.display(), outside.file_name().unwrap().to_str().unwrap()), 0o644);
            assert!(desired_in(&f, &root, me(&root)).unwrap_err().contains("not a path under"));
        }

        #[test]
        fn rejects_directories_and_missing_files_and_too_many_entries() {
            let root = tmp("bad");
            assert!(desired_in(&root, &root, me(&root)).unwrap_err().contains("not a regular file"));
            assert!(desired_in(&root.join("nope"), &root, me(&root)).is_err());
            let mut body = String::new();
            for i in 0..(MAX_ENTRIES + 2) {
                let d = root.join(format!("c{}", i)); fs::create_dir(&d).unwrap(); body += &format!("{}\n", d.display());
            }
            let f = list(&root, &body, 0o644);
            assert!(desired_in(&f, &root, me(&root)).unwrap_err().contains("more than"));
        }

        #[test]
        fn due_fires_immediately_then_waits() {
            let mut s = State::new();
            assert!(s.due());
            assert!(!s.due());
        }
    }
}

#[cfg(test)]
mod connect_decode_tests {
    use super::decode_ip_port;
    const EXT: [u8; 6] = [192, 0, 2, 1, 0, 9];
    #[test]
    fn af_inet_connect_decodes() {
        assert_eq!(decode_ip_port(true, 2, &EXT).as_deref(), Some("192.0.2.1:9"));
    }
    #[test]
    fn unix_socket_connect_is_not_an_address() {
        // 'linu' + stale bytes, as seen in production: must not become 108.105.110.117:xxxx
        assert_eq!(decode_ip_port(true, 1, &[108, 105, 110, 117, 120, 47]), None);
    }
    #[test]
    fn ipv6_connect_is_not_decoded_as_ipv4() {
        assert_eq!(decode_ip_port(true, 10, &EXT), None);
    }
    #[test]
    fn tcp_connect_kprobe_keeps_decoding_without_a_family() {
        assert_eq!(decode_ip_port(false, 0, &EXT).as_deref(), Some("192.0.2.1:9"));
    }
    #[test]
    fn zero_address_is_none() {
        assert_eq!(decode_ip_port(true, 2, &[0, 0, 0, 0, 1, 1]), None);
        assert_eq!(decode_ip_port(false, 0, &[0, 0, 0, 0, 1, 1]), None);
    }
    #[test]
    fn port_is_big_endian() {
        assert_eq!(decode_ip_port(true, 2, &[10, 0, 0, 5, 0x01, 0xBB]).as_deref(), Some("10.0.0.5:443"));
    }
    #[test]
    fn the_four_zero_check_only_looks_at_the_address() {
        assert_eq!(decode_ip_port(true, 2, &[0, 0, 0, 1, 0, 80]).as_deref(), Some("0.0.0.1:80"));
    }
}

/// Standard channel size: GHOST_STD_CHANNEL (1000..=1000000), default 10000. Memory cost is one JSON value per slot.
fn std_channel_capacity() -> usize {
    std::env::var("GHOST_STD_CHANNEL").ok().and_then(|v| v.trim().parse::<usize>().ok()).filter(|n| (1000..=1_000_000).contains(n)).unwrap_or(10000)
}

/// One counting tracepoint event on `cpu` (see the LP#2170225 note in bpf_session); None if the CPU is offline or the open fails.
fn open_tp_counter(id: u64, cpu: i32) -> Option<std::os::fd::OwnedFd> {
    #[repr(C)]
    struct PerfAttr {
        type_: u32, size: u32, config: u64, sample_period: u64, sample_type: u64,
        read_format: u64, flags: u64, wakeup_events: u32, bp_type: u32, config1: u64,
    }
    let attr = PerfAttr {
        type_: 2, size: 64, config: id, sample_period: 0, sample_type: 0,
        read_format: 0, flags: 0, wakeup_events: 0, bp_type: 0, config1: 0,
    };
    let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, &attr as *const PerfAttr, -1i32, cpu, -1i32, 8 as libc::c_ulong) };
    if fd >= 0 { Some(unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd as i32) }) } else { None }
}

/// The LP#2170225 workaround for a program that sits on a syscall tracepoint (see bpf_session): a counting event on every CPU but 0.
/// Used by the optional exec-argv object, which has the same need. Returns how many counters were opened (they stay open as long as `fds` lives).
pub(crate) fn open_tp_counters_for(prog: &libbpf_rs::ProgramMut<'_>, fds: &mut Vec<(u64, i32, std::os::fd::OwnedFd)>) -> usize {
    if !matches!(prog.prog_type(), libbpf_rs::ProgramType::Tracepoint) {
        return 0;
    }
    let sec = prog.section().to_string_lossy().to_string();
    let mut it = sec.splitn(3, '/');
    let (Some(kind), Some(cat), Some(name)) = (it.next(), it.next(), it.next()) else { return 0 };
    if kind != "tp" && kind != "tracepoint" {
        return 0;
    }
    let Some(id) = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"].iter()
        .find_map(|b| std::fs::read_to_string(format!("{}/events/{}/{}/id", b, cat, name)).ok())
        .and_then(|s| s.trim().parse::<u64>().ok()) else { return 0 };
    let ncpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
    let mut opened = 0;
    for cpu in 1..ncpu.max(1) as i32 {
        if let Some(fd) = open_tp_counter(id, cpu) {
            fds.push((id, cpu, fd));
            opened += 1;
        }
    }
    opened
}

/// Online CPU numbers from /sys/devices/system/cpu/online ("0-3,5"); empty when unreadable.
fn online_cpus() -> Vec<i32> {
    parse_cpu_list(&std::fs::read_to_string("/sys/devices/system/cpu/online").unwrap_or_default())
}

fn parse_cpu_list(s: &str) -> Vec<i32> {
    let mut v = Vec::new();
    for part in s.trim().split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.trim().parse::<i32>(), b.trim().parse::<i32>()) { v.extend(a..=b); }
            }
            None => { if let Ok(n) = part.trim().parse::<i32>() { v.push(n); } }
        }
    }
    v
}

#[cfg(test)]
mod hotplug_tests {
    use super::parse_cpu_list;
    #[test]
    fn cpu_lists_parse() {
        assert_eq!(parse_cpu_list("0-3,5\n"), vec![0, 1, 2, 3, 5]);
        assert_eq!(parse_cpu_list("0-4"), vec![0, 1, 2, 3, 4]);
        assert_eq!(parse_cpu_list("0"), vec![0]);
        assert_eq!(parse_cpu_list(""), Vec::<i32>::new());
        assert_eq!(parse_cpu_list("junk,2"), vec![2]);
    }
}

static STD_CHAN_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static STD_CHAN_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static STD_CHAN_LOG_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// try_send into the standard channel. A full channel still drops the event (the standard lane may shed), but the drop is
/// counted and reported at most once every 10 s with the total and the number dropped since the last report, so the loss
/// is no longer silent. Drops after the last report stay unreported until the next drop.
fn send_std(t: &mpsc::SyncSender<serde_json::Value>, v: serde_json::Value) {
    use std::sync::atomic::Ordering::Relaxed;
    if let Err(mpsc::TrySendError::Full(_)) = t.try_send(v) {
        let n = STD_CHAN_DROPS.fetch_add(1, Relaxed) + 1;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let last = STD_CHAN_LOG_AT.load(Relaxed);
        if now >= last + 10 && STD_CHAN_LOG_AT.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
            let prev = STD_CHAN_LOGGED.swap(n, Relaxed);
            warn!(total = n, since_last_report = n - prev, "standard channel full: events dropped inside the agent");
        }
    }
}

/// (events dropped in the full standard channel, times the critical reader had to wait), for the loss report to the platform.
pub fn channel_loss_totals() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (STD_CHAN_DROPS.load(Relaxed), CRIT_WAITS.load(Relaxed))
}

/// Most critical events forwarded in one round before the standard lane gets its turn.
const CRITICAL_BATCH: usize = 2000;

static CRIT_WAITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CRIT_WAITS_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CRIT_WAIT_LOG_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Send a critical event. It is never dropped; if the channel is full the call waits for room. Each wait is counted and reported at
/// most once every 10 s, because a polling thread that waits lets the kernel ring buffer fill, and that is where events can be lost.
fn send_critical(t: &mpsc::SyncSender<serde_json::Value>, v: serde_json::Value) {
    use std::sync::atomic::Ordering::Relaxed;
    match t.try_send(v) {
        Ok(()) => {}
        Err(mpsc::TrySendError::Full(v)) => {
            let n = CRIT_WAITS.fetch_add(1, Relaxed) + 1;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let last = CRIT_WAIT_LOG_AT.load(Relaxed);
            if now >= last + 10 && CRIT_WAIT_LOG_AT.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
                let prev = CRIT_WAITS_LOGGED.swap(n, Relaxed);
                warn!(total = n, since_last_report = n - prev, "critical channel full: the ring-buffer reader is waiting; kernel events can be lost if this continues");
            }
            let _ = t.send(v);
        }
        Err(mpsc::TrySendError::Disconnected(_)) => {}
    }
}

#[cfg(test)]
mod critical_lane_tests {
    use super::*;

    #[test]
    fn a_full_critical_channel_waits_counts_and_never_drops() {
        let (tx, rx) = mpsc::sync_channel::<serde_json::Value>(1);
        let before = CRIT_WAITS.load(std::sync::atomic::Ordering::Relaxed);
        send_critical(&tx, serde_json::json!({"n": 1}));
        let t = std::thread::spawn(move || send_critical(&tx, serde_json::json!({"n": 2}))); // channel full: this one must wait
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rx.recv().unwrap()["n"], 1);
        t.join().unwrap();
        assert_eq!(rx.recv().unwrap()["n"], 2); // nothing was dropped
        assert!(CRIT_WAITS.load(std::sync::atomic::Ordering::Relaxed) > before);
    }

    #[test]
    fn the_critical_drain_is_bounded_per_round() {
        assert!(CRITICAL_BATCH >= 100 && CRITICAL_BATCH < 50_000); // far below the channel size, so the standard lane is served often
    }
}

#[cfg(test)]
mod platform_container_tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_path() {
        assert_eq!(cgroup_v2_path("0::/system.slice/docker-abc.scope\n").as_deref(), Some("/system.slice/docker-abc.scope"));
        assert_eq!(cgroup_v2_path("12:cpu:/x\n0::/a/b\n").as_deref(), Some("/a/b"));
    }

    #[test]
    fn no_v2_line_or_relative_path_is_not_a_match() {
        assert_eq!(cgroup_v2_path("12:cpu:/x\n"), None);
        assert_eq!(cgroup_v2_path("0::relative\n"), None);
        assert_eq!(cgroup_v2_path(""), None);
    }

    #[test]
    fn unknown_or_missing_process_is_never_marked() {
        publish_platform_cgroups(&std::collections::HashSet::from([1u64]));
        assert!(!in_platform_container(u32::MAX));
        publish_platform_cgroups(&std::collections::HashSet::new());
        assert!(!in_platform_container(std::process::id()));
    }
}

#[cfg(test)]
mod entropy_tests {
    use super::*;

    #[test]
    fn relative_path_is_resolved_against_the_callers_cwd() {
        let name = format!("entropy_rel_probe_{}.bin", std::process::id());
        let data: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        std::fs::write(&name, &data).unwrap();
        let me = std::process::id();
        let got = sample_file_entropy_for(me, &name);
        let got_dot = sample_file_entropy_for(me, &format!("./{}", name));
        std::fs::remove_file(&name).unwrap();
        assert!(got.unwrap() > 7.9);
        assert!(got_dot.unwrap() > 7.9);
        assert_eq!(sample_file_entropy_for(me, "../x"), None);      // no parent hops
        assert_eq!(sample_file_entropy_for(me, ""), None);
        assert_eq!(sample_file_entropy_for(u32::MAX, "x.bin"), None); // no such process
    }

    #[test]
    fn entropy_of_known_inputs() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert!(shannon_entropy(&[7u8; 1000]) < 0.001);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 0.001);
        let text = b"setting=1\n# edited\n".repeat(100);
        assert!(shannon_entropy(&text) < 4.5);
    }

    #[test]
    fn samples_only_what_it_can_trust() {
        assert_eq!(sample_file_entropy("relative/file"), None);
        assert_eq!(sample_file_entropy("/definitely/not/here"), None);
        assert_eq!(sample_file_entropy("/dev/zero"), None);  // not a regular file
        let dir = std::env::temp_dir().join(format!("ghost-ent-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hi = dir.join("hi.bin");
        let lo = dir.join("lo.txt");
        let tiny = dir.join("tiny");
        std::fs::write(&hi, (0..=255u8).cycle().take(8192).collect::<Vec<u8>>()).unwrap();
        std::fs::write(&lo, b"key=value\n".repeat(500)).unwrap();
        std::fs::write(&tiny, b"abc").unwrap();
        assert!(sample_file_entropy(hi.to_str().unwrap()).unwrap() > 7.9);
        assert!(sample_file_entropy(lo.to_str().unwrap()).unwrap() < 4.0);
        assert_eq!(sample_file_entropy(tiny.to_str().unwrap()), None);
        let link = dir.join("link");
        let _ = std::os::unix::fs::symlink(&hi, &link);
        assert_eq!(sample_file_entropy(link.to_str().unwrap()), None);   // final symlink is not followed
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod automation_parent_tests {
    use super::*;
    use crate::automation::Policy;

    fn policy() -> Policy {
        Policy::parse(r#"{"version":1,"entries":[{"id":"t","owner":"o","reason":"r","expires":"2027-06-01",
            "caller_exe":["/usr/bin/bash","/usr/bin/env"],"script":"/opt/ghostit/scripts/a.sh","runs":["bash","python3"]}]}"#,
            crate::automation::parse_date("2026-12-21").unwrap()).unwrap()
    }
    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }
    fn ok(_: &str) -> bool { true }

    #[test]
    fn env_shebang_caller_matches() {
        let r = |p: u32| if p == 10 { Some(("/usr/bin/env".to_string(), s(&["/usr/bin/env", "bash", "/opt/ghostit/scripts/a.sh"]))) } else { None };
        assert_eq!(host_automation_with(&r, 10, 1, "/usr/bin/bash", &policy(), &ok), Some("t".to_string()));
    }

    #[test]
    fn child_already_became_python_falls_back_to_the_script_parent() {
        let r = |p: u32| match p {
            20 => Some(("/usr/bin/python3.12".to_string(), s(&["python3", "-c", "print(1)"]))),
            21 => Some(("/usr/bin/bash".to_string(), s(&["/bin/bash", "/opt/ghostit/scripts/a.sh"]))),
            _ => None,
        };
        assert_eq!(host_automation_with(&r, 20, 21, "/usr/bin/python3", &policy(), &ok), Some("t".to_string()));
    }

    #[test]
    fn unrelated_parent_or_gone_processes_stay_unmarked() {
        let r = |p: u32| match p {
            30 => Some(("/usr/bin/python3.12".to_string(), s(&["python3", "x.py"]))),
            31 => Some(("/usr/bin/bash".to_string(), s(&["/bin/bash", "/home/u/evil.sh"]))),
            _ => None,
        };
        assert_eq!(host_automation_with(&r, 30, 31, "/usr/bin/python3", &policy(), &ok), None);
        assert_eq!(host_automation_with(&r, 99, 98, "/usr/bin/python3", &policy(), &ok), None);
        assert_eq!(host_automation_with(&r, 30, 0, "/usr/bin/python3", &policy(), &ok), None);
    }

    #[test]
    fn untrusted_script_is_never_exempt_even_via_the_parent() {
        let r = |p: u32| if p == 41 { Some(("/usr/bin/bash".to_string(), s(&["/bin/bash", "/opt/ghostit/scripts/a.sh"]))) } else { None };
        let writable = |_: &str| false;
        assert_eq!(host_automation_with(&r, 40, 41, "/usr/bin/bash", &policy(), &writable), None);
    }

    #[test]
    fn a_program_the_entry_does_not_list_is_not_exempt() {
        let r = |p: u32| if p == 51 { Some(("/usr/bin/bash".to_string(), s(&["/bin/bash", "/opt/ghostit/scripts/a.sh"]))) } else { None };
        assert_eq!(host_automation_with(&r, 50, 51, "/usr/bin/zsh", &policy(), &ok), None);
    }
}

#[cfg(test)]
mod exe_trust_tests {
    use super::exe_is_root_installed;

    #[test]
    fn a_replaced_or_missing_program_is_not_trusted() {
        assert!(!exe_is_root_installed("/usr/bin/sudo (deleted)"));
        assert!(!exe_is_root_installed("/nonexistent/path/to/sudo"));
        assert!(!exe_is_root_installed(""));
    }

    #[test]
    fn a_program_in_a_world_writable_directory_is_not_trusted() {
        // /tmp is writable by everyone, so a file there can be put there by anyone, whoever owns it.
        let p = std::env::temp_dir().join(format!("ghostit-exe-trust-{}", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        assert!(!exe_is_root_installed(p.to_str().unwrap()));
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn a_normal_system_program_is_trusted() {
        // /usr/bin/env is a regular root-owned file in a root-owned directory on mainstream distributions.
        let p = "/usr/bin/env";
        if std::fs::symlink_metadata(p).map(|m| m.is_file()).unwrap_or(false) {
            assert!(exe_is_root_installed(p));
        }
    }
}
