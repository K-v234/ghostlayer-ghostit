//! Windows sidecar: accepts the C++ ETW collector's JSON lines on loopback,
//! normalizes them to the keys the sender's mapper understands, and pushes them
//! into the durable outbox (delivered over mTLS gRPC by ghostit_sender::sender).
use ghostit_sender::{mapper, outbox::Outbox};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

pub const MAX_LINE: u64 = 65536;

#[derive(Debug, PartialEq)]
pub enum Skip {
    Heartbeat,
    Invalid,
}

#[derive(Debug, Default, PartialEq)]
pub struct Stats {
    pub accepted: u64,
    pub heartbeats: u64,
    pub invalid: u64,
    pub failed: u64,
    pub oversize: bool,
}

/// Collector JSON -> mapper-friendly JSON.
pub fn normalize(line: &str) -> Result<Value, Skip> {
    let v: Value = serde_json::from_str(line.trim()).map_err(|_| Skip::Invalid)?;
    let mut m = match v {
        Value::Object(m) => m,
        _ => return Err(Skip::Invalid),
    };
    let ty = m.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    if ty == "heartbeat" {
        return Err(Skip::Heartbeat);
    }
    if ty.is_empty() {
        return Err(Skip::Invalid);
    }
    m.remove("type");
    if let Some(ts) = m.remove("ts") {
        if ts.as_f64().is_some() {
            m.insert("timestamp".into(), ts); // nanoseconds; the mapper detects the scale
        }
    }
    if m.get("priority").and_then(Value::as_str) == Some("critical") {
        m.insert("severity".into(), Value::String("critical".into()));
    }
    if ty == "process_exec" || ty == "process_exit" {
        if let Some(p) = m.get("path").cloned() {
            m.insert("exe".into(), p);
        }
    }
    m.insert("event_type".into(), Value::String(ty));
    Ok(Value::Object(m))
}

/// Reads one connection to the end. The first line is the legacy API-key line
/// (anything not starting with '{') and is discarded; loopback is the trust boundary.
pub async fn handle_conn<R: AsyncRead + Unpin>(r: R, outbox: &Outbox) -> Stats {
    let mut rd = BufReader::new(r);
    let mut st = Stats::default();
    let mut first = true;
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = match (&mut rd).take(MAX_LINE).read_line(&mut buf).await {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if !buf.ends_with('\n') && n as u64 >= MAX_LINE {
            st.oversize = true;
            break;
        }
        let line = buf.trim();
        if line.is_empty() {
            continue;
        }
        if first {
            first = false;
            if !line.starts_with('{') {
                continue;
            }
        }
        match normalize(line) {
            Ok(ev) => {
                let critical = mapper::is_critical(&ev);
                // push_with can fsync: keep it off the async worker threads where the runtime allows it.
                let multi = matches!(
                    tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()),
                    Ok(tokio::runtime::RuntimeFlavor::MultiThread)
                );
                let res = if multi {
                    tokio::task::block_in_place(|| outbox.push_with(ev, critical))
                } else {
                    outbox.push_with(ev, critical)
                };
                match res {
                    Ok(_) => st.accepted += 1,
                    Err(e) => {
                        eprintln!("ghostit-winsidecar: outbox write failed: {e}");
                        st.failed += 1;
                    }
                }
            }
            Err(Skip::Heartbeat) => st.heartbeats += 1,
            Err(Skip::Invalid) => st.invalid += 1,
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_and_garbage_are_skipped() {
        assert_eq!(normalize(r#"{"type":"heartbeat","agent":"windows-c9","ts":1}"#), Err(Skip::Heartbeat));
        assert_eq!(normalize("not json"), Err(Skip::Invalid));
        assert_eq!(normalize("[1,2]"), Err(Skip::Invalid));
        assert_eq!(normalize(r#"{"pid":4}"#), Err(Skip::Invalid));
    }

    #[test]
    fn process_event_is_normalized() {
        let v = normalize(r#"{"ts":1790000000123456789,"pid":4,"ppid":1,"type":"process_exec","priority":"medium","comm":"cmd.exe","path":"C:\\Windows\\cmd.exe","machine_id":"WIN1","agent":"windows-c9"}"#).unwrap();
        assert_eq!(v["event_type"], "process_exec");
        assert_eq!(v["exe"], "C:\\Windows\\cmd.exe");
        assert!(v.get("type").is_none() && v.get("ts").is_none());
        assert!(v["timestamp"].as_f64().unwrap() > 1e17);
        assert!(!mapper::is_critical(&v));
    }

    #[test]
    fn critical_priority_takes_the_critical_lane() {
        let v = normalize(r#"{"ts":1,"type":"file_write","priority":"critical","path":"C:\\x"}"#).unwrap();
        assert!(mapper::is_critical(&v));
        let v = normalize(r#"{"ts":1,"type":"canary_hit","priority":"critical"}"#).unwrap();
        assert!(mapper::is_critical(&v));
    }

    #[tokio::test]
    async fn connection_discards_key_line_and_counts() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let data = b"some-api-key\n{\"ts\":1790000000000000000,\"type\":\"net_connect\",\"pid\":9,\"daddr\":\"10.0.0.1\",\"dport\":443}\n{\"type\":\"heartbeat\",\"ts\":2}\nbroken\n\n{\"ts\":1790000000000000001,\"type\":\"file_write\",\"priority\":\"critical\"}\n";
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st, Stats { accepted: 2, heartbeats: 1, invalid: 1, failed: 0, oversize: false });
        assert_eq!(ob.len(), 2);
    }

    #[tokio::test]
    async fn event_first_line_is_not_swallowed_as_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let data = b"{\"ts\":1790000000000000000,\"type\":\"process_exit\",\"pid\":1}\n";
        let st = handle_conn(&data[..], &ob).await;
        assert_eq!(st.accepted, 1);
    }

    #[tokio::test]
    async fn oversize_line_closes_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let ob = Outbox::open(dir.path(), "win-test").unwrap();
        let mut data = b"key\n{\"type\":\"file_write\",\"path\":\"".to_vec();
        data.extend(std::iter::repeat(b'A').take(70000));
        data.extend(b"\"}\n{\"ts\":1,\"type\":\"file_open\"}\n");
        let st = handle_conn(&data[..], &ob).await;
        assert!(st.oversize);
        assert_eq!(st.accepted, 0);
        assert_eq!(ob.len(), 0);
    }
}
