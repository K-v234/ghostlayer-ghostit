//! Test helper: prints what an outbox directory holds, as `distinct=<n> total=<m> min=<a> max=<b>` over the events' pid field.
//! usage: ack_dump <outbox-dir>
use ghostit_sender::outbox::Outbox;
use std::collections::BTreeSet;
use std::path::Path;

fn main() {
    let dir = std::env::args().nth(1).expect("dir");
    let ob = Outbox::open(Path::new(&dir), "win-test").expect("outbox");
    let recs = ob.peek_batch(100_000_000);
    let pids: Vec<u64> = recs.iter().filter_map(|r| r.event.get("pid").and_then(|v| v.as_u64())).collect();
    let set: BTreeSet<u64> = pids.iter().copied().collect();
    println!("distinct={} total={} min={} max={}", set.len(), pids.len(), set.iter().next().copied().unwrap_or(0), set.iter().next_back().copied().unwrap_or(0));
    // The 1..=N check is done by the harness through this list of missing numbers below a given bound.
    if let Some(n) = std::env::args().nth(2).and_then(|x| x.parse::<u64>().ok()) {
        let missing: Vec<u64> = (1..=n).filter(|p| !set.contains(p)).take(20).collect();
        println!("missing={:?}", missing);
    }
}
