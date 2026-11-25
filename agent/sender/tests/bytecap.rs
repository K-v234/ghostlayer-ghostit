use ghostit_sender::outbox::Outbox;
use serde_json::json;
fn big()->serde_json::Value{ json!({"x":"a".repeat(1000)}) }
#[test] fn cap_drops_standard_not_critical(){
 let d=std::env::temp_dir().join(format!("obt{}",uuid::Uuid::new_v4()));
 let o=Outbox::open(&d,"b").unwrap(); o.set_max_bytes(50_000);
 for _ in 0..200{ o.push_with(big(),false).unwrap(); }
 assert!(o.dropped()>0 && o.live_bytes()<70_000, "{} {}",o.dropped(),o.live_bytes());
 let n=o.len();
 let s=o.push_with(big(),true).unwrap(); assert!(s>0); assert_eq!(o.len(),n+1);
}
#[test] fn ack_frees_bytes_and_reopen_recomputes(){
 let d=std::env::temp_dir().join(format!("obt{}",uuid::Uuid::new_v4()));
 let o=Outbox::open(&d,"b").unwrap(); o.set_max_bytes(50_000);
 let mut last=0; for _ in 0..30{ last=o.push_with(big(),false).unwrap(); }
 let before=o.live_bytes(); o.ack_through("b",last/2+ (last-30)/2).unwrap();
 assert!(o.live_bytes()<before);
 let live=o.len(); let lb=o.live_bytes(); drop(o);
 let o2=Outbox::open(&d,"b").unwrap(); assert_eq!(o2.len(),live); assert_eq!(o2.live_bytes(),lb);
 o2.ack_through("b",u64::MAX).unwrap(); assert_eq!(o2.live_bytes(),0); assert_eq!(o2.len(),0);
 o2.set_max_bytes(50_000); assert!(o2.push_with(big(),false).unwrap()>0);
}
