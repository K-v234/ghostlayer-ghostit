//! Certificate helper for endpoints that renew by signing request (see src/pki.rs and scripts/windows/renew_cert.ps1).
//!   ghostit-pki csr --key-out FILE --csr-out FILE
//!   ghostit-pki check-cert --cert FILE --key FILE --ca FILE --uri URI [--min-days N]
//!   ghostit-pki days-left --cert FILE
//!   ghostit-pki verify-release --manifest FILE --bundle FILE --anchor FILE [--min-serial N] --file NAME=PATH [--file NAME=PATH ...]
//!       checks a signed release (scripts/release/sign_release.py): signature, expiry, no rollback, and the SHA-256 of each file
//! Exit code 0 means success; any problem prints one line starting "ERROR" and exits 1. It never prints key material.
use std::io::Write;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn need(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("missing {name}"))
}

fn run(args: &[String]) -> Result<String, String> {
    match args.first().map(|s| s.as_str()) {
        Some("csr") => {
            let (kf, cf) = (need(args, "--key-out")?, need(args, "--csr-out")?);
            let (key, csr) = ghostit_control::pki::generate_csr()?;
            // create_new: never overwrite a key that may be in use
            for (path, text) in [(&kf, &key), (&cf, &csr)] {
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
                let mut f = opts.open(path).map_err(|e| format!("cannot create {path}: {e}"))?;
                f.write_all(text.as_bytes()).map_err(|e| format!("cannot write {path}: {e}"))?;
            }
            Ok(format!("new key written to {kf}, signing request written to {cf}"))
        }
        Some("check-cert") => {
            let rd = |n: &str| -> Result<Vec<u8>, String> {
                let p = need(args, n)?;
                std::fs::read(&p).map_err(|e| format!("cannot read {p}: {e}"))
            };
            let min_days = arg(args, "--min-days").map(|v| v.parse::<i64>().map_err(|_| "bad --min-days".to_string())).transpose()?.unwrap_or(7);
            let key = String::from_utf8(rd("--key")?).map_err(|_| "key is not text".to_string())?;
            let s = ghostit_control::pki::check_cert(&rd("--cert")?, &key, &rd("--ca")?, &need(args, "--uri")?, min_days, now())?;
            Ok(format!("OK serial={} days_left={}", s.serial_hex, s.days_left))
        }
        Some("days-left") => {
            let p = need(args, "--cert")?;
            let d = ghostit_control::pki::days_left(&std::fs::read(&p).map_err(|e| format!("cannot read {p}: {e}"))?, now())?;
            Ok(format!("{d}"))
        }
        Some("verify-release") => {
            use sha2::{Digest, Sha256};
            let rd = |n: &str| -> Result<Vec<u8>, String> {
                let p = need(args, n)?;
                std::fs::read(&p).map_err(|e| format!("cannot read {p}: {e}"))
            };
            let anchor = ghostit_control::envelope::parse_anchor(&String::from_utf8(rd("--anchor")?).map_err(|_| "anchor is not text".to_string())?)?;
            let bundle = String::from_utf8(rd("--bundle")?).map_err(|_| "signature file is not text".to_string())?;
            let min_serial = arg(args, "--min-serial").map(|v| v.parse::<u64>().map_err(|_| "bad --min-serial".to_string())).transpose()?.unwrap_or(0);
            let mut files = Vec::new();
            for (i, a) in args.iter().enumerate() {
                if a == "--file" {
                    let spec = args.get(i + 1).ok_or("--file needs NAME=PATH")?;
                    let (name, path) = spec.split_once('=').ok_or("--file needs NAME=PATH")?;
                    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
                    files.push((name.to_string(), hex::encode(Sha256::digest(&bytes))));
                }
            }
            let r = ghostit_control::release::verify_release(&rd("--manifest")?, &bundle, &anchor, chrono::Utc::now(), min_serial, &files)?;
            Ok(format!("OK serial={} version={} files={}", r.serial, r.version, r.files))
        }
        _ => Err("usage: ghostit-pki csr|check-cert|days-left|verify-release (see the header of agent/control/src/bin/ghostit-pki.rs)".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(m) => println!("{m}"),
        Err(e) => {
            println!("ERROR {e}");
            std::process::exit(1);
        }
    }
}
