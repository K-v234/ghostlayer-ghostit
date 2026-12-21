//! Windows Firewall rule set for network isolation (the Windows counterpart of the nftables table in isolation.rs).
//!
//! Why block rules and not "default policy = block": in Windows Firewall an enabled ALLOW rule (file sharing, remote desktop, any installed
//! application) still passes traffic when the default action is block, so a default-deny policy would not isolate the host. A BLOCK rule
//! wins over every allow rule. So isolation here is a set of block rules whose remote address is the COMPLEMENT of what must stay reachable:
//! the management addresses (control service, gateway, GHOST_ISOLATION_ALLOW), loopback and the few link-local ranges the network needs to
//! keep working. Nothing about the host's own firewall policy or rules is read, changed or restored; release deletes our rules by name.
//!
//! Rules (names fixed, all start with `GhostIT-Isolation`): per direction one rule for IPv4 (any protocol) and one each for IPv6 TCP and UDP.
//! ICMPv6 is deliberately left open: neighbour discovery needs it and it cannot be restricted by address without breaking the link.
//! Known limit, stated in the runbook: a DHCP lease renewal is unicast to the DHCP server and is blocked unless that server is in
//! GHOST_ISOLATION_ALLOW; isolation is limited to 24 h, normally far shorter than a lease.
use std::net::{Ipv4Addr, Ipv6Addr};

pub const PREFIX: &str = "GhostIT-Isolation";
const MAX_ENTRIES: usize = 32;
const MAX_REMOTEIP_CHARS: usize = 6000; // netsh refuses a command line above 8191 characters

/// Ranges that are never blocked, on top of the operator list: loopback, IPv4 link-local, multicast and broadcast (DHCP discover, mDNS),
/// IPv6 loopback, link-local and multicast (neighbour discovery, DHCPv6).
const BUILTIN_V4: &[&str] = &["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"];
const BUILTIN_V6: &[&str] = &["::1", "fe80::/10", "ff00::/8"];

fn parse4(s: &str) -> Result<(u32, u32), String> {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().map_err(|_| format!("bad_entry:{s}"))?),
        None => (s, 32),
    };
    if p > 32 {
        return Err(format!("bad_entry:{s}"));
    }
    let ip: u32 = a.parse::<Ipv4Addr>().map_err(|_| format!("bad_entry:{s}"))?.into();
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    Ok((ip & mask, ip | !mask))
}

fn parse6(s: &str) -> Result<(u128, u128), String> {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().map_err(|_| format!("bad_entry:{s}"))?),
        None => (s, 128),
    };
    if p > 128 {
        return Err(format!("bad_entry:{s}"));
    }
    let ip: u128 = a.parse::<Ipv6Addr>().map_err(|_| format!("bad_entry:{s}"))?.into();
    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
    Ok((ip & mask, ip | !mask))
}

/// Sort and merge overlapping or adjacent ranges.
fn merge<T: Ord + Copy + std::ops::Add<Output = T> + From<u8>>(mut v: Vec<(T, T)>) -> Vec<(T, T)> {
    v.sort();
    let mut out: Vec<(T, T)> = Vec::new();
    for (lo, hi) in v {
        if let Some(last) = out.last_mut() {
            if lo <= last.1 || last.1 + T::from(1) == lo {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

fn gaps4(allowed: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    let m = merge(allowed);
    let (mut out, mut next) = (Vec::new(), Some(0u32));
    for (lo, hi) in m {
        if let Some(n) = next {
            if lo > n {
                out.push((n, lo - 1));
            }
        }
        next = hi.checked_add(1);
    }
    if let Some(n) = next {
        out.push((n, u32::MAX));
    }
    out
}

fn gaps6(allowed: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    let m = merge(allowed);
    let (mut out, mut next) = (Vec::new(), Some(0u128));
    for (lo, hi) in m {
        if let Some(n) = next {
            if lo > n {
                out.push((n, lo - 1));
            }
        }
        next = hi.checked_add(1);
    }
    if let Some(n) = next {
        out.push((n, u128::MAX));
    }
    out
}

/// Ranges to BLOCK for each family, as netsh `remoteip` values.
pub fn blocked(allow: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    if allow.len() > MAX_ENTRIES {
        return Err("allow_list_too_large".into());
    }
    let mut a4: Vec<(u32, u32)> = Vec::new();
    let mut a6: Vec<(u128, u128)> = Vec::new();
    for b in BUILTIN_V4 {
        a4.push(parse4(b)?);
    }
    for b in BUILTIN_V6 {
        a6.push(parse6(b)?);
    }
    for e in allow {
        if e.contains(':') {
            a6.push(parse6(e)?);
        } else {
            a4.push(parse4(e)?);
        }
    }
    let f4 = |(lo, hi): (u32, u32)| if lo == hi { Ipv4Addr::from(lo).to_string() } else { format!("{}-{}", Ipv4Addr::from(lo), Ipv4Addr::from(hi)) };
    let f6 = |(lo, hi): (u128, u128)| if lo == hi { Ipv6Addr::from(lo).to_string() } else { format!("{}-{}", Ipv6Addr::from(lo), Ipv6Addr::from(hi)) };
    Ok((gaps4(a4).into_iter().map(f4).collect(), gaps6(a6).into_iter().map(f6).collect()))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    /// Arguments for `netsh advfirewall firewall add rule`, after `add rule`.
    pub args: Vec<String>,
}

/// The six rules for an allow list. Fails when the list cannot be expressed in one command line each.
pub fn rules(allow: &[String]) -> Result<Vec<Rule>, String> {
    let (v4, v6) = blocked(allow)?;
    let (v4, v6) = (v4.join(","), v6.join(","));
    if v4.len() > MAX_REMOTEIP_CHARS || v6.len() > MAX_REMOTEIP_CHARS {
        return Err("allow_list_too_large".into());
    }
    let mut out = Vec::new();
    for dir in ["in", "out"] {
        for (tag, proto, list) in [("v4", "any", &v4), ("v6tcp", "tcp", &v6), ("v6udp", "udp", &v6)] {
            let name = format!("{PREFIX}-{dir}-{tag}");
            let args = vec![
                format!("name={name}"),
                format!("dir={dir}"),
                "action=block".into(),
                "enable=yes".into(),
                "profile=any".into(),
                format!("protocol={proto}"),
                format!("remoteip={list}"),
            ];
            out.push(Rule { name, args });
        }
    }
    Ok(out)
}

pub fn rule_names() -> Vec<String> {
    ["in", "out"].iter().flat_map(|d| ["v4", "v6tcp", "v6udp"].iter().map(move |t| format!("{PREFIX}-{d}-{t}"))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complement_leaves_exactly_the_allowed_addresses_open() {
        let (v4, _) = blocked(&["192.168.154.130".into()]).unwrap();
        // every blocked range must exclude the management address and the builtin ranges, and cover everything else
        let ranges: Vec<(u32, u32)> = v4
            .iter()
            .map(|r| match r.split_once('-') {
                Some((a, b)) => (u32::from(a.parse::<Ipv4Addr>().unwrap()), u32::from(b.parse::<Ipv4Addr>().unwrap())),
                None => { let x = u32::from(r.parse::<Ipv4Addr>().unwrap()); (x, x) }
            })
            .collect();
        let blocked_ip = |ip: &str| { let x = u32::from(ip.parse::<Ipv4Addr>().unwrap()); ranges.iter().any(|(l, h)| x >= *l && x <= *h) };
        assert!(!blocked_ip("192.168.154.130"));
        assert!(!blocked_ip("127.0.0.1") && !blocked_ip("169.254.1.1") && !blocked_ip("224.0.0.251") && !blocked_ip("255.255.255.255"));
        assert!(blocked_ip("192.168.154.129") && blocked_ip("192.168.154.131") && blocked_ip("8.8.8.8") && blocked_ip("10.0.0.1"));
        assert!(blocked_ip("0.0.0.0") && blocked_ip("126.255.255.255") && blocked_ip("128.0.0.0") && blocked_ip("223.255.255.255"));
        assert!(blocked_ip("240.0.0.0") && blocked_ip("255.255.255.254"));
    }

    #[test]
    fn cidr_entries_and_overlaps_merge() {
        let (v4, _) = blocked(&["10.0.0.0/24".into(), "10.0.0.128/25".into(), "10.0.1.0/24".into()]).unwrap();
        let s = v4.join(",");
        assert!(s.contains("9.255.255.255") && s.contains("10.0.2.0"), "{s}");
        assert!(!s.contains("10.0.0.0-") && !s.contains("-10.0.1.255"), "{s}");
    }

    #[test]
    fn ipv6_complement_keeps_loopback_link_local_multicast_and_the_manager() {
        let (_, v6) = blocked(&["fd00::5".into()]).unwrap();
        let ranges: Vec<(u128, u128)> = v6
            .iter()
            .map(|r| match r.split_once('-') {
                Some((a, b)) => (u128::from(a.parse::<Ipv6Addr>().unwrap()), u128::from(b.parse::<Ipv6Addr>().unwrap())),
                None => { let x = u128::from(r.parse::<Ipv6Addr>().unwrap()); (x, x) }
            })
            .collect();
        let b = |ip: &str| { let x = u128::from(ip.parse::<Ipv6Addr>().unwrap()); ranges.iter().any(|(l, h)| x >= *l && x <= *h) };
        assert!(!b("fd00::5") && !b("::1") && !b("fe80::1") && !b("ff02::1:2"));
        assert!(b("fd00::6") && b("2001:db8::1") && b("::") && b("::2") && !b("ffff:ffff::1"));
    }

    #[test]
    fn six_named_rules_with_fixed_shape() {
        let r = rules(&["192.168.154.130".into()]).unwrap();
        assert_eq!(r.len(), 6);
        assert_eq!(r.iter().map(|x| x.name.clone()).collect::<Vec<_>>(), rule_names());
        for x in &r {
            assert!(x.name.starts_with(PREFIX));
            assert!(x.args.contains(&"action=block".to_string()) && x.args.contains(&"profile=any".to_string()) && x.args.contains(&"enable=yes".to_string()));
            assert!(x.args.iter().any(|a| a.starts_with("remoteip=")));
        }
        assert!(r[0].args.contains(&"dir=in".to_string()) && r[3].args.contains(&"dir=out".to_string()));
        assert!(r[1].args.contains(&"protocol=tcp".to_string()) && r[2].args.contains(&"protocol=udp".to_string()));
    }

    #[test]
    fn bad_or_oversized_lists_are_refused() {
        assert!(blocked(&["not-an-ip".into()]).is_err());
        assert!(blocked(&["10.0.0.0/33".into()]).is_err());
        let many: Vec<String> = (0..33).map(|i| format!("10.0.{i}.1")).collect();
        assert_eq!(blocked(&many), Err("allow_list_too_large".into()));
        // 32 scattered addresses still fit one command line
        let ok: Vec<String> = (0..32).map(|i| format!("10.{i}.0.1")).collect();
        assert!(rules(&ok).is_ok());
    }
}
