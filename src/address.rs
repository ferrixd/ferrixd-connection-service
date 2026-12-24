//! Addresses: which are public, and who sent a request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is a public address: the service connects to addresses that
/// somebody else chose, and must not be used to reach an internal network.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 88 && c == 99) // former 6to4 relays
        || (a == 198 && (18..20).contains(&b))) // benchmarks
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    // Global unicast only. What translates to IPv4 (NAT64, 6to4, Teredo) is
    // not needed to reach a server, and could lead to a private address.
    (seg[0] & 0xe000) == 0x2000
        && !((seg[0] == 0x2001 && seg[1] < 0x0200) // IETF protocol assignments
            || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
            || seg[0] == 0x2002 // 6to4
            || (seg[0] == 0x3fff && seg[1] < 0x1000)) // documentation
}

/// The address without its last bits: what one person controls.
#[must_use]
pub fn network(ip: IpAddr, v4: u32, v6: u32) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let mask = u32::MAX.checked_shl(32 - v4).unwrap_or(0);
            Ipv4Addr::from_bits(ip.to_bits() & mask).into()
        }
        IpAddr::V6(ip) => {
            let mask = u128::MAX.checked_shl(128 - v6).unwrap_or(0);
            Ipv6Addr::from_bits(ip.to_bits() & mask).into()
        }
    }
}

/// Who sent a request: the peer, or behind a trusted proxy the last address in
/// `X-Forwarded-For` that is not a trusted proxy itself. What stands before
/// that is only claimed by the sender.
#[must_use]
pub fn client(peer: IpAddr, forwarded: &[&str], trusted: &[IpAddr]) -> IpAddr {
    let peer = peer.to_canonical();
    let mut client = peer;
    if !trusted.contains(&peer) {
        return client;
    }
    let hops = forwarded.iter().flat_map(|h| h.split(','));
    for hop in hops.collect::<Vec<_>>().into_iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        client = ip.to_canonical();
        if !trusted.contains(&client) {
            break;
        }
    }
    client
}

/// `host:port` with a port above 0; an IPv6 address stands in brackets.
#[must_use]
pub fn split_host_port(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let port = port.parse().ok().filter(|p| *p > 0)?;
    if let Some(v6) = host.strip_prefix('[') {
        let v6 = v6.strip_suffix(']')?;
        return v6.parse::<Ipv6Addr>().ok().map(|_| (v6, port));
    }
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let name = host.strip_suffix('.').unwrap_or(host);
    (name.len() <= 253 && name.split('.').all(label)).then_some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_are_public() {
        for public in [
            "1.1.1.1",
            "192.88.98.1",
            "2a00:1450::1",
            "::ffff:8.8.8.8",
            "2606:4700::1",
        ] {
            assert!(is_public(ip(public)), "{public}");
        }
        for other in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:db8::1",
            "2001::1",
            "::7f00:1",
        ] {
            assert!(!is_public(ip(other)), "{other}");
        }
    }

    #[test]
    fn networks() {
        assert_eq!(network(ip("203.0.113.9"), 24, 48), ip("203.0.113.0"));
        assert_eq!(network(ip("2a00:1:2:3::9"), 24, 48), ip("2a00:1:2::"));
        assert_eq!(network(ip("::ffff:203.0.113.9"), 32, 64), ip("203.0.113.9"));
    }

    #[test]
    fn forwarded_addresses_count_only_from_a_trusted_proxy() {
        let trusted = [ip("127.0.0.1"), ip("10.0.0.2")];
        let of = |peer: &str, headers: &[&str]| client(ip(peer), headers, &trusted).to_string();
        assert_eq!(of("9.9.9.9", &["1.1.1.1"]), "9.9.9.9");
        assert_eq!(of("127.0.0.1", &["6.6.6.6, 1.1.1.1"]), "1.1.1.1");
        assert_eq!(
            of("127.0.0.1", &["6.6.6.6", "1.1.1.1, 10.0.0.2"]),
            "1.1.1.1"
        );
        assert_eq!(of("::ffff:127.0.0.1", &["1.1.1.1"]), "1.1.1.1");
        assert_eq!(of("127.0.0.1", &["1.1.1.1, nonsense"]), "127.0.0.1");
        assert_eq!(of("127.0.0.1", &[]), "127.0.0.1");
    }

    #[test]
    fn hosts_and_ports() {
        assert_eq!(
            split_host_port("irc.example.org:6697"),
            Some(("irc.example.org", 6697))
        );
        assert_eq!(split_host_port("[2a00::1]:6697"), Some(("2a00::1", 6697)));
        for bad in [
            "irc.example.org",
            "a:0",
            "a:70000",
            ":1",
            "a b:1",
            "a/b:1",
            "u@h:1",
            "2a00::1:6697",
            "a..b:1",
            "<b>:1",
        ] {
            assert_eq!(split_host_port(bad), None, "{bad}");
        }
    }
}
