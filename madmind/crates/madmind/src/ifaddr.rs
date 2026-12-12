//! IPv4 addresses of interfaces by name (rtnetlink, an RTM_GETADDR dump),
//! for the services that listen on chosen interfaces (DNS).

use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

use netlink_sys::protocols::NETLINK_ROUTE;

use crate::nl::{self, Msg, NLM_F_DUMP, Nl};

const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const AF_INET: u8 = 2;

/// The index of interface `name` (`<net>/<name>/ifindex`), None when it is
/// not there.
fn index_of(net: &Path, name: &str) -> Option<u32> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return None;
    }
    std::fs::read_to_string(net.join(name).join("ifindex")).ok()?.trim().parse().ok()
}

/// (interface index, address) of an RTM_NEWADDR payload, IPv4 only.
fn parse(p: &[u8]) -> Option<(u32, Ipv4Addr)> {
    if *p.first()? != AF_INET {
        return None;
    }
    let index = nl::ne32(p.get(4..8)?)?;
    let (mut local, mut address) = (None, None);
    for (k, v) in nl::attrs(p.get(8..)?) {
        let a = <[u8; 4]>::try_from(v).ok().map(Ipv4Addr::from);
        match k {
            IFA_LOCAL => local = a,
            IFA_ADDRESS => address = a,
            _ => {}
        }
    }
    Some((index, local.or(address)?))
}

/// The addresses of `found` on the interfaces `wanted`, in the order of the
/// interfaces then of the dump, each once.
fn pick(wanted: &[u32], found: &[(u32, Ipv4Addr)]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for i in wanted {
        for (_, a) in found.iter().filter(|(j, _)| j == i) {
            if !out.contains(a) {
                out.push(*a);
            }
        }
    }
    out
}

/// The IPv4 addresses of the interfaces named (`net`: /sys/class/net).
/// An interface that is not there, or has no IPv4 address, gives none.
pub fn ipv4_of(net: &Path, names: &[String]) -> io::Result<Vec<Ipv4Addr>> {
    let wanted: Vec<u32> = names.iter().filter_map(|n| index_of(net, n)).collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut rt = Nl::new(NETLINK_ROUTE)?;
    let replies = rt.call(Msg::new(RTM_GETADDR, NLM_F_DUMP, &[AF_INET, 0, 0, 0, 0, 0, 0, 0]))?;
    let found: Vec<(u32, Ipv4Addr)> =
        replies.iter().filter(|r| r.kind == RTM_NEWADDR).filter_map(|r| parse(&r.payload)).collect();
    Ok(pick(&wanted, &found))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(family: u8, index: u32, attrs: &[(u16, [u8; 4])]) -> Vec<u8> {
        let mut p = vec![family, 24, 0, 0];
        p.extend_from_slice(&index.to_ne_bytes());
        for (k, v) in attrs {
            p.extend_from_slice(&8u16.to_ne_bytes());
            p.extend_from_slice(&k.to_ne_bytes());
            p.extend_from_slice(v);
        }
        p
    }

    #[test]
    fn reads_ipv4_addresses() {
        let both = payload(AF_INET, 3, &[(IFA_ADDRESS, [10, 0, 0, 9]), (IFA_LOCAL, [10, 0, 0, 1])]);
        assert_eq!(parse(&both), Some((3, Ipv4Addr::new(10, 0, 0, 1))));
        let only = payload(AF_INET, 4, &[(IFA_ADDRESS, [192, 0, 2, 1])]);
        assert_eq!(parse(&only), Some((4, Ipv4Addr::new(192, 0, 2, 1))));
        assert_eq!(parse(&payload(10, 3, &[(IFA_ADDRESS, [1, 2, 3, 4])])), None);
        assert_eq!(parse(&[2, 24]), None);
    }

    #[test]
    fn picks_in_order_once() {
        let a = |x| Ipv4Addr::new(10, 0, 0, x);
        let found = [(2, a(1)), (3, a(2)), (2, a(3)), (3, a(2))];
        assert_eq!(pick(&[3, 2], &found), vec![a(2), a(1), a(3)]);
        assert_eq!(pick(&[9], &found), vec![]);
    }

    #[test]
    fn absent_interfaces_give_nothing() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let names = ["gone0".to_owned(), "../lo".to_owned(), String::new()];
        assert_eq!(ipv4_of(dir.path(), &names).ok(), Some(vec![]));
    }

    #[test]
    fn loopback_from_the_kernel() {
        let got = ipv4_of(Path::new("/sys/class/net"), &["lo".to_owned()]).unwrap_or_default();
        assert!(got.contains(&Ipv4Addr::LOCALHOST), "{got:?}");
    }
}
