//! Blocked packets (madmind-api `blocked`): the NFLOG group the firewall's
//! log rules send to, read over netlink (NETLINK_NETFILTER, subsystem ULOG),
//! kept in a ring buffer numbered from 1 at each start, read by the backend
//! with a cursor (`blocked_read`).
//!
//! The listener is a thread of its own (blocking socket); it binds the group
//! again after an error, every 30 s. Only packets whose prefix is ours
//! (`MB <key> `) are kept; 128 bytes of each are enough for the headers.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use madmind_api::blocked::{BlockedPacket, BlockedRead, BlockedReadReply, RING_SIZE, key_of};
use madmind_api::firewall::NFLOG_GROUP;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};
use tracing::{info, warn};

use crate::ct::{align4, attrs, be16, be32, be64};
use crate::events;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const ENOBUFS: i32 = 105;

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
// enum nfulnl_attr_config
const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_NLBUFSIZ: u16 = 3;
const NFULA_CFG_TIMEOUT: u16 = 4;
const NFULA_CFG_QTHRESH: u16 = 5;
// enum nfulnl_msg_config_cmds
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_CFG_CMD_UNBIND: u8 = 2;
const NFULNL_COPY_PACKET: u8 = 2;
// enum nfulnl_attr_type
const NFULA_TIMESTAMP: u16 = 3;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;

/// Bytes of each packet copied to madmind: IP and transport headers.
const COPY_RANGE: u32 = 128;
const RETRY: Duration = Duration::from_secs(30);

// --- Ring ----------------------------------------------------------------------

struct Ring {
    boot: String,
    next: u64,
    packets: VecDeque<BlockedPacket>,
    size: usize,
    kernel_lost: u64,
    error: Option<String>,
}

impl Ring {
    fn new(size: usize) -> Self {
        Ring { boot: events::boot_id(), next: 1, packets: VecDeque::new(), size, kernel_lost: 0, error: None }
    }

    fn push(&mut self, mut p: BlockedPacket) {
        p.seq = self.next;
        self.next += 1;
        if self.packets.len() >= self.size {
            self.packets.pop_front();
        }
        self.packets.push_back(p);
    }

    fn read(&self, req: &BlockedRead) -> BlockedReadReply {
        let after = if req.boot.as_deref() == Some(self.boot.as_str()) { req.after } else { 0 };
        let first = self.packets.front().map_or(self.next, |p| p.seq);
        let lost = first.saturating_sub(after + 1);
        let packets: Vec<BlockedPacket> =
            self.packets.iter().filter(|p| p.seq > after).take(req.limit()).cloned().collect();
        let next = packets.last().map_or(after.min(self.next - 1), |p| p.seq);
        BlockedReadReply {
            boot: self.boot.clone(),
            packets,
            next,
            lost,
            kernel_lost: self.kernel_lost,
            error: self.error.clone(),
        }
    }
}

fn ring() -> &'static Mutex<Ring> {
    static RING: OnceLock<Mutex<Ring>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(Ring::new(RING_SIZE)))
}

fn with_ring<T>(f: impl FnOnce(&mut Ring) -> T) -> T {
    f(&mut ring().lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

pub fn read(req: &BlockedRead) -> BlockedReadReply {
    with_ring(|r| r.read(req))
}

// --- Messages ------------------------------------------------------------------

/// A configuration message of the log group: header, nfgenmsg, attributes.
fn config(seq: u32, family: u8, attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG).to_ne_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    // nfgenmsg: family, version 0, res_id = the group (big-endian)
    buf.push(family);
    buf.push(0);
    buf.extend_from_slice(&NFLOG_GROUP.to_be_bytes());
    for (kind, data) in attrs {
        buf.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(data);
        buf.resize(align4(buf.len()), 0);
    }
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

/// The messages that bind the group: unbind a stale binding (ignored),
/// bind, copy the headers, hand packets over at once.
fn bind_requests() -> Vec<(Vec<u8>, bool)> {
    let mut mode = COPY_RANGE.to_be_bytes().to_vec();
    mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
    vec![
        (config(1, 0, &[(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_UNBIND])]), false),
        (config(2, 0, &[(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND])]), true),
        (
            config(
                3,
                0,
                &[
                    (NFULA_CFG_MODE, &mode),
                    (NFULA_CFG_NLBUFSIZ, &65_536u32.to_be_bytes()),
                    (NFULA_CFG_QTHRESH, &16u32.to_be_bytes()),
                    // hundredths of a second
                    (NFULA_CFG_TIMEOUT, &20u32.to_be_bytes()),
                ],
            ),
            true,
        ),
    ]
}

/// One packet message of the group: (prefix, attributes we read).
struct Raw<'a> {
    prefix: &'a str,
    ts: Option<u64>,
    iif: Option<u32>,
    oif: Option<u32>,
    payload: &'a [u8],
}

fn raw(data: &[u8]) -> Option<Raw<'_>> {
    let mut out = Raw { prefix: "", ts: None, iif: None, oif: None, payload: &[] };
    for (kind, d) in attrs(data) {
        match kind {
            NFULA_PREFIX => {
                let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                out.prefix = std::str::from_utf8(&d[..end]).ok()?;
            }
            NFULA_TIMESTAMP => {
                let (sec, usec) = (be64(d)?, be64(d.get(8..)?)?);
                out.ts = Some(sec.saturating_mul(1000).saturating_add(usec / 1000));
            }
            NFULA_IFINDEX_INDEV => out.iif = be32(d),
            NFULA_IFINDEX_OUTDEV => out.oif = be32(d),
            NFULA_PAYLOAD => out.payload = d,
            _ => {}
        }
    }
    Some(out)
}

/// The IP and transport headers of a copied packet into `p`.
fn headers(d: &[u8], p: &mut BlockedPacket) -> Option<()> {
    let (mut proto, l4) = match d.first()? >> 4 {
        4 => {
            let ihl = usize::from(d.first()? & 0x0f) * 4;
            let o: [u8; 4] = d.get(12..16)?.try_into().ok()?;
            let t: [u8; 4] = d.get(16..20)?.try_into().ok()?;
            p.family = 4;
            p.len = u32::from(be16(d.get(2..)?)?);
            p.src = Ipv4Addr::from(o).to_string();
            p.dst = Ipv4Addr::from(t).to_string();
            let fragment = be16(d.get(6..)?)? & 0x1fff != 0;
            (*d.get(9)?, if fragment { None } else { d.get(ihl..) })
        }
        6 => {
            let o: [u8; 16] = d.get(8..24)?.try_into().ok()?;
            let t: [u8; 16] = d.get(24..40)?.try_into().ok()?;
            p.family = 6;
            p.len = u32::from(be16(d.get(4..)?)?) + 40;
            p.src = Ipv6Addr::from(o).to_string();
            p.dst = Ipv6Addr::from(t).to_string();
            (*d.get(6)?, d.get(40..))
        }
        _ => return None,
    };
    let mut l4 = l4;
    // IPv6 extension headers: hop-by-hop, routing, destination options, fragment
    if p.family == 6 {
        for _ in 0..8 {
            let Some(h) = l4 else { break };
            match proto {
                0 | 43 | 60 => {
                    let len = (usize::from(*h.get(1)?) + 1) * 8;
                    proto = *h.first()?;
                    l4 = h.get(len..);
                }
                44 => {
                    proto = *h.first()?;
                    let offset = be16(h.get(2..)?)? & 0xfff8;
                    l4 = if offset == 0 { h.get(8..) } else { None };
                }
                _ => break,
            }
        }
    }
    p.proto = proto;
    let Some(h) = l4 else { return Some(()) };
    match proto {
        6 => {
            p.sport = be16(h);
            p.dport = h.get(2..).and_then(be16);
            p.tcp_flags = h.get(13).map(|&f| tcp_flags(f));
        }
        17 | 132 | 136 => {
            p.sport = be16(h);
            p.dport = h.get(2..).and_then(be16);
        }
        1 | 58 => {
            p.icmp_type = h.first().copied();
            p.icmp_code = h.get(1).copied();
        }
        _ => {}
    }
    Some(())
}

fn tcp_flags(f: u8) -> String {
    [(0x02, 'S'), (0x01, 'F'), (0x04, 'R'), (0x08, 'P'), (0x10, 'A'), (0x20, 'U')]
        .into_iter()
        .filter(|(bit, _)| f & bit != 0)
        .map(|(_, c)| c)
        .collect()
}

/// A packet of the group, or None when it is not ours or unreadable.
fn packet(data: &[u8], names: &mut Names) -> Option<BlockedPacket> {
    let r = raw(data)?;
    let rule = key_of(r.prefix)?.to_string();
    let mut p = BlockedPacket {
        seq: 0,
        ts: r.ts.unwrap_or_else(now_ms),
        rule,
        iif: r.iif.and_then(|i| names.name(i)),
        oif: r.oif.and_then(|i| names.name(i)),
        family: 0,
        proto: 0,
        src: String::new(),
        dst: String::new(),
        sport: None,
        dport: None,
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        len: 0,
    };
    headers(r.payload, &mut p)?;
    Some(p)
}

enum Reply {
    Ack(i32),
    Packets,
}

/// The messages of one datagram: packets into `out`, the last ack's code.
fn datagram(mut buf: &[u8], names: &mut Names, out: &mut Vec<BlockedPacket>) -> Reply {
    let mut reply = Reply::Packets;
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < NLMSG_HDRLEN || len > buf.len() {
            break;
        }
        let payload = &buf[NLMSG_HDRLEN..len];
        if kind == NLMSG_ERROR {
            let code = payload.get(..4).map_or(-1, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
            reply = Reply::Ack(code);
        } else if kind == (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET
            && payload.len() >= 4
            && let Some(p) = packet(&payload[4..], names)
        {
            out.push(p);
        }
        buf = &buf[align4(len).min(buf.len())..];
    }
    reply
}

// --- Interface names -----------------------------------------------------------

/// ifindex → name from /sys/class/net, read again on a miss (at most every 5 s).
struct Names {
    map: HashMap<u32, String>,
    read: Option<Instant>,
}

impl Names {
    fn name(&mut self, index: u32) -> Option<String> {
        if index == 0 {
            return None;
        }
        if !self.map.contains_key(&index) && self.read.is_none_or(|t| t.elapsed() > Duration::from_secs(5)) {
            self.map = read_names();
            self.read = Some(Instant::now());
        }
        Some(self.map.get(&index).cloned().unwrap_or_else(|| format!("if{index}")))
    }
}

fn read_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/net") else { return map };
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Ok(s) = std::fs::read_to_string(entry.path().join("ifindex"))
            && let Ok(i) = s.trim().parse()
        {
            map.insert(i, name);
        }
    }
    map
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// --- Listener ------------------------------------------------------------------

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(-code)
}

/// Bind the group and read it until an error.
fn listen() -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_NETFILTER)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    let _ = socket.set_rx_buf_sz(4i32 << 20);
    let mut names = Names { map: read_names(), read: Some(Instant::now()) };
    let mut ignored = Vec::new();
    for (msg, checked) in bind_requests() {
        socket.send(&msg, 0)?;
        loop {
            let (buf, _) = socket.recv_from_full()?;
            if let Reply::Ack(code) = datagram(&buf, &mut names, &mut ignored) {
                if checked && code != 0 {
                    return Err(errno(code));
                }
                break;
            }
        }
    }
    with_ring(|r| r.error = None);
    info!(group = NFLOG_GROUP, "blocked packets: reading the log group");
    loop {
        let (buf, _) = match socket.recv_from_full() {
            Ok(r) => r,
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                with_ring(|r| r.kernel_lost += 1);
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut packets = Vec::new();
        datagram(&buf, &mut names, &mut packets);
        if !packets.is_empty() {
            with_ring(|r| packets.into_iter().for_each(|p| r.push(p)));
        }
    }
}

/// The listener thread; it binds again after an error.
pub fn spawn() {
    let started = std::thread::Builder::new().name("nflog".into()).spawn(|| {
        let mut reported = false;
        loop {
            if let Err(e) = listen() {
                let message = format!("blocked packets: log group {NFLOG_GROUP} not readable: {e}");
                with_ring(|r| r.error = Some(e.to_string()));
                if !reported {
                    events::system(
                        events::Level::Warning,
                        "firewall.blocked_log_failed",
                        None,
                        message,
                        events::data([("error", &e.to_string())]),
                    );
                    reported = true;
                } else {
                    warn!("{message}");
                }
            }
            std::thread::sleep(RETRY);
        }
    });
    if let Err(e) = started {
        with_ring(|r| r.error = Some(e.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut b = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(data);
        b.resize(align4(b.len()), 0);
        b
    }

    fn message(prefix: &str, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 1];
        body.extend(attr(NFULA_PREFIX, format!("{prefix}\0").as_bytes()));
        let mut ts = 1_700_000_000u64.to_be_bytes().to_vec();
        ts.extend_from_slice(&250_000u64.to_be_bytes());
        body.extend(attr(NFULA_TIMESTAMP, &ts));
        body.extend(attr(NFULA_IFINDEX_INDEV, &7u32.to_be_bytes()));
        body.extend(attr(NFULA_PAYLOAD, payload));
        let mut m = ((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET).to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend(body);
        m
    }

    fn tcp_syn_v4() -> Vec<u8> {
        let mut d = vec![0x45, 0, 0, 60, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 192, 168, 1, 1];
        d.extend_from_slice(&40000u16.to_be_bytes());
        d.extend_from_slice(&22u16.to_be_bytes());
        d.extend_from_slice(&[0; 9]);
        d.push(0x02);
        d.extend_from_slice(&[0; 6]);
        d
    }

    fn names() -> Names {
        Names { map: HashMap::from([(7, "wan0".to_string())]), read: Some(Instant::now()) }
    }

    #[test]
    fn tcp_packet_read() {
        let mut out = Vec::new();
        let mut buf = message("MB ID_42 ", &tcp_syn_v4());
        // a packet of someone else's prefix in the same datagram is skipped
        buf.extend(message("other ", &tcp_syn_v4()));
        assert!(matches!(datagram(&buf, &mut names(), &mut out), Reply::Packets));
        assert_eq!(out.len(), 1);
        let p = &out[0];
        assert_eq!((p.rule.as_str(), p.iif.as_deref(), p.oif.as_deref()), ("ID_42", Some("wan0"), None));
        assert_eq!((p.family, p.proto, p.src.as_str(), p.dst.as_str()), (4, 6, "10.0.0.2", "192.168.1.1"));
        assert_eq!((p.sport, p.dport, p.tcp_flags.as_deref(), p.len), (Some(40000), Some(22), Some("S"), 60));
        assert_eq!(p.ts, 1_700_000_000_250);
    }

    #[test]
    fn icmp_v6_and_fragments() {
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 58, 64];
        v6.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6.extend_from_slice(&[128, 0, 0, 0, 0, 0, 0, 0]);
        let mut p = BlockedPacket {
            seq: 0,
            ts: 0,
            rule: String::new(),
            iif: None,
            oif: None,
            family: 0,
            proto: 0,
            src: String::new(),
            dst: String::new(),
            sport: None,
            dport: None,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            len: 0,
        };
        assert!(headers(&v6, &mut p).is_some());
        assert_eq!((p.family, p.proto, p.src.as_str(), p.icmp_type, p.len), (6, 58, "fd00::1", Some(128), 48));
        // a later IPv4 fragment: addresses, no ports
        let mut frag = tcp_syn_v4();
        frag[6] = 0x00;
        frag[7] = 0x10;
        let mut q = p.clone();
        q.sport = None;
        assert!(headers(&frag, &mut q).is_some());
        assert_eq!((q.proto, q.sport, q.dst.as_str()), (6, None, "192.168.1.1"));
        // garbage
        assert!(headers(&[0x15, 0, 0], &mut q).is_none());
        assert_eq!(tcp_flags(0x12), "SA");
        assert_eq!(tcp_flags(0x11), "FA");
    }

    #[test]
    fn ack_and_bind_messages() {
        let mut ack = ((NLMSG_HDRLEN + 4) as u32).to_ne_bytes().to_vec();
        ack.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack.extend_from_slice(&[0; 10]);
        ack.extend_from_slice(&(-16i32).to_ne_bytes());
        assert!(matches!(datagram(&ack, &mut names(), &mut Vec::new()), Reply::Ack(-16)));
        let reqs = bind_requests();
        assert_eq!(reqs.len(), 3);
        // group 1 big-endian in res_id, the bind command as the attribute
        let bind = &reqs[1].0;
        assert_eq!(&bind[18..20], &NFLOG_GROUP.to_be_bytes());
        assert_eq!(u16::from_ne_bytes([bind[22], bind[23]]), NFULA_CFG_CMD);
        assert_eq!(bind[24], NFULNL_CFG_CMD_BIND);
    }

    #[test]
    fn ring_cursor() {
        let mut r = Ring::new(2);
        let mut out = Vec::new();
        for _ in 0..3 {
            datagram(&message("MB input ", &tcp_syn_v4()), &mut names(), &mut out);
        }
        out.into_iter().for_each(|p| r.push(p));
        let all = r.read(&BlockedRead::default());
        assert_eq!((all.packets.len(), all.next, all.lost), (2, 3, 1));
        let boot = Some(all.boot.clone());
        let none = r.read(&BlockedRead { boot, after: 3, max: None });
        assert_eq!((none.packets.len(), none.next, none.lost), (0, 3, 0));
    }
}
