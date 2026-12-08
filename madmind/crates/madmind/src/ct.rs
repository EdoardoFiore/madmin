//! Connection tracking over ctnetlink (NETLINK_NETFILTER, subsystem
//! CTNETLINK): dump the IPv4 table, delete one entry by its original tuple
//! and kernel id.
//!
//! Messages are built and read here (a netlink header, the nfgenmsg, then
//! attributes); the socket is netlink-sys's. Multi-byte values inside
//! ctnetlink attributes are big-endian, the netlink headers host-endian.
//! Blocking: the callers run it in `spawn_blocking`.

use std::io;
use std::net::Ipv4Addr;

use madmind_api::sessions::{Session, SessionKey, TcpState, Tuple};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const AF_INET: u8 = 2;

// enum ctattr_type
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_TIMEOUT: u16 = 7;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;
// enum ctattr_tuple
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
// enum ctattr_ip
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
// enum ctattr_l4proto
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
// protoinfo
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
// counters
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;
// enum ip_conntrack_status
const IPS_SEEN_REPLY: u32 = 1 << 1;
const IPS_ASSURED: u32 = 1 << 2;
const IPS_OFFLOAD: u32 = 1 << 14;
const IPS_HW_OFFLOAD: u32 = 1 << 15;

#[cfg(test)]
const PROTO_TCP: u8 = 6;
#[cfg(test)]
const PROTO_UDP: u8 = 17;

pub(crate) const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

// --- Encoding ------------------------------------------------------------------

/// A netlink message under construction: header, nfgenmsg, attributes.
struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    fn new(kind: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // length, set by finish
        buf.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | kind).to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel
        // nfgenmsg: family, version 0, res_id 0 (big-endian)
        buf.extend_from_slice(&[AF_INET, 0, 0, 0]);
        Self { buf, nests: Vec::new() }
    }

    fn attr(&mut self, kind: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    fn begin(&mut self, kind: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    fn end(&mut self) -> &mut Self {
        if let Some(at) = self.nests.pop() {
            let len = (self.buf.len() - at) as u16;
            self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        }
        self
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn put_tuple(m: &mut Msg, kind: u16, proto: u8, t: &Tuple) {
    m.begin(kind);
    m.begin(CTA_TUPLE_IP).attr(CTA_IP_V4_SRC, &t.src.octets()).attr(CTA_IP_V4_DST, &t.dst.octets()).end();
    m.begin(CTA_TUPLE_PROTO).attr(CTA_PROTO_NUM, &[proto]);
    if let Some(p) = t.sport {
        m.attr(CTA_PROTO_SRC_PORT, &p.to_be_bytes());
    }
    if let Some(p) = t.dport {
        m.attr(CTA_PROTO_DST_PORT, &p.to_be_bytes());
    }
    if let Some(id) = t.icmp_id {
        m.attr(CTA_PROTO_ICMP_ID, &id.to_be_bytes());
    }
    if let Some(v) = t.icmp_type {
        m.attr(CTA_PROTO_ICMP_TYPE, &[v]);
    }
    if let Some(v) = t.icmp_code {
        m.attr(CTA_PROTO_ICMP_CODE, &[v]);
    }
    m.end();
    m.end();
}

/// Dump the IPv4 table.
pub fn dump_request(seq: u32) -> Vec<u8> {
    Msg::new(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, seq).finish()
}

/// Delete one entry: its original tuple, and its id so that a newer entry
/// with the same tuple is not touched.
pub fn delete_request(seq: u32, key: &SessionKey) -> Vec<u8> {
    let mut m = Msg::new(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, seq);
    put_tuple(&mut m, CTA_TUPLE_ORIG, key.proto, &key.orig);
    m.attr(CTA_ID, &key.id.to_be_bytes());
    if key.zone != 0 {
        m.attr(CTA_ZONE, &key.zone.to_be_bytes());
    }
    m.finish()
}

// --- Decoding ------------------------------------------------------------------

/// The attributes in `data`: (type without flags, payload).
pub(crate) fn attrs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let kind = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > data.len() {
            return None;
        }
        let payload = &data[4..len];
        data = &data[align4(len).min(data.len())..];
        Some((kind, payload))
    })
}

pub(crate) fn be16(d: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(..2)?.try_into().ok()?))
}

pub(crate) fn be32(d: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(..4)?.try_into().ok()?))
}

pub(crate) fn be64(d: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(d.get(..8)?.try_into().ok()?))
}

fn ipv4(d: &[u8]) -> Option<Ipv4Addr> {
    let o: [u8; 4] = d.get(..4)?.try_into().ok()?;
    Some(Ipv4Addr::from(o))
}

/// A tuple and its protocol number.
pub(crate) fn tuple(data: &[u8]) -> Option<(u8, Tuple)> {
    let (mut src, mut dst, mut proto) = (None, None, None);
    let mut t = Tuple {
        src: Ipv4Addr::UNSPECIFIED,
        dst: Ipv4Addr::UNSPECIFIED,
        sport: None,
        dport: None,
        icmp_type: None,
        icmp_code: None,
        icmp_id: None,
    };
    for (kind, payload) in attrs(data) {
        match kind {
            CTA_TUPLE_IP => {
                for (k, v) in attrs(payload) {
                    match k {
                        CTA_IP_V4_SRC => src = ipv4(v),
                        CTA_IP_V4_DST => dst = ipv4(v),
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (k, v) in attrs(payload) {
                    match k {
                        CTA_PROTO_NUM => proto = v.first().copied(),
                        CTA_PROTO_SRC_PORT => t.sport = be16(v),
                        CTA_PROTO_DST_PORT => t.dport = be16(v),
                        CTA_PROTO_ICMP_ID => t.icmp_id = be16(v),
                        CTA_PROTO_ICMP_TYPE => t.icmp_type = v.first().copied(),
                        CTA_PROTO_ICMP_CODE => t.icmp_code = v.first().copied(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    t.src = src?;
    t.dst = dst?;
    Some((proto?, t))
}

pub(crate) fn counters(data: &[u8]) -> (Option<u64>, Option<u64>) {
    let (mut packets, mut bytes) = (None, None);
    for (k, v) in attrs(data) {
        match k {
            CTA_COUNTERS_PACKETS => packets = be64(v),
            CTA_COUNTERS_BYTES => bytes = be64(v),
            _ => {}
        }
    }
    (packets, bytes)
}

fn add(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
    }
}

/// One entry of a dump (the attributes after the nfgenmsg). None for an
/// entry that is not IPv4 or lacks a tuple.
pub fn parse_session(data: &[u8]) -> Option<Session> {
    let (mut orig, mut reply) = (None, None);
    let mut s = Session {
        id: 0,
        proto: 0,
        orig: Tuple {
            src: Ipv4Addr::UNSPECIFIED,
            dst: Ipv4Addr::UNSPECIFIED,
            sport: None,
            dport: None,
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
        },
        reply: Tuple {
            src: Ipv4Addr::UNSPECIFIED,
            dst: Ipv4Addr::UNSPECIFIED,
            sport: None,
            dport: None,
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
        },
        tcp_state: None,
        assured: false,
        offloaded: false,
        seen_reply: false,
        mark: 0,
        zone: 0,
        timeout: 0,
        packets: None,
        bytes: None,
        verdict: None,
    };
    let (mut pk_o, mut by_o, mut pk_r, mut by_r) = (None, None, None, None);
    for (kind, payload) in attrs(data) {
        match kind {
            CTA_TUPLE_ORIG => orig = tuple(payload),
            CTA_TUPLE_REPLY => reply = tuple(payload),
            CTA_STATUS => {
                let status = be32(payload).unwrap_or(0);
                s.assured = status & IPS_ASSURED != 0;
                s.seen_reply = status & IPS_SEEN_REPLY != 0;
                s.offloaded = status & (IPS_OFFLOAD | IPS_HW_OFFLOAD) != 0;
            }
            CTA_PROTOINFO => {
                for (k, v) in attrs(payload) {
                    if k == CTA_PROTOINFO_TCP {
                        for (k2, v2) in attrs(v) {
                            if k2 == CTA_PROTOINFO_TCP_STATE {
                                s.tcp_state = v2.first().copied().and_then(TcpState::from_kernel);
                            }
                        }
                    }
                }
            }
            CTA_TIMEOUT => s.timeout = be32(payload).unwrap_or(0),
            CTA_MARK => s.mark = be32(payload).unwrap_or(0),
            CTA_COUNTERS_ORIG => (pk_o, by_o) = counters(payload),
            CTA_COUNTERS_REPLY => (pk_r, by_r) = counters(payload),
            CTA_ID => s.id = be32(payload).unwrap_or(0),
            CTA_ZONE => s.zone = be16(payload).unwrap_or(0),
            _ => {}
        }
    }
    let (proto, o) = orig?;
    let (_, r) = reply?;
    s.proto = proto;
    s.orig = o;
    s.reply = r;
    s.packets = add(pk_o, pk_r);
    s.bytes = add(by_o, by_r);
    Some(s)
}

/// What one datagram from the kernel held.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk {
    /// More to come.
    More,
    /// NLMSG_DONE (end of a dump).
    Done,
    /// NLMSG_ERROR: 0 for an ack, else a negative errno.
    Ack(i32),
}

/// The messages of one datagram: sessions go to `out`.
pub fn parse_datagram(mut buf: &[u8], out: &mut Vec<Session>) -> Result<Chunk, String> {
    let mut last = Chunk::More;
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < NLMSG_HDRLEN || len > buf.len() {
            return Err(format!("netlink: bad message length {len}"));
        }
        let payload = &buf[NLMSG_HDRLEN..len];
        match kind {
            NLMSG_DONE => return Ok(Chunk::Done),
            NLMSG_ERROR => {
                let code = payload.get(..4).map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(-1);
                return Ok(Chunk::Ack(code));
            }
            k if k >> 8 == NFNL_SUBSYS_CTNETLINK => {
                // nfgenmsg, then the attributes; only IPv4 entries
                if payload.len() >= 4
                    && payload[0] == AF_INET
                    && let Some(s) = parse_session(&payload[4..])
                {
                    out.push(s);
                }
                last = Chunk::More;
            }
            _ => {}
        }
        buf = &buf[align4(len).min(buf.len())..];
    }
    Ok(last)
}

// --- Socket --------------------------------------------------------------------

fn socket() -> io::Result<Socket> {
    let mut socket = Socket::new(NETLINK_NETFILTER)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    // A large table arrives faster than one buffer drains
    let _ = socket.set_rx_buf_sz(4i32 << 20);
    Ok(socket)
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(-code)
}

/// Every IPv4 entry of the table.
pub fn dump() -> io::Result<Vec<Session>> {
    let socket = socket()?;
    socket.send(&dump_request(1), 0)?;
    let mut out = Vec::new();
    loop {
        let (buf, _) = socket.recv_from_full()?;
        match parse_datagram(&buf, &mut out).map_err(io::Error::other)? {
            Chunk::More => {}
            Chunk::Done => return Ok(out),
            Chunk::Ack(0) => return Ok(out),
            Chunk::Ack(code) => return Err(errno(code)),
        }
    }
}

/// Delete the entries: (closed, already gone).
pub fn delete(keys: &[SessionKey]) -> io::Result<(u64, u64)> {
    let socket = socket()?;
    let (mut closed, mut gone) = (0, 0);
    for (n, key) in keys.iter().enumerate() {
        socket.send(&delete_request(n as u32 + 1, key), 0)?;
        let mut ignored = Vec::new();
        loop {
            let (buf, _) = socket.recv_from_full()?;
            match parse_datagram(&buf, &mut ignored).map_err(io::Error::other)? {
                Chunk::Ack(0) => {
                    closed += 1;
                    break;
                }
                // ENOENT: closed meanwhile, or the id is another entry's now
                Chunk::Ack(-2) => {
                    gone += 1;
                    break;
                }
                Chunk::Ack(code) => return Err(errno(code)),
                Chunk::More | Chunk::Done => {}
            }
        }
    }
    Ok((closed, gone))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_tuple(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> Tuple {
        Tuple {
            src: Ipv4Addr::from(src),
            dst: Ipv4Addr::from(dst),
            sport: Some(sport),
            dport: Some(dport),
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
        }
    }

    /// A dump entry as the kernel sends it (type IPCTNL_MSG_CT_NEW).
    fn entry(orig: &Tuple, reply: &Tuple) -> Vec<u8> {
        let mut m = Msg::new(0, 0x2, 7);
        put_tuple(&mut m, CTA_TUPLE_ORIG, PROTO_TCP, orig);
        put_tuple(&mut m, CTA_TUPLE_REPLY, PROTO_TCP, reply);
        m.attr(CTA_STATUS, &(IPS_ASSURED | IPS_SEEN_REPLY | IPS_OFFLOAD | (1 << 5)).to_be_bytes());
        m.attr(CTA_TIMEOUT, &431_999u32.to_be_bytes());
        m.attr(CTA_MARK, &0x0001_0000u32.to_be_bytes());
        m.begin(CTA_PROTOINFO).begin(CTA_PROTOINFO_TCP).attr(CTA_PROTOINFO_TCP_STATE, &[3]).end().end();
        m.begin(CTA_COUNTERS_ORIG)
            .attr(CTA_COUNTERS_PACKETS, &5u64.to_be_bytes())
            .attr(CTA_COUNTERS_BYTES, &400u64.to_be_bytes())
            .end();
        m.begin(CTA_COUNTERS_REPLY)
            .attr(CTA_COUNTERS_PACKETS, &4u64.to_be_bytes())
            .attr(CTA_COUNTERS_BYTES, &3000u64.to_be_bytes())
            .end();
        m.attr(CTA_ID, &0xdead_beefu32.to_be_bytes());
        m.finish()
    }

    #[test]
    fn parses_a_dumped_entry() {
        // DNAT: client 203.0.113.5 -> 198.51.100.1:443, served by 10.0.0.10:8443
        let orig = tcp_tuple([203, 0, 113, 5], 50000, [198, 51, 100, 1], 443);
        let reply = tcp_tuple([10, 0, 0, 10], 8443, [203, 0, 113, 5], 50000);
        let mut buf = entry(&orig, &reply);
        let mut done = Vec::new();
        done.extend_from_slice(&20u32.to_ne_bytes());
        done.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        done.extend_from_slice(&[0; 14]);
        buf.extend_from_slice(&done);

        let mut out = Vec::new();
        assert_eq!(parse_datagram(&buf, &mut out), Ok(Chunk::Done));
        assert_eq!(out.len(), 1);
        let s = &out[0];
        assert_eq!((s.proto, s.orig, s.reply), (PROTO_TCP, orig, reply));
        assert_eq!(s.id, 0xdead_beef);
        assert!(s.assured && s.seen_reply && s.offloaded);
        assert_eq!(s.tcp_state, Some(TcpState::Established));
        assert_eq!((s.timeout, s.mark), (431_999, 0x0001_0000));
        assert_eq!((s.packets, s.bytes), (Some(9), Some(3400)));
    }

    #[test]
    fn ack_and_errors() {
        let mut err = Vec::new();
        err.extend_from_slice(&36u32.to_ne_bytes());
        err.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err.extend_from_slice(&[0; 10]);
        err.extend_from_slice(&(-2i32).to_ne_bytes());
        err.extend_from_slice(&[0; 16]);
        assert_eq!(parse_datagram(&err, &mut Vec::new()), Ok(Chunk::Ack(-2)));
        // a length past the datagram is refused, not read
        let mut bad = err.clone();
        bad[0..4].copy_from_slice(&400u32.to_ne_bytes());
        assert!(parse_datagram(&bad, &mut Vec::new()).is_err());
    }

    #[test]
    fn delete_request_names_tuple_and_id() {
        let key =
            SessionKey { id: 77, proto: PROTO_UDP, orig: tcp_tuple([10, 0, 0, 2], 5353, [10, 0, 0, 1], 53), zone: 0 };
        let req = delete_request(9, &key);
        assert_eq!(u32::from_ne_bytes([req[0], req[1], req[2], req[3]]) as usize, req.len());
        assert_eq!(u16::from_ne_bytes([req[4], req[5]]), (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE);
        // the attributes read back as the same tuple and id
        let attrs_part = &req[NLMSG_HDRLEN + 4..];
        let (proto, t) = attrs(attrs_part)
            .find(|(k, _)| *k == CTA_TUPLE_ORIG)
            .and_then(|(_, v)| tuple(v))
            .unwrap_or_else(|| panic!("no tuple"));
        assert_eq!((proto, t), (PROTO_UDP, key.orig));
        let id = attrs(attrs_part).find(|(k, _)| *k == CTA_ID).and_then(|(_, v)| be32(v));
        assert_eq!(id, Some(77));
    }

    #[test]
    fn truncated_attributes_stop_cleanly() {
        let orig = tcp_tuple([1, 1, 1, 1], 1, [2, 2, 2, 2], 2);
        let buf = entry(&orig, &orig);
        // cut inside the attributes: no panic, no entry or a partial one
        for cut in NLMSG_HDRLEN + 4..buf.len() {
            let _ = parse_session(&buf[NLMSG_HDRLEN + 4..cut]);
        }
    }
}
