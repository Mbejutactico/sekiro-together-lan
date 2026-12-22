//! Finding a host on the local network, so a joiner on the same LAN (or virtual LAN) does not
//! need to type an address. Std only, no Steam.
//!
//! The joiner (`Search`) broadcasts a query every `QUERY_EVERY` on each network the PC is on; a
//! host (`Beacon`) with the same password answers it directly, with the UDP port of its session.
//! From there on it is a normal UDP join: this module never touches the session or its wire
//! format (`protocol::VERSION` is not bumped), so a host or joiner without it still works with
//! `udp_host_address`.
//!
//! Wire, little endian, one datagram each, UDP port `LAN_PORT`:
//! - query: "SKLN", format (u8), kind 1 (u8), session protocol (u16), nonce (u64), tag (16)
//! - reply: "SKLN", format (u8), kind 2 (u8), session protocol (u16), nonce (u64), host id (u64),
//!   session port (u16), players (u8), max players (u8), name length (u8), name (<= 32), tag (16)
//!
//! `tag` = first 16 bytes of HMAC-SHA256(password, everything before it). It keeps strangers out
//! of the exchange: a host stays silent for a wrong password, a joiner only follows a host that
//! knows it (its Hello carries the password hash), and a broadcast never contains that hash. A
//! weak password can still be guessed offline from a captured packet.
//!
//! A beacon only answers addresses on its own networks, so it is no use to anyone from outside
//! even on a PC without a router. Both sides use `LAN_PORT`: firewalls on Linux do not recognise
//! the answer to a broadcast as one, so it needs a port that can be allowed.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use crate::protocol::VERSION;
use crate::upnp::is_non_public;

/// Discovery port, next to the session's default 28100.
pub const LAN_PORT: u16 = 28101;
/// A searching joiner asks this often.
pub const QUERY_EVERY: Duration = Duration::from_secs(1);
/// After the first answer, wait this long for other hosts (or the same one on a faster network).
pub const SETTLE: Duration = Duration::from_millis(400);

const MAGIC: [u8; 4] = *b"SKLN";
const FORMAT: u8 = 1;
const K_QUERY: u8 = 1;
const K_REPLY: u8 = 2;
const TAG: usize = 16;
const HEADER: usize = 4 + 1 + 1 + 2 + 8;
const QUERY_LEN: usize = HEADER + TAG;
const MAX_NAME: usize = 32;
/// Datagrams read per `poll`, so a flood cannot hold up the game's frame.
const MAX_PER_POLL: usize = 32;
/// Answers remembered during one search.
const MAX_FOUND: usize = 16;

// ---------------------------------------------------------------- networks

/// One IPv4 network this PC is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subnet {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl Subnet {
    pub fn contains(&self, other: Ipv4Addr) -> bool {
        let m = u32::from(self.mask);
        u32::from(self.ip) & m == u32::from(other) & m
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ip) | !u32::from(self.mask))
    }

    /// A network to look for players on: not loopback, room for others, and private. Radmin VPN
    /// (26.0.0.0/8) and Hamachi (25.0.0.0/8) use public ranges for their virtual LANs.
    fn usable(&self) -> bool {
        let bits = u32::from(self.mask).leading_ones();
        let virtual_lan = matches!(self.ip.octets()[0], 25 | 26) && bits == 8;
        !self.ip.is_loopback() && !self.ip.is_unspecified() && (1..=30).contains(&bits) && (is_non_public(self.ip) || virtual_lan)
    }
}

/// The networks to search or answer on.
pub fn local_subnets() -> Vec<Subnet> {
    let mut v: Vec<Subnet> = all_subnets().into_iter().filter(Subnet::usable).collect();
    // The network of the default route first: its address is the one to show to people.
    if let Some(ip) = crate::upnp::primary_local_ip() {
        v.sort_by_key(|n| n.ip != ip);
    }
    v
}

/// `GetIpAddrTable`: every IPv4 address with its mask (Vista+, and Wine).
#[cfg(windows)]
fn all_subnets() -> Vec<Subnet> {
    /// MIB_IPADDRROW. Addresses are in network byte order.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Row {
        addr: u32,
        index: u32,
        mask: u32,
        bcast: u32,
        reasm: u32,
        unused: u16,
        kind: u16,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(table: *mut u32, size: *mut u32, order: i32) -> u32;
    }
    const WORDS_PER_ROW: usize = size_of::<Row>() / 4;
    const MAX_ROWS: usize = 128;
    // u32s, not bytes: the table is an array of 4-byte aligned fields after a u32 count.
    let mut buf = vec![0u32; 1 + MAX_ROWS * WORDS_PER_ROW];
    let mut size = (buf.len() * 4) as u32;
    // SAFETY: `size` is the length of `buf` in bytes; the call writes at most that much.
    if unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) } != 0 {
        return Vec::new();
    }
    let n = (buf[0] as usize).min(MAX_ROWS);
    buf[1..1 + n * WORDS_PER_ROW]
        .chunks_exact(WORDS_PER_ROW)
        .map(|r| Subnet { ip: Ipv4Addr::from(r[0].to_ne_bytes()), mask: Ipv4Addr::from(r[2].to_ne_bytes()) })
        .collect()
}

/// Only for running the tests: the mod itself is always a Windows DLL.
#[cfg(not(windows))]
fn all_subnets() -> Vec<Subnet> {
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    crate::upnp::primary_local_ip().into_iter().map(|ip| Subnet { ip, mask }).collect()
}

// ---------------------------------------------------------------- wire

/// What a host says about itself.
#[derive(Clone, Copy, Debug)]
pub struct HostInfo<'a> {
    /// UDP port of its session.
    pub port: u16,
    pub players: u8,
    pub max_players: u8,
    pub name: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Reply {
    proto: u16,
    nonce: u64,
    host_id: u64,
    port: u16,
    players: u8,
    max_players: u8,
    name: String,
}

fn header(kind: u8, proto: u16, nonce: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(96);
    v.extend_from_slice(&MAGIC);
    v.extend_from_slice(&[FORMAT, kind]);
    v.extend_from_slice(&proto.to_le_bytes());
    v.extend_from_slice(&nonce.to_le_bytes());
    v
}

fn sealed(mut v: Vec<u8>, password: &str) -> Vec<u8> {
    let tag = hmac_sha256(password.as_bytes(), &v);
    v.extend_from_slice(&tag[..TAG]);
    v
}

/// The bytes before the tag, if the datagram is ours, of this kind and made with this password.
fn open<'a>(buf: &'a [u8], kind: u8, password: &str) -> Option<&'a [u8]> {
    if buf.len() < QUERY_LEN || buf[..4] != MAGIC || buf[4] != FORMAT || buf[5] != kind {
        return None;
    }
    let (body, tag) = buf.split_at(buf.len() - TAG);
    let want = hmac_sha256(password.as_bytes(), body);
    // Compares every byte whatever the first difference.
    let diff = tag.iter().zip(&want).fold(0u8, |d, (a, b)| d | (a ^ b));
    (diff == 0).then_some(body)
}

fn nonce_of(body: &[u8]) -> u64 {
    u64::from_le_bytes(body[8..16].try_into().unwrap())
}

fn encode_query(password: &str, proto: u16, nonce: u64) -> Vec<u8> {
    sealed(header(K_QUERY, proto, nonce), password)
}

/// The nonce of a query made with our password.
fn decode_query(buf: &[u8], password: &str) -> Option<u64> {
    let body = open(buf, K_QUERY, password)?;
    (body.len() == HEADER).then(|| nonce_of(body))
}

fn encode_reply(password: &str, proto: u16, nonce: u64, host_id: u64, info: &HostInfo) -> Vec<u8> {
    let mut end = info.name.len().min(MAX_NAME);
    while !info.name.is_char_boundary(end) {
        end -= 1;
    }
    let mut v = header(K_REPLY, proto, nonce);
    v.extend_from_slice(&host_id.to_le_bytes());
    v.extend_from_slice(&info.port.to_le_bytes());
    v.extend_from_slice(&[info.players, info.max_players, end as u8]);
    v.extend_from_slice(&info.name.as_bytes()[..end]);
    sealed(v, password)
}

fn decode_reply(buf: &[u8], password: &str) -> Option<Reply> {
    let body = open(buf, K_REPLY, password)?;
    let rest = &body[HEADER..];
    let (fixed, name) = rest.split_at_checked(8 + 2 + 3)?;
    let port = u16::from_le_bytes([fixed[8], fixed[9]]);
    if name.len() != fixed[12] as usize || name.len() > MAX_NAME || port == 0 {
        return None;
    }
    Some(Reply {
        proto: u16::from_le_bytes([body[6], body[7]]),
        nonce: nonce_of(body),
        host_id: u64::from_le_bytes(fixed[..8].try_into().unwrap()),
        port,
        players: fixed[10],
        max_players: fixed[11],
        name: String::from_utf8_lossy(name).into_owned(),
    })
}

fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    // RandomState's keys come from the OS random generator.
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    h.finish()
}

fn v4(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(_) => None,
    }
}

type Subnets = Box<dyn Fn() -> Vec<Subnet> + Send>;

// ---------------------------------------------------------------- host

/// Answers the joiners of our network while we host. Dropping it stops that.
pub struct Beacon {
    sock: UdpSocket,
    password: String,
    /// Tells the joiner that two answers are the same host on two networks.
    host_id: u64,
    subnets: Subnets,
}

impl Beacon {
    pub fn new(password: &str) -> io::Result<Self> {
        Self::on((Ipv4Addr::UNSPECIFIED, LAN_PORT).into(), password, Box::new(local_subnets))
    }

    fn on(bind: SocketAddr, password: &str, subnets: Subnets) -> io::Result<Self> {
        let sock = UdpSocket::bind(bind)?;
        sock.set_nonblocking(true)?;
        Ok(Self { sock, password: password.to_owned(), host_id: random_u64(), subnets })
    }

    /// Answers what has arrived; never blocks. Returns who was answered.
    pub fn poll(&self, info: &HostInfo) -> Vec<Ipv4Addr> {
        let mut answered = Vec::new();
        let mut buf = [0u8; 256];
        for _ in 0..MAX_PER_POLL {
            let (n, from) = match self.sock.recv_from(&mut buf) {
                Ok(r) => r,
                // Windows: an earlier answer reached a closed port.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => break,
            };
            let Some(from) = v4(from) else { continue };
            let Some(nonce) = decode_query(&buf[..n], &self.password) else { continue };
            if !(self.subnets)().iter().any(|s| s.contains(*from.ip())) {
                continue;
            }
            if self.sock.send_to(&encode_reply(&self.password, VERSION, nonce, self.host_id, info), from).is_ok() {
                answered.push(*from.ip());
            }
        }
        answered
    }
}

// ---------------------------------------------------------------- joiner

/// A host that knows our password and runs our protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub addr: SocketAddr,
    pub name: String,
    pub players: u8,
    pub max_players: u8,
}

/// Looks for a host until it is dropped.
pub struct Search {
    password: String,
    nonce: u64,
    subnets: Subnets,
    /// Where the queries go (`LAN_PORT`; the tests use another).
    port: u16,
    /// One socket per network: a broadcast from an unbound socket leaves through only one.
    socks: Vec<(Subnet, UdpSocket)>,
    last_query: Option<Instant>,
    /// Hosts in the order they answered (host id, host).
    found: Vec<(u64, Found)>,
    first_found: Option<Instant>,
    other_version: bool,
}

impl Search {
    pub fn new(password: &str) -> Self {
        Self::with(password, LAN_PORT, Box::new(local_subnets))
    }

    fn with(password: &str, port: u16, subnets: Subnets) -> Self {
        Self {
            password: password.to_owned(),
            nonce: random_u64(),
            subnets,
            port,
            socks: Vec::new(),
            last_query: None,
            found: Vec::new(),
            first_found: None,
            other_version: false,
        }
    }

    /// A host with our password answered, but it runs another protocol version.
    pub fn other_version(&self) -> bool {
        self.other_version
    }

    /// Call every frame; never blocks. The host to join, once: with several, the first one with
    /// a free slot, else the first (it says itself that it is full).
    pub fn poll(&mut self, now: Instant) -> Option<Found> {
        if self.last_query.is_none_or(|t| now.duration_since(t) >= QUERY_EVERY) {
            self.last_query = Some(now);
            self.ask();
        }
        self.listen(now);
        if now.duration_since(self.first_found?) < SETTLE {
            return None;
        }
        self.first_found = None;
        let found = std::mem::take(&mut self.found);
        let free = found.iter().position(|(_, f)| f.players < f.max_players).unwrap_or(0);
        found.into_iter().nth(free).map(|(_, f)| f)
    }

    fn ask(&mut self) {
        // The PC can join a network (Wi-Fi, a VPN) while we search.
        let nets = (self.subnets)();
        self.socks.retain(|(s, _)| nets.contains(s));
        for net in nets {
            if self.socks.iter().any(|(s, _)| *s == net) {
                continue;
            }
            let sock = UdpSocket::bind((net.ip, self.port)).or_else(|_| UdpSocket::bind((net.ip, 0)));
            if let Ok(sock) = sock
                && sock.set_nonblocking(true).is_ok()
                && sock.set_broadcast(true).is_ok()
            {
                self.socks.push((net, sock));
            }
        }
        let query = encode_query(&self.password, VERSION, self.nonce);
        for (net, sock) in &self.socks {
            // Some systems and virtual adapters pass on only one of the two.
            for to in [net.broadcast(), Ipv4Addr::BROADCAST] {
                let _ = sock.send_to(&query, (to, self.port));
            }
        }
    }

    fn listen(&mut self, now: Instant) {
        let mut buf = [0u8; 256];
        for (_, sock) in &self.socks {
            for _ in 0..MAX_PER_POLL {
                let (n, from) = match sock.recv_from(&mut buf) {
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                let Some(from) = v4(from) else { continue };
                let Some(r) = decode_reply(&buf[..n], &self.password).filter(|r| r.nonce == self.nonce) else { continue };
                if r.proto != VERSION {
                    self.other_version = true;
                    continue;
                }
                if self.found.len() >= MAX_FOUND || self.found.iter().any(|(id, _)| *id == r.host_id) {
                    continue;
                }
                let addr = SocketAddr::from((*from.ip(), r.port));
                self.found.push((r.host_id, Found { addr, name: r.name, players: r.players, max_players: r.max_players }));
                self.first_found.get_or_insert(now);
            }
        }
    }
}

// ---------------------------------------------------------------- HMAC-SHA256

/// RFC 2104 with SHA-256 (checked against RFC 4231 in the tests).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |x: u8, rest: &[u8]| sha256(&[&block.map(|b| b ^ x)[..], rest].concat());
    pad(0x5c, &pad(0x36, message))
}

/// FIPS 180-4.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (w, b) in w.iter_mut().zip(chunk.chunks_exact(4)) {
            *w = u32::from_be_bytes(b.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = hh.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            (hh, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (h, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (o, h) in out.chunks_exact_mut(4).zip(h) {
        o.copy_from_slice(&h.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Event, Role, Session, State};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn info(players: u8) -> HostInfo<'static> {
        HostInfo { port: 28100, players, max_players: 2, name: "Emma" }
    }

    /// 127.0.0.0/8 stands in for a LAN: its broadcast address reaches sockets on this PC, and
    /// each test gets its own port so they can run at once.
    fn loopback() -> Subnets {
        Box::new(|| vec![Subnet { ip: Ipv4Addr::LOCALHOST, mask: Ipv4Addr::new(255, 0, 0, 0) }])
    }

    fn beacon(password: &str) -> (Beacon, u16) {
        let b = Beacon::on("0.0.0.0:0".parse().unwrap(), password, loopback()).unwrap();
        let port = b.sock.local_addr().unwrap().port();
        (b, port)
    }

    /// Runs both sides on a made-up clock; the packets are real.
    fn run(search: &mut Search, hosts: &[(&Beacon, HostInfo)], seconds: u32) -> Option<Found> {
        let mut now = Instant::now();
        for _ in 0..seconds * 50 {
            if let Some(f) = search.poll(now) {
                return Some(f);
            }
            for (b, i) in hosts {
                b.poll(i);
            }
            std::thread::sleep(Duration::from_millis(1));
            now += Duration::from_millis(20);
        }
        None
    }

    #[test]
    fn sha256_matches_the_standard_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(hex(&sha256(&vec![b'a'; 1_000_000])), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    /// Every position of the end of the message in its last block. The value comes from Python:
    /// the SHA-256 of the 200 digests of 0..199 bytes of 7, one after the other.
    #[test]
    fn sha256_pads_every_length() {
        let digests: Vec<u8> = (0..200).flat_map(|n| sha256(&vec![7u8; n])).collect();
        assert_eq!(hex(&sha256(&digests)), "519daaedc4c7ded9bd4fc012c7be98d0b24388befe914b0cb72cd28a49da8d9c");
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn subnets_know_their_members_and_broadcast_address() {
        let n = |ip: [u8; 4], mask: [u8; 4]| Subnet { ip: ip.into(), mask: mask.into() };
        let home = n([192, 168, 1, 50], [255, 255, 255, 0]);
        assert_eq!(home.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert!(home.contains(Ipv4Addr::new(192, 168, 1, 7)) && !home.contains(Ipv4Addr::new(192, 168, 2, 7)));
        assert!(home.usable());
        assert_eq!(n([10, 1, 2, 3], [255, 255, 252, 0]).broadcast(), Ipv4Addr::new(10, 1, 3, 255));
        assert!(n([169, 254, 3, 4], [255, 255, 0, 0]).usable(), "a cable between two PCs");
        assert!(n([26, 1, 2, 3], [255, 0, 0, 0]).usable(), "Radmin VPN");
        for (ip, mask) in [
            ([127, 0, 0, 1], [255, 0, 0, 0]),
            ([203, 0, 113, 7], [255, 255, 255, 0]), // straight on the internet
            ([26, 1, 2, 3], [255, 255, 255, 0]),    // a real 26.x address, not Radmin's /8
            ([100, 101, 1, 2], [255, 255, 255, 255]), // Tailscale: no broadcast there
            ([0, 0, 0, 0], [0, 0, 0, 0]),
        ] {
            assert!(!n(ip, mask).usable(), "{ip:?}");
        }
    }

    #[test]
    fn local_subnets_are_all_usable() {
        for s in local_subnets() {
            assert!(s.usable() && s.contains(s.ip) && s.contains(s.broadcast()), "{s:?}");
        }
    }

    #[test]
    fn messages_round_trip_and_reject_every_change() {
        let q = encode_query("wolf", 14, 0x1122_3344_5566_7788);
        assert_eq!((q.len(), decode_query(&q, "wolf")), (QUERY_LEN, Some(0x1122_3344_5566_7788)));
        let r = encode_reply("wolf", 14, 5, 9, &info(1));
        let want = Reply { proto: 14, nonce: 5, host_id: 9, port: 28100, players: 1, max_players: 2, name: "Emma".into() };
        assert_eq!(decode_reply(&r, "wolf"), Some(want));
        for (bytes, is_query) in [(&q, true), (&r, false)] {
            let ok = |b: &[u8], pw: &str| if is_query { decode_query(b, pw).is_some() } else { decode_reply(b, pw).is_some() };
            assert!(ok(bytes, "wolf") && !ok(bytes, "Wolf") && !ok(bytes, ""));
            for i in 0..bytes.len() {
                let mut b = bytes.to_vec();
                b[i] ^= 1;
                assert!(!ok(&b, "wolf"), "byte {i} changed");
                assert!(!ok(&bytes[..i], "wolf"), "cut at {i}");
            }
            assert!(!ok(&[&bytes[..], &[0]].concat(), "wolf"));
        }
        // One kind is never taken for the other, and neither for a session packet.
        assert!(decode_reply(&q, "wolf").is_none() && decode_query(&r, "wolf").is_none());
        assert!(crate::protocol::peek_header(&q).is_none() && crate::protocol::peek_header(&r).is_none());
    }

    #[test]
    fn long_names_are_cut_between_characters() {
        let name = "ñ".repeat(40);
        let r = encode_reply("wolf", 14, 1, 1, &HostInfo { name: &name, ..info(1) });
        assert_eq!(decode_reply(&r, "wolf").unwrap().name, "ñ".repeat(16));
        let r = encode_reply("wolf", 14, 1, 1, &HostInfo { name: &format!("a{name}"), ..info(1) });
        assert_eq!(decode_reply(&r, "wolf").unwrap().name, format!("a{}", "ñ".repeat(15)));
    }

    /// The password hash a Hello carries must not be readable from a broadcast.
    #[test]
    fn a_query_does_not_contain_the_session_password_hash() {
        let q = encode_query("wolf", 14, 1);
        let hash = crate::protocol::password_hash("wolf");
        assert!(!q.windows(8).any(|w| w == hash.to_le_bytes() || w == hash.to_be_bytes()));
    }

    #[test]
    fn a_joiner_finds_the_host_and_the_normal_session_connects_there() {
        let mut host = Session::new("127.0.0.1:0".parse().unwrap(), Role::Host, "wolf", "Emma").unwrap();
        let port = host.local_addr().unwrap().port();
        let (b, lan_port) = beacon("wolf");
        let mut search = Search::with("wolf", lan_port, loopback());
        let found = run(&mut search, &[(&b, HostInfo { port, ..info(1) })], 5).expect("host found");
        assert_eq!((found.name.as_str(), found.players, found.max_players), ("Emma", 1, 2));
        assert_eq!(found.addr, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));

        let mut joiner = Session::new("127.0.0.1:0".parse().unwrap(), Role::Client { host: found.addr }, "wolf", "Kuro").unwrap();
        let mut joined = false;
        for _ in 0..200 {
            let now = Instant::now();
            joined |= host.poll(now).iter().any(|e| matches!(e, Event::Connected { name, .. } if name == "Kuro"));
            joiner.poll(now);
            if joined && joiner.state() == State::Connected {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("found but not connected");
    }

    #[test]
    fn a_host_with_another_password_stays_silent() {
        let (b, port) = beacon("owl");
        let mut search = Search::with("wolf", port, loopback());
        let mut now = Instant::now();
        for _ in 0..100 {
            assert_eq!(search.poll(now), None);
            assert!(b.poll(&info(1)).is_empty());
            std::thread::sleep(Duration::from_millis(1));
            now += Duration::from_millis(20);
        }
    }

    #[test]
    fn a_host_ignores_addresses_outside_its_networks() {
        let elsewhere: Subnets = Box::new(|| vec![Subnet { ip: [192, 168, 1, 5].into(), mask: [255, 255, 255, 0].into() }]);
        let b = Beacon::on("127.0.0.1:0".parse().unwrap(), "wolf", elsewhere).unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.send_to(&encode_query("wolf", VERSION, 1), b.sock.local_addr().unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(b.poll(&info(1)).is_empty());
    }

    /// Replies straight into the search's socket, without a beacon.
    fn answer(search: &mut Search, replies: &[Vec<u8>], now: Instant) {
        search.poll(now);
        let to = search.socks[0].1.local_addr().unwrap();
        for r in replies {
            UdpSocket::bind("127.0.0.1:0").unwrap().send_to(r, to).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    #[test]
    fn a_free_host_is_preferred_and_the_same_host_counts_once() {
        let mut s = Search::with("wolf", 9, loopback());
        let t = Instant::now();
        let reply = |id, players, name| encode_reply("wolf", VERSION, s.nonce, id, &HostInfo { name, ..info(players) });
        let r = [reply(1, 2, "Full"), reply(2, 1, "Free"), reply(2, 1, "Free on Wi-Fi"), reply(3, 1, "Later")];
        answer(&mut s, &r, t);
        assert_eq!(s.poll(t), None, "waits for others first");
        assert_eq!(s.found.len(), 3);
        assert_eq!(s.poll(t + SETTLE).unwrap().name, "Free");
        assert_eq!(s.poll(t + SETTLE * 2), None, "reported once");
        // Only a full one: still reported, the host itself says so on joining.
        let r = [encode_reply("wolf", VERSION, s.nonce, 1, &HostInfo { name: "Full", ..info(2) })];
        answer(&mut s, &r, t + SETTLE * 2);
        s.poll(t + SETTLE * 2);
        assert_eq!(s.poll(t + SETTLE * 3).unwrap().name, "Full");
    }

    #[test]
    fn stale_foreign_and_other_version_answers_are_not_followed() {
        let mut s = Search::with("wolf", 9, loopback());
        let t = Instant::now();
        let r = [
            encode_reply("wolf", VERSION, s.nonce ^ 1, 1, &info(1)), // answer to another search
            encode_reply("owl", VERSION, s.nonce, 2, &info(1)),
            encode_query("wolf", VERSION, s.nonce),
            b"SKLN".to_vec(),
            vec![0; 256],
        ];
        answer(&mut s, &r, t);
        s.poll(t);
        assert!(!s.other_version() && s.found.is_empty());
        let r = [encode_reply("wolf", VERSION + 1, s.nonce, 3, &info(1))];
        answer(&mut s, &r, t);
        assert_eq!(s.poll(t + SETTLE), None);
        assert!(s.other_version());
        assert_eq!(s.poll(t + SETTLE * 3), None);
    }

    #[test]
    fn a_search_asks_once_a_second_and_follows_network_changes() {
        use std::sync::{Arc, Mutex};
        let nets = Arc::new(Mutex::new(Vec::new()));
        let n = nets.clone();
        let (b, port) = beacon("wolf");
        let mut s = Search::with("wolf", port, Box::new(move || n.lock().unwrap().clone()));
        let t = Instant::now();
        assert_eq!(s.poll(t), None);
        assert!(s.socks.is_empty(), "no network yet");
        nets.lock().unwrap().push(Subnet { ip: Ipv4Addr::LOCALHOST, mask: Ipv4Addr::new(255, 0, 0, 0) });
        s.poll(t + QUERY_EVERY / 2);
        assert!(s.socks.is_empty(), "looked again only with the next query");
        s.poll(t + QUERY_EVERY);
        assert_eq!(s.socks.len(), 1);
        std::thread::sleep(Duration::from_millis(50));
        assert!(!b.poll(&info(1)).is_empty());
        nets.lock().unwrap().clear();
        s.poll(t + QUERY_EVERY * 2);
        assert!(s.socks.is_empty());
    }
}
