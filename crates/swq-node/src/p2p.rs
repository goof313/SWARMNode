//! Peer-to-peer gossip over plain TCP with length-prefixed frames.

use crate::chain::Chain;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use swq_chain::{Block, Transaction};

const MAGIC: u32 = 0x5351_3131; // "SQ11"
const MSG_VERSION: u8 = 1;
const MSG_VERACK: u8 = 2;
const MSG_NEW_BLOCK: u8 = 3;
const MSG_GET_BLOCKS: u8 = 4;
const MSG_BLOCK_BATCH: u8 = 5;
const MSG_NEW_TX: u8 = 6;
const MSG_GET_ADDR: u8 = 7;
const MSG_ADDR: u8 = 8;
/// Guard against a peer announcing an absurd frame size.
const MAX_FRAME: u32 = 8 * 1024 * 1024;

// --- limits on what an unauthenticated stranger may cost us -------------------
/// Inbound connections held at once, and per source address. Each one is a thread.
const MAX_INBOUND: usize = 64;
const MAX_INBOUND_PER_IP: usize = 4;
/// A new connection must send VERSION or VERACK within this long, or it is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// After the handshake a peer that says nothing for this long is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// A peer that stops reading must not stall us: writes give up after this.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Messages that cost real work (block replay, signature checks) allowed per window.
const HEAVY_PER_WINDOW: u32 = 120;
const HEAVY_WINDOW: Duration = Duration::from_secs(10);

/// Hostnames resolved at startup to find the network for the first time.
/// Each should resolve to one or more A records for nodes accepting inbound
/// connections. DNS rather than baked-in IPs means a seed can be replaced
/// without shipping a new client.
///
/// EMPTY UNTIL A SEED NODE EXISTS. While empty the node can still be pointed
/// at a peer with --peer, and once it has met anyone it remembers the network
/// in peers.txt and no longer needs a seed.
const DNS_SEEDS: &[&str] = &[];

/// Literal addresses, tried when DNS fails or returns nothing.
const FALLBACK_PEERS: &[&str] = &[];

/// Outbound connections the node tries to keep open.
const TARGET_OUTBOUND: usize = 8;
/// Addresses accepted from one ADDR message, so a hostile peer cannot flood
/// the address book in a single frame.
const MAX_ADDR_PER_MSG: usize = 64;
/// Addresses kept on disk.
const MAX_BOOK: usize = 1000;
/// How often the connection manager tops up peers and saves the book.
const MANAGER_INTERVAL: Duration = Duration::from_secs(30);

struct Peer {
    /// The socket address of this connection, unique per connection and used
    /// only as its identity here.
    addr: String,
    /// Where this peer actually listens, learned from its VERSION port paired
    /// with the source IP we observed. This is the address worth gossiping;
    /// an inbound connection's own source port is ephemeral and useless.
    listen_addr: Option<String>,
    outbound: bool,
    out: TcpStream,
}

pub struct P2p {
    chain: Arc<Mutex<Chain>>,
    peers: Mutex<Vec<Peer>>,
    listen_addr: String,
    /// Distinguishes our own VERSION from a real peer's. A node that learns
    /// its own address through gossip would otherwise connect to itself.
    nonce: u64,
    /// Addresses we know of, whether or not we are connected to them.
    book: Mutex<BTreeSet<String>>,
    book_path: Option<PathBuf>,
    /// Addresses with a dial in flight. Without this the manager's first pass
    /// can dial a peer that --peer is already connecting to, and the node ends
    /// up with two connections to the same node.
    dialing: Mutex<BTreeSet<String>>,
    /// Inbound connections currently open, in total and per source address.
    inbound: AtomicUsize,
    inbound_ips: Mutex<BTreeMap<IpAddr, usize>>,
    /// Accept private and loopback addresses learned by gossip (testnets, LAN labs).
    allow_private: bool,
}

/// Releases an inbound slot when the connection ends, however it ends.
struct InboundSlot {
    p2p: Arc<P2p>,
    ip: IpAddr,
}

impl Drop for InboundSlot {
    fn drop(&mut self) {
        self.p2p.inbound.fetch_sub(1, Ordering::SeqCst);
        if let Ok(mut m) = self.p2p.inbound_ips.lock() {
            if let Some(n) = m.get_mut(&self.ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.ip);
                }
            }
        }
    }
}

/// True for an address a stranger could legitimately be reached at from the internet.
fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
                || a.is_multicast() || a.is_broadcast() || a.is_documentation()
                || a.octets()[0] == 0
                || (a.octets()[0] == 100 && (a.octets()[1] & 0xC0) == 64)) // 100.64/10 carrier NAT
        }
        IpAddr::V6(a) => {
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast()
                || (a.segments()[0] & 0xfe00) == 0xfc00      // unique local
                || (a.segments()[0] & 0xffc0) == 0xfe80)     // link local
        }
    }
}

fn write_frame(s: &mut TcpStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    // One buffer, one write: a header can no longer be split by another thread's frame.
    let mut buf = Vec::with_capacity(9 + payload.len());
    buf.extend_from_slice(&MAGIC.to_le_bytes());
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    s.write_all(&buf)?;
    s.flush()
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut m = [0u8; 4];
    s.read_exact(&mut m)?;
    if u32::from_le_bytes(m) != MAGIC {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad magic"));
    }
    let mut k = [0u8; 1];
    s.read_exact(&mut k)?;
    let mut l = [0u8; 4];
    s.read_exact(&mut l)?;
    let len = u32::from_le_bytes(l);
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    // Grow with the bytes that really arrive. Allocating `len` up front would let
    // each idle connection pin 8 MiB just by announcing a frame it never sends.
    let mut payload = Vec::new();
    Read::by_ref(s).take(len as u64).read_to_end(&mut payload)?;
    if payload.len() != len as usize {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short frame"));
    }
    Ok((k[0], payload))
}

impl P2p {
    pub fn new(chain: Arc<Mutex<Chain>>, listen_addr: String, datadir: Option<PathBuf>) -> Arc<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut nonce = nanos ^ ((std::process::id() as u64) << 32);
        // splitmix64, so a low-entropy clock still yields a well-spread nonce
        nonce = nonce.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = nonce;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        nonce = z ^ (z >> 31);

        Arc::new(P2p {
            chain,
            peers: Mutex::new(Vec::new()),
            listen_addr,
            nonce,
            book: Mutex::new(BTreeSet::new()),
            book_path: datadir.map(|d| d.join("peers.txt")),
            dialing: Mutex::new(BTreeSet::new()),
            inbound: AtomicUsize::new(0),
            inbound_ips: Mutex::new(BTreeMap::new()),
            allow_private: std::env::var("SWQ_ALLOW_PRIVATE_PEERS").map(|v| v == "1").unwrap_or(false),
        })
    }

    /// The port we listen on, as advertised in VERSION. Only the port travels:
    /// a node behind NAT, or bound to 0.0.0.0, does not know its own public
    /// address, so the receiver pairs this with the source IP it observes.
    fn listen_port(&self) -> u16 {
        self.listen_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or(0)
    }

    fn version_payload(&self) -> Vec<u8> {
        let h = self.chain.lock().unwrap_or_else(|e| e.into_inner()).height();
        let mut v = Vec::with_capacity(18);
        v.extend_from_slice(&h.to_le_bytes());
        v.extend_from_slice(&self.nonce.to_le_bytes());
        v.extend_from_slice(&self.listen_port().to_le_bytes());
        v
    }

    /// Returns (their height, their nonce, their listen port).
    fn parse_version(payload: &[u8]) -> Option<(u64, u64, u16)> {
        if payload.len() < 18 {
            return None;
        }
        let mut h = [0u8; 8];
        let mut n = [0u8; 8];
        let mut pt = [0u8; 2];
        h.copy_from_slice(&payload[0..8]);
        n.copy_from_slice(&payload[8..16]);
        pt.copy_from_slice(&payload[16..18]);
        Some((
            u64::from_le_bytes(h),
            u64::from_le_bytes(n),
            u16::from_le_bytes(pt),
        ))
    }

    /// Record where a peer listens, and remember it for later.
    fn learn_peer(&self, conn_addr: &str, stream: &TcpStream, port: u16) {
        if port == 0 {
            return;
        }
        let Ok(sock) = stream.peer_addr() else { return };
        let advertised = format!("{}:{}", sock.ip(), port);
        if let Ok(mut peers) = self.peers.lock() {
            if let Some(pe) = peers.iter_mut().find(|p| p.addr == conn_addr) {
                pe.listen_addr = Some(advertised.clone());
            }
        }
        self.remember(&advertised);
    }

    /// Add one address to the book, if it is well formed and not ourselves.
    fn remember(&self, addr: &str) {
        if addr.parse::<std::net::SocketAddr>().is_err() {
            return;
        }
        if addr == self.listen_addr {
            return;
        }
        let Ok(mut book) = self.book.lock() else { return };
        if book.len() >= MAX_BOOK && !book.contains(addr) {
            return;
        }
        book.insert(addr.to_string());
    }

    /// Addresses worth telling another peer about.
    fn gossipable(&self) -> Vec<String> {
        let book = match self.book.lock() {
            Ok(b) => b,
            Err(_) => return Vec::new(),
        };
        book.iter().take(MAX_ADDR_PER_MSG).cloned().collect()
    }

    fn addr_payload(&self) -> Vec<u8> {
        let addrs = self.gossipable();
        let mut v = Vec::new();
        v.extend_from_slice(&(addrs.len() as u16).to_le_bytes());
        for a in addrs {
            let b = a.as_bytes();
            if b.len() > 255 {
                continue;
            }
            v.push(b.len() as u8);
            v.extend_from_slice(b);
        }
        v
    }

    fn ingest_addrs(&self, payload: &[u8]) {
        if payload.len() < 2 {
            return;
        }
        let mut c2 = [0u8; 2];
        c2.copy_from_slice(&payload[0..2]);
        let count = (u16::from_le_bytes(c2) as usize).min(MAX_ADDR_PER_MSG);
        let mut pos = 2usize;
        for _ in 0..count {
            if pos >= payload.len() {
                break;
            }
            let len = payload[pos] as usize;
            pos += 1;
            if pos + len > payload.len() {
                break;
            }
            if let Ok(a) = std::str::from_utf8(&payload[pos..pos + len]) {
                // Gossip is the only way a stranger writes to our address book: refuse
                // anything that is not a reachable public address, so nobody can make
                // this node dial loopback, the LAN or an unspecified address.
                let ok = a.parse::<std::net::SocketAddr>()
                    .map(|sa| self.allow_private || (is_public_ip(&sa.ip()) && sa.port() != 0))
                    .unwrap_or(false);
                if ok {
                    self.remember(a);
                }
            }
            pos += len;
        }
    }

    // --- the address book on disk -------------------------------------------

    fn load_book(&self) {
        let Some(path) = &self.book_path else { return };
        let Ok(text) = std::fs::read_to_string(path) else { return };
        let mut n = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() {
                self.remember(line);
                n += 1;
            }
        }
        if n > 0 {
            println!("[p2p]  remembered {} peer address(es) from last run", n);
        }
    }

    fn save_book(&self) {
        let Some(path) = &self.book_path else { return };
        let Ok(book) = self.book.lock() else { return };
        let body: String = book.iter().map(|a| format!("{a}\n")).collect();
        // Write beside the target then rename, so a crash cannot leave a
        // half-written book behind.
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, body).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    /// Resolve the DNS seeds into the book. Only needed before the node has
    /// ever met anybody.
    fn seed_from_dns(&self) {
        let mut found = 0usize;
        for host in DNS_SEEDS {
            match host.to_socket_addrs() {
                Ok(addrs) => {
                    for a in addrs {
                        self.remember(&a.to_string());
                        found += 1;
                    }
                }
                Err(e) => eprintln!("[p2p]  seed {} did not resolve: {}", host, e),
            }
        }
        for a in FALLBACK_PEERS {
            self.remember(a);
            found += 1;
        }
        if found > 0 {
            println!("[p2p]  {} address(es) from seeds", found);
        } else if DNS_SEEDS.is_empty() && FALLBACK_PEERS.is_empty() {
            println!(
                "[p2p]  no seeds are configured in this build, so this node \
                 will only meet peers given with --peer"
            );
        }
    }

    // --- keeping the connection count up ------------------------------------

    fn outbound_count(&self) -> usize {
        self.peers
            .lock()
            .map(|p| p.iter().filter(|x| x.outbound).count())
            .unwrap_or(0)
    }

    /// Addresses we are already talking to, by their advertised address.
    fn connected_listen_addrs(&self) -> BTreeSet<String> {
        self.peers
            .lock()
            .map(|p| p.iter().filter_map(|x| x.listen_addr.clone()).collect())
            .unwrap_or_default()
    }

    fn dial_more(self: &Arc<Self>) {
        let have = self.outbound_count();
        if have >= TARGET_OUTBOUND {
            return;
        }
        let mut connected = self.connected_listen_addrs();
        // A freshly dialled peer has not finished its handshake, so its
        // advertised address is not known yet. Its socket address is, and for
        // an outbound connection that IS the address we dialled.
        if let Ok(peers) = self.peers.lock() {
            for pe in peers.iter() {
                connected.insert(pe.addr.clone());
            }
        }
        if let Ok(d) = self.dialing.lock() {
            for a in d.iter() {
                connected.insert(a.clone());
            }
        }
        let candidates: Vec<String> = {
            let Ok(book) = self.book.lock() else { return };
            let all: Vec<&String> = book
                .iter()
                .filter(|a| !connected.contains(*a) && **a != self.listen_addr)
                .collect();
            // Start somewhere different each pass. A sorted book always offering its first
            // entries would let whoever owns the lowest-sorting addresses fill every slot.
            let start = if all.is_empty() {
                0
            } else {
                (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as usize).unwrap_or(0)
                    ^ (self.nonce as usize)) % all.len()
            };
            all.iter().cycle().skip(start).take(all.len().min(TARGET_OUTBOUND - have)).map(|a| (*a).clone()).collect()
        };
        for a in candidates {
            self.connect(&a);
        }
    }

    fn request_addrs(&self) {
        let Ok(mut peers) = self.peers.lock() else { return };
        peers.retain_mut(|p| write_frame(&mut p.out, MSG_GET_ADDR, &[]).is_ok());
    }

    /// Loads the book, seeds it if empty, then keeps peers topped up.
    pub fn start_manager(self: &Arc<Self>) {
        let me = Arc::clone(self);
        std::thread::spawn(move || {
            me.load_book();
            if me.book.lock().map(|b| b.is_empty()).unwrap_or(true) {
                me.seed_from_dns();
            }
            loop {
                me.dial_more();
                me.request_addrs();
                me.save_book();
                std::thread::sleep(MANAGER_INTERVAL);
            }
        });
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Peers as an operator wants to see them: the address a peer listens on,
    /// which is reachable and comparable, rather than the ephemeral source
    /// port an inbound connection happens to arrive from.
    pub fn peer_list(&self) -> Vec<String> {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .map(|p| match &p.listen_addr {
                Some(a) => a.clone(),
                None => format!("{} (handshaking)", p.addr),
            })
            .collect()
    }

    /// Every address known, connected or not. Useful for operators checking
    /// that a node can find its way back to the network on its own.
    pub fn known_addresses(&self) -> Vec<String> {
        self.book
            .lock()
            .map(|b| b.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn start_listener(self: &Arc<Self>) {
        let me = Arc::clone(self);
        let addr = self.listen_addr.clone();
        std::thread::spawn(move || {
            let listener = match TcpListener::bind(&addr) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("[p2p]  cannot bind {}: {}", addr, e);
                    return;
                }
            };
            println!("[p2p]  listening on {}", addr);
            for s in listener.incoming() {
                let Ok(s) = s else { continue };
                let Ok(ip) = s.peer_addr().map(|a| a.ip()) else { continue };
                // Reserve a slot before spawning a thread for the stranger.
                if me.inbound.fetch_add(1, Ordering::SeqCst) >= MAX_INBOUND {
                    me.inbound.fetch_sub(1, Ordering::SeqCst);
                    continue; // dropping the stream closes it
                }
                let over_ip = {
                    let mut m = me.inbound_ips.lock().unwrap_or_else(|e| e.into_inner());
                    let n = m.entry(ip).or_insert(0);
                    if *n >= MAX_INBOUND_PER_IP { true } else { *n += 1; false }
                };
                if over_ip {
                    me.inbound.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let slot = InboundSlot { p2p: Arc::clone(&me), ip };
                let me2 = Arc::clone(&me);
                std::thread::spawn(move || {
                    let _slot = slot;
                    me2.serve_peer(s, false)
                });
            }
        });
    }

    pub fn connect(self: &Arc<Self>, addr: &str) {
        let addr = addr.to_string();
        if let Ok(mut d) = self.dialing.lock() {
            if !d.insert(addr.clone()) {
                return; // already dialling this one
            }
        }
        let me = Arc::clone(self);
        std::thread::spawn(move || match TcpStream::connect(&addr) {
            Ok(s) => {
                println!("[p2p]  connected to {}", addr);
                // Clear the marker now rather than when the connection ends:
                // from here the peer is tracked in `peers`, and serve_peer
                // blocks for the whole life of the connection.
                if let Ok(mut d) = me.dialing.lock() {
                    d.remove(&addr);
                }
                me.serve_peer(s, true);
            }
            Err(e) => {
                eprintln!("[p2p]  connect {} failed: {}", addr, e);
                if let Ok(mut d) = me.dialing.lock() {
                    d.remove(&addr);
                }
            }
        });
    }

    fn register(&self, addr: String, out: TcpStream, outbound: bool) {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).push(Peer {
            addr,
            listen_addr: None,
            outbound,
            out,
        });
    }

    fn unregister(&self, addr: &str) {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| p.addr != addr);
    }

    fn serve_peer(self: Arc<Self>, mut stream: TcpStream, initiator: bool) {
        let addr = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into());
        let Ok(out) = stream.try_clone() else { return };
        let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        let _ = out.set_write_timeout(Some(WRITE_TIMEOUT));
        let _ = stream.set_nodelay(true);

        if initiator && write_frame(&mut stream, MSG_VERSION, &self.version_payload()).is_err() {
            return;
        }
        self.register(addr.clone(), out, initiator);

        let mut shaken = false;
        let mut window_start = std::time::Instant::now();
        let mut heavy = 0u32;
        loop {
            match read_frame(&mut stream) {
                Ok((kind, payload)) => {
                    // Nothing but VERSION or VERACK is looked at until the peer has introduced itself.
                    if !shaken && kind != MSG_VERSION && kind != MSG_VERACK {
                        eprintln!("[p2p]  {} sent message {} before the handshake; dropping", addr, kind);
                        break;
                    }
                    // Block replays and signature checks are the expensive messages: budget them.
                    if matches!(kind, MSG_NEW_BLOCK | MSG_NEW_TX | MSG_GET_BLOCKS | MSG_BLOCK_BATCH) {
                        if window_start.elapsed() > HEAVY_WINDOW {
                            window_start = std::time::Instant::now();
                            heavy = 0;
                        }
                        heavy += 1;
                        if heavy > HEAVY_PER_WINDOW {
                            eprintln!("[p2p]  {} is sending too much; dropping", addr);
                            break;
                        }
                    }
                    if let Err(e) = self.handle(kind, &payload, &mut stream, &addr) {
                        eprintln!("[p2p]  {} error: {}", addr, e);
                        break;
                    }
                    if !shaken && (kind == MSG_VERSION || kind == MSG_VERACK) {
                        shaken = true;
                        let _ = stream.set_read_timeout(Some(IDLE_TIMEOUT));
                    }
                }
                Err(_) => break,
            }
        }
        self.unregister(&addr);
    }

    fn handle(
        &self,
        kind: u8,
        payload: &[u8],
        stream: &mut TcpStream,
        conn_addr: &str,
    ) -> std::io::Result<()> {
        match kind {
            MSG_VERSION => {
                let our_height = self.chain.lock().unwrap_or_else(|e| e.into_inner()).height();
                let Some((theirs, their_nonce, their_port)) = Self::parse_version(payload) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "short version",
                    ));
                };
                if their_nonce == self.nonce {
                    // We dialled ourselves, having found our own address
                    // through gossip. Drop it and stop offering it around.
                    if let Ok(mut book) = self.book.lock() {
                        if let Ok(sock) = stream.peer_addr() {
                            book.remove(&format!("{}:{}", sock.ip(), their_port));
                        }
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "connected to self",
                    ));
                }
                self.learn_peer(conn_addr, stream, their_port);
                write_frame(stream, MSG_VERACK, &self.version_payload())?;
                write_frame(stream, MSG_GET_ADDR, &[])?;
                if theirs > our_height {
                    write_frame(stream, MSG_GET_BLOCKS, &(our_height + 1).to_le_bytes())?;
                }
            }
            MSG_VERACK => {
                let Some((theirs, their_nonce, their_port)) = Self::parse_version(payload) else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "short verack",
                    ));
                };
                if their_nonce == self.nonce {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "connected to self",
                    ));
                }
                self.learn_peer(conn_addr, stream, their_port);
                let our_height = self.chain.lock().unwrap_or_else(|e| e.into_inner()).height();
                if theirs > our_height {
                    write_frame(stream, MSG_GET_BLOCKS, &(our_height + 1).to_le_bytes())?;
                }
            }
            MSG_GET_ADDR => {
                write_frame(stream, MSG_ADDR, &self.addr_payload())?;
            }
            MSG_ADDR => {
                self.ingest_addrs(payload);
            }
            MSG_NEW_BLOCK => {
                if let Some(b) = Block::decode(payload) {
                    let h = b.header.height;
                    let res = { self.chain.lock().unwrap_or_else(|e| e.into_inner()).accept_block(b.clone()) };
                    match res {
                        Ok(hash) => {
                            println!("[p2p]  accepted block {} {}", h, &hex::encode(hash)[..16]);
                            self.broadcast_block(&b);
                        }
                        Err(_) => {
                            // Likely a gap: ask for what we are missing.
                            let our_height = self.chain.lock().unwrap_or_else(|e| e.into_inner()).height();
                            if h > our_height + 1 {
                                write_frame(stream, MSG_GET_BLOCKS, &(our_height + 1).to_le_bytes())?;
                            }
                        }
                    }
                }
            }
            MSG_GET_BLOCKS => {
                if payload.len() == 8 {
                    let mut t = [0u8; 8];
                    t.copy_from_slice(payload);
                    let from = u64::from_le_bytes(t);
                    let blocks: Vec<Vec<u8>> = {
                        let c = self.chain.lock().unwrap_or_else(|e| e.into_inner());
                        let top = c.height();
                        (from..=top)
                            .take(64)
                            .filter_map(|h| c.store.get(h))
                            .map(|b| b.encode())
                            .collect()
                    };
                    let mut out = Vec::new();
                    out.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
                    for b in blocks {
                        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                        out.extend_from_slice(&b);
                    }
                    write_frame(stream, MSG_BLOCK_BATCH, &out)?;
                }
            }
            MSG_BLOCK_BATCH => {
                let mut pos = 0usize;
                if payload.len() < 4 {
                    return Ok(());
                }
                let mut c4 = [0u8; 4];
                c4.copy_from_slice(&payload[0..4]);
                let n = u32::from_le_bytes(c4) as usize;
                pos += 4;
                let mut applied = 0u32;
                for _ in 0..n {
                    if pos + 4 > payload.len() {
                        break;
                    }
                    c4.copy_from_slice(&payload[pos..pos + 4]);
                    let blen = u32::from_le_bytes(c4) as usize;
                    pos += 4;
                    if pos + blen > payload.len() {
                        break;
                    }
                    if let Some(b) = Block::decode(&payload[pos..pos + blen]) {
                        if self.chain.lock().unwrap_or_else(|e| e.into_inner()).accept_block(b).is_ok() {
                            applied += 1;
                        }
                    }
                    pos += blen;
                }
                if applied > 0 {
                    let h = self.chain.lock().unwrap_or_else(|e| e.into_inner()).height();
                    println!("[p2p]  synced {} block(s), height now {}", applied, h);
                    write_frame(stream, MSG_GET_BLOCKS, &(h + 1).to_le_bytes())?;
                }
            }
            MSG_NEW_TX => {
                let mut pos = 0usize;
                if let Some(tx) = Transaction::decode(payload, &mut pos) {
                    let _ = self.chain.lock().unwrap_or_else(|e| e.into_inner()).accept_tx(tx);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Add an address given on the command line, so it survives a restart.
    pub fn remember_peer(&self, addr: &str) {
        self.remember(addr);
    }

    pub fn broadcast_block(&self, b: &Block) {
        self.write_to_all(MSG_NEW_BLOCK, &b.encode());
    }

    /// Send one message to every peer. The sockets are cloned under the lock and written
    /// to outside it, so one stalled peer cannot hold up everything that needs the list.
    fn write_to_all(&self, kind: u8, payload: &[u8]) {
        let targets: Vec<(String, TcpStream)> = {
            let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.iter().filter_map(|p| p.out.try_clone().ok().map(|s| (p.addr.clone(), s))).collect()
        };
        let mut dead: Vec<String> = Vec::new();
        for (addr, mut s) in targets {
            if write_frame(&mut s, kind, payload).is_err() {
                dead.push(addr);
            }
        }
        if !dead.is_empty() {
            self.peers.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| !dead.contains(&p.addr));
        }
    }

    pub fn broadcast_tx(&self, t: &Transaction) {
        self.write_to_all(MSG_NEW_TX, &t.encode());
    }
}
