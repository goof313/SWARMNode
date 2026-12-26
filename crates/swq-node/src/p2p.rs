//! Peer-to-peer gossip over plain TCP with length-prefixed frames.

use crate::chain::Chain;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use swq_chain::{Block, Transaction};

const MAGIC: u32 = 0x5351_3131; // "SQ11"
const MSG_VERSION: u8 = 1;
const MSG_VERACK: u8 = 2;
const MSG_NEW_BLOCK: u8 = 3;
const MSG_GET_BLOCKS: u8 = 4;
const MSG_BLOCK_BATCH: u8 = 5;
const MSG_NEW_TX: u8 = 6;
/// Guard against a peer announcing an absurd frame size.
const MAX_FRAME: u32 = 8 * 1024 * 1024;

struct Peer {
    addr: String,
    out: TcpStream,
}

pub struct P2p {
    chain: Arc<Mutex<Chain>>,
    peers: Mutex<Vec<Peer>>,
    listen_addr: String,
}

fn write_frame(s: &mut TcpStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    s.write_all(&MAGIC.to_le_bytes())?;
    s.write_all(&[kind])?;
    s.write_all(&(payload.len() as u32).to_le_bytes())?;
    s.write_all(payload)?;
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
    let mut payload = vec![0u8; len as usize];
    s.read_exact(&mut payload)?;
    Ok((k[0], payload))
}

impl P2p {
    pub fn new(chain: Arc<Mutex<Chain>>, listen_addr: String) -> Arc<Self> {
        Arc::new(P2p { chain, peers: Mutex::new(Vec::new()), listen_addr })
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn peer_list(&self) -> Vec<String> {
        self.peers.lock().unwrap().iter().map(|p| p.addr.clone()).collect()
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
                let me2 = Arc::clone(&me);
                std::thread::spawn(move || me2.serve_peer(s, false));
            }
        });
    }

    pub fn connect(self: &Arc<Self>, addr: &str) {
        let me = Arc::clone(self);
        let addr = addr.to_string();
        std::thread::spawn(move || match TcpStream::connect(&addr) {
            Ok(s) => {
                println!("[p2p]  connected to {}", addr);
                me.serve_peer(s, true);
            }
            Err(e) => eprintln!("[p2p]  connect {} failed: {}", addr, e),
        });
    }

    fn register(&self, addr: String, out: TcpStream) {
        self.peers.lock().unwrap().push(Peer { addr, out });
    }

    fn unregister(&self, addr: &str) {
        self.peers.lock().unwrap().retain(|p| p.addr != addr);
    }

    fn serve_peer(self: Arc<Self>, mut stream: TcpStream, initiator: bool) {
        let addr = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".into());
        let Ok(out) = stream.try_clone() else { return };

        let our_height = self.chain.lock().unwrap().height();
        if initiator && write_frame(&mut stream, MSG_VERSION, &our_height.to_le_bytes()).is_err() {
            return;
        }
        self.register(addr.clone(), out);

        loop {
            match read_frame(&mut stream) {
                Ok((kind, payload)) => {
                    if let Err(e) = self.handle(kind, &payload, &mut stream) {
                        eprintln!("[p2p]  {} error: {}", addr, e);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        self.unregister(&addr);
    }

    fn handle(&self, kind: u8, payload: &[u8], stream: &mut TcpStream) -> std::io::Result<()> {
        match kind {
            MSG_VERSION => {
                let our_height = self.chain.lock().unwrap().height();
                write_frame(stream, MSG_VERACK, &our_height.to_le_bytes())?;
                if payload.len() == 8 {
                    let mut t = [0u8; 8];
                    t.copy_from_slice(payload);
                    let theirs = u64::from_le_bytes(t);
                    if theirs > our_height {
                        write_frame(stream, MSG_GET_BLOCKS, &(our_height + 1).to_le_bytes())?;
                    }
                }
            }
            MSG_VERACK => {
                if payload.len() == 8 {
                    let mut t = [0u8; 8];
                    t.copy_from_slice(payload);
                    let theirs = u64::from_le_bytes(t);
                    let our_height = self.chain.lock().unwrap().height();
                    if theirs > our_height {
                        write_frame(stream, MSG_GET_BLOCKS, &(our_height + 1).to_le_bytes())?;
                    }
                }
            }
            MSG_NEW_BLOCK => {
                if let Some(b) = Block::decode(payload) {
                    let h = b.header.height;
                    let res = { self.chain.lock().unwrap().accept_block(b.clone()) };
                    match res {
                        Ok(hash) => {
                            println!("[p2p]  accepted block {} {}", h, &hex::encode(hash)[..16]);
                            self.broadcast_block(&b);
                        }
                        Err(_) => {
                            // Likely a gap: ask for what we are missing.
                            let our_height = self.chain.lock().unwrap().height();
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
                        let c = self.chain.lock().unwrap();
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
                        if self.chain.lock().unwrap().accept_block(b).is_ok() {
                            applied += 1;
                        }
                    }
                    pos += blen;
                }
                if applied > 0 {
                    let h = self.chain.lock().unwrap().height();
                    println!("[p2p]  synced {} block(s), height now {}", applied, h);
                    write_frame(stream, MSG_GET_BLOCKS, &(h + 1).to_le_bytes())?;
                }
            }
            MSG_NEW_TX => {
                let mut pos = 0usize;
                if let Some(tx) = Transaction::decode(payload, &mut pos) {
                    let _ = self.chain.lock().unwrap().accept_tx(tx);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn broadcast_block(&self, b: &Block) {
        let payload = b.encode();
        let mut peers = self.peers.lock().unwrap();
        peers.retain_mut(|p| write_frame(&mut p.out, MSG_NEW_BLOCK, &payload).is_ok());
    }

    pub fn broadcast_tx(&self, t: &Transaction) {
        let payload = t.encode();
        let mut peers = self.peers.lock().unwrap();
        peers.retain_mut(|p| write_frame(&mut p.out, MSG_NEW_TX, &payload).is_ok());
    }
}
