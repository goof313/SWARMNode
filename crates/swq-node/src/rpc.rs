//! Minimal JSON-RPC over HTTP, bound to localhost by default.

use crate::chain::Chain;
use crate::p2p::P2p;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swq_chain::{Transaction, COIN};
use swq_crypto::Address;

/// Limits on what any caller, local or not, may make the node hold or wait for.
const MAX_HEADER_LINE: u64 = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_BODY: usize = 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RPC_CONNS: usize = 64;

/// `cors_origin` is the one website allowed to call this node from a browser
/// (the hosted wallet). Any other request that names an Origin is refused
/// outright, because a page can POST without a preflight and the request would
/// otherwise still run, response or no response.
pub fn serve(
    addr: &str,
    chain: Arc<Mutex<Chain>>,
    p2p: Arc<P2p>,
    cors_origin: Option<String>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    let loopback = listener
        .local_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    println!("[rpc]  listening on http://{}", addr);
    if !loopback {
        println!("[rpc]  !! this address is not loopback: addpeer is disabled and anyone who can reach it can call the node");
    }
    match &cors_origin {
        Some(o) => println!("[rpc]  browser access allowed only from {}", o),
        None => println!("[rpc]  browser access disabled"),
    }
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= MAX_RPC_CONNS {
            live.fetch_sub(1, Ordering::SeqCst);
            continue; // dropping the stream closes it
        }
        let chain = Arc::clone(&chain);
        let p2p = Arc::clone(&p2p);
        let live2 = Arc::clone(&live);
        let cors = cors_origin.clone();
        std::thread::spawn(move || {
            let _ = handle(stream, chain, p2p, loopback, cors.as_deref());
            live2.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

/// Read one line of at most MAX_HEADER_LINE bytes. A longer one is an error, not an allocation.
fn read_limited_line(r: &mut BufReader<TcpStream>, line: &mut String) -> std::io::Result<usize> {
    line.clear();
    let n = Read::by_ref(r).take(MAX_HEADER_LINE + 1).read_line(line)?;
    if n as u64 > MAX_HEADER_LINE {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "header line too long"));
    }
    Ok(n)
}

fn reply(stream: &mut TcpStream, status: &str, body: &str, origin: Option<&str>) -> std::io::Result<()> {
    let cors = match origin {
        Some(o) => format!(
            "Access-Control-Allow-Origin: {o}\r\nVary: Origin\r\nAccess-Control-Allow-Headers: content-type\r\n\
Access-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Private-Network: true\r\n"
        ),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())
}

fn handle(
    mut stream: TcpStream,
    chain: Arc<Mutex<Chain>>,
    p2p: Arc<P2p>,
    loopback: bool,
    cors_origin: Option<&str>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(RPC_TIMEOUT))?;
    stream.set_write_timeout(Some(RPC_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    read_limited_line(&mut reader, &mut line)?;
    let is_preflight = line.starts_with("OPTIONS");
    let mut content_length = 0usize;
    let mut origin: Option<String> = None;
    let mut host: Option<String> = None;
    for _ in 0..MAX_HEADERS + 1 {
        let mut h = String::new();
        if read_limited_line(&mut reader, &mut h)? == 0 {
            break;
        }
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        let lower = t.to_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(usize::MAX);
        } else if lower.starts_with("origin:") {
            origin = Some(t["origin:".len()..].trim().to_string());
        } else if lower.starts_with("host:") {
            host = Some(lower["host:".len()..].trim().to_string());
        }
    }

    // DNS rebinding: a page on evil.example can make its own name resolve to
    // 127.0.0.1 and then talk to this node as "same origin". A loopback node
    // therefore only answers requests that name itself.
    if loopback {
        if let Some(h) = &host {
            let name = if let Some(rest) = h.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                h.split(':').next().unwrap_or("")
            };
            if !(name == "127.0.0.1" || name == "localhost" || name == "::1") {
                return reply(&mut stream, "403 Forbidden", "{\"error\":\"bad host\"}", None);
            }
        }
    }

    // A browser always names its Origin. Only the one allowed site may proceed.
    let allowed_origin: Option<&str> = match (&origin, cors_origin) {
        (None, _) => None,
        (Some(o), Some(ok)) if o == ok => Some(ok),
        (Some(_), _) => {
            return reply(&mut stream, "403 Forbidden", "{\"error\":\"origin not allowed\"}", None);
        }
    };

    if is_preflight {
        stream.write_all(
            format!(
                "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\n\
Access-Control-Allow-Methods: POST, OPTIONS\r\nAccess-Control-Allow-Headers: content-type\r\n\
Access-Control-Allow-Private-Network: true\r\nAccess-Control-Max-Age: 600\r\nContent-Length: 0\r\n\
Connection: close\r\n\r\n",
                allowed_origin.unwrap_or("null")
            )
            .as_bytes(),
        )?;
        return Ok(());
    }

    if content_length > MAX_BODY {
        return reply(&mut stream, "413 Payload Too Large", "{\"error\":\"body too large\"}", None);
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let id = req.get("id").cloned().unwrap_or(json!(1));

    let result = dispatch(method, &params, &chain, &p2p, loopback);
    let payload = match result {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": id, "error": { "message": e } }),
    };
    reply(&mut stream, "200 OK", &payload.to_string(), allowed_origin)
}

fn dispatch(
    method: &str,
    params: &Value,
    chain: &Arc<Mutex<Chain>>,
    p2p: &Arc<P2p>,
    admin: bool,
) -> Result<Value, String> {
    match method {
        "getinfo" => {
            let c = chain.lock().unwrap_or_else(|e| e.into_inner());
            let tip = c.tip();
            Ok(json!({
                "height": c.height(),
                "tip": hex::encode(tip.header.hash()),
                "target": hex::encode(tip.header.target),
                "difficulty": c.difficulty().to_string(),
                "tip_energy": c.tip_energy(),
                "energy_gate": swq_core::ENERGY_GATE,
                "mempool": c.mempool.len(),
                "peers": p2p.peer_count(),
                "chain_id": c.chain_id,
                "swarm": { "nanos": swq_core::NANOS, "spins": swq_core::N_SPINS, "steps": swq_core::STEPS },
            }))
        }
        "getblocktemplate" => {
            let addr_s = params
                .get("address")
                .and_then(|v| v.as_str())
                .ok_or("address required")?;
            let addr = Address::parse(addr_s).ok_or("bad address")?;
            let mut c = chain.lock().unwrap_or_else(|e| e.into_inner());
            let t = c.build_template(addr);
            Ok(json!({
                "template_id": t.id,
                "height": t.header.height,
                "seed": hex::encode(t.seed),
                "target": hex::encode(t.header.target),
                "energy_gate": swq_core::ENERGY_GATE,
                "txs": t.txs.len(),
                "reward": t.txs[0].amount,
            }))
        }
        "submitblock" => {
            let tid = params.get("template_id").and_then(|v| v.as_u64()).ok_or("template_id required")?;
            let nonce = params
                .get("nonce")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .ok_or("nonce required")?;
            let solution = params
                .get("solution")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
                .ok_or("solution required")?;
            let tr_hex = params.get("traj_root").and_then(|v| v.as_str()).ok_or("traj_root required")?;
            let tr = hex::decode(tr_hex).map_err(|_| "bad traj_root")?;
            if tr.len() != 32 {
                return Err("traj_root must be 32 bytes".into());
            }
            let mut traj_root = [0u8; 32];
            traj_root.copy_from_slice(&tr);

            let (hash, block) = {
                let mut c = chain.lock().unwrap_or_else(|e| e.into_inner());
                let h = c.submit_solution(tid, nonce, solution, traj_root)?;
                let b = c.tip();
                (h, b)
            };
            p2p.broadcast_block(&block);
            println!(
                "[node] accepted block {} {}  energy {}",
                block.header.height,
                &hex::encode(hash)[..16],
                {
                    let ham = swq_core::Hamiltonian::from_seed(&block.header.seed());
                    ham.energy(block.header.solution)
                }
            );
            Ok(json!({ "accepted": true, "hash": hex::encode(hash), "height": block.header.height }))
        }
        "getbalance" => {
            let addr_s = params.get("address").and_then(|v| v.as_str()).ok_or("address required")?;
            let addr = Address::parse(addr_s).ok_or("bad address")?;
            let c = chain.lock().unwrap_or_else(|e| e.into_inner());
            let bal = c.state.balance(&addr);
            Ok(json!({
                "address": addr_s,
                "balance": bal,
                "balance_sqt": format!("{}.{:08}", bal / COIN, bal % COIN),
                "nonce": c.state.nonce(&addr),
            }))
        }
        "sendrawtransaction" => {
            let raw = params.get("hex").and_then(|v| v.as_str()).ok_or("hex required")?;
            let bytes = hex::decode(raw).map_err(|_| "bad hex")?;
            let mut pos = 0usize;
            let tx = Transaction::decode(&bytes, &mut pos).ok_or("undecodable transaction")?;
            let txid = {
                let mut c = chain.lock().unwrap_or_else(|e| e.into_inner());
                c.accept_tx(tx.clone())?
            };
            p2p.broadcast_tx(&tx);
            Ok(json!({ "txid": hex::encode(txid) }))
        }
        "getblock" => {
            let h = params.get("height").and_then(|v| v.as_u64()).ok_or("height required")?;
            let c = chain.lock().unwrap_or_else(|e| e.into_inner());
            let b = c.store.get(h).ok_or("no such block")?;
            Ok(json!({
                "height": b.header.height,
                "hash": hex::encode(b.header.hash()),
                "prev_hash": hex::encode(b.header.prev_hash),
                "timestamp": b.header.timestamp,
                "target": hex::encode(b.header.target),
                "nonce": b.header.nonce,
                "solution": b.header.solution.to_string(),
                "traj_root": hex::encode(b.header.traj_root),
                "txs": b.txs.len(),
                "reward": b.txs.first().map(|t| t.amount).unwrap_or(0),
                "miner": b.txs.first().map(|t| t.to.to_string()).unwrap_or_default(),
            }))
        }
        "getpeers" => Ok(json!({
            "peers": p2p.peer_list(),
            "known": p2p.known_addresses(),
        })),
        "addpeer" => {
            if !admin {
                return Err("addpeer is disabled on a non-loopback RPC".into());
            }
            let a = params.get("addr").and_then(|v| v.as_str()).ok_or("addr required")?;
            if a.parse::<std::net::SocketAddr>().is_err() {
                return Err("addr must be IP:PORT".into());
            }
            // Remember it too, so a manually added peer survives a restart.
            p2p.remember_peer(a);
            p2p.connect(a);
            Ok(json!({ "ok": true }))
        }
        _ => Err(format!("unknown method '{}'", method)),
    }
}
