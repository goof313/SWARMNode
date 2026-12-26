//! Minimal JSON-RPC over HTTP, bound to localhost by default.

use crate::chain::Chain;
use crate::p2p::P2p;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use swq_chain::{Transaction, COIN};
use swq_crypto::Address;

pub fn serve(addr: &str, chain: Arc<Mutex<Chain>>, p2p: Arc<P2p>) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    println!("[rpc]  listening on http://{}", addr);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let chain = Arc::clone(&chain);
        let p2p = Arc::clone(&p2p);
        std::thread::spawn(move || {
            let _ = handle(stream, chain, p2p);
        });
    }
    Ok(())
}

fn handle(mut stream: TcpStream, chain: Arc<Mutex<Chain>>, p2p: Arc<P2p>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let is_preflight = line.starts_with("OPTIONS");
    let mut content_length = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 {
            break;
        }
        let t = h.trim();
        if t.is_empty() {
            break;
        }
        if let Some(v) = t.strip_prefix("Content-Length:") {
            content_length = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = t.to_lowercase().strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    // A wallet served over HTTPS that calls a node on 127.0.0.1 is a
    // public-to-private request, so the browser sends a preflight first and
    // Chrome additionally demands the private-network header. Answer it, or
    // the hosted wallet cannot reach a local node at all.
    if is_preflight {
        let resp = "HTTP/1.1 204 No Content\r\n\
Access-Control-Allow-Origin: *\r\n\
Access-Control-Allow-Methods: POST, OPTIONS\r\n\
Access-Control-Allow-Headers: *\r\n\
Access-Control-Allow-Private-Network: true\r\n\
Access-Control-Max-Age: 86400\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes())?;
        return Ok(());
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let id = req.get("id").cloned().unwrap_or(json!(1));

    let result = dispatch(method, &params, &chain, &p2p);
    let payload = match result {
        Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": id, "error": { "message": e } }),
    };
    let text = payload.to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\nAccess-Control-Allow-Private-Network: true\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        text.len(),
        text
    );
    stream.write_all(resp.as_bytes())?;
    Ok(())
}

fn dispatch(
    method: &str,
    params: &Value,
    chain: &Arc<Mutex<Chain>>,
    p2p: &Arc<P2p>,
) -> Result<Value, String> {
    match method {
        "getinfo" => {
            let c = chain.lock().unwrap();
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
            let mut c = chain.lock().unwrap();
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
                let mut c = chain.lock().unwrap();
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
            let c = chain.lock().unwrap();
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
                let mut c = chain.lock().unwrap();
                c.accept_tx(tx.clone())?
            };
            p2p.broadcast_tx(&tx);
            Ok(json!({ "txid": hex::encode(txid) }))
        }
        "getblock" => {
            let h = params.get("height").and_then(|v| v.as_u64()).ok_or("height required")?;
            let c = chain.lock().unwrap();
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
            let a = params.get("addr").and_then(|v| v.as_str()).ok_or("addr required")?;
            // Remember it too, so a manually added peer survives a restart.
            p2p.remember_peer(a);
            p2p.connect(a);
            Ok(json!({ "ok": true }))
        }
        _ => Err(format!("unknown method '{}'", method)),
    }
}
