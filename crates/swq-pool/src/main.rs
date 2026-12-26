//! swarmqpool - a mining pool for SWARMQuantum.
//!
//! Built on the same lines as a Bitcoin pool. Miners connect over TCP and are
//! handed jobs with two targets: an easy share target that proves they are
//! working, and the real block target. Accepted shares go into a PPLNS window.
//! When a share also clears the block target the pool submits the block, and
//! once that block has matured the window decides who earned what.
//!
//! The pool holds a hot wallet, because something has to sign the payouts. Keep
//! only an operating balance on it and sweep the rest to cold storage.

mod ledger;
mod rpc;

use ledger::{Ledger, Scheme};
use rpc::NodeRpc;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use swq_chain::{Transaction, TxKind, COIN, U256, CHAIN_ID_MAINNET, CHAIN_ID_TESTNET};
use swq_core::{pow_hash, hash_meets_target, verify_pow, Hamiltonian, ENERGY_GATE};
use swq_crypto::{Address, KeyPair};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Job {
    id: u64,
    template_id: u64,
    height: u64,
    seed: [u8; 32],
    block_target: [u8; 32],
    share_target: [u8; 32],
    ham: Arc<Hamiltonian>,
    reward: u64,
}

struct Client {
    out: TcpStream,
    miner: Option<Address>,
}

struct Pool {
    node: NodeRpc,
    key: KeyPair,
    chain_id: u32,
    ledger: Mutex<Ledger>,
    job: Mutex<Option<Arc<Job>>>,
    clients: Mutex<HashMap<u64, Client>>,
    next_client: AtomicU64,
    next_job: AtomicU64,
    /// How much easier a share is than a block.
    share_factor: u64,
    scheme: Scheme,
    accepted: AtomicU64,
    rejected: AtomicU64,
    stale: AtomicU64,
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let v = hex::decode(s).ok()?;
    if v.len() != 32 { return None; }
    let mut o = [0u8; 32];
    o.copy_from_slice(&v);
    Some(o)
}

fn send_json(s: &mut TcpStream, v: &Value) -> std::io::Result<()> {
    let mut line = v.to_string();
    line.push('\n');
    s.write_all(line.as_bytes())?;
    s.flush()
}

impl Pool {
    /// Ease the block target by `share_factor` to get the share target.
    fn derive_share_target(&self, block_target: &[u8; 32]) -> [u8; 32] {
        let t = U256::from_be_bytes(block_target).mul_u64(self.share_factor);
        let max = U256::from_be_bytes(&[0xFFu8; 32]);
        if t > max { max.to_be_bytes() } else { t.to_be_bytes() }
    }

    /// Attempts one share is worth, used as its PPLNS weight.
    fn share_weight(&self, share_target: &[u8; 32]) -> u64 {
        let w = U256::from_be_bytes(share_target).work_from_target();
        (w.min(u64::MAX as u128)) as u64
    }

    fn broadcast_job(&self, job: &Job) {
        let msg = json!({
            "type": "job",
            "job_id": job.id,
            "height": job.height,
            "seed": hex::encode(job.seed),
            "share_target": hex::encode(job.share_target),
            "block_target": hex::encode(job.block_target),
            "energy_gate": ENERGY_GATE,
        });
        let mut clients = self.clients.lock().unwrap();
        clients.retain(|_, c| send_json(&mut c.out, &msg).is_ok());
    }

    /// Ask the node for work and push it out when the height moves.
    fn refresh_job(&self) {
        let res = self.node.call("getblocktemplate", json!({ "address": self.key.address().to_string() }));
        let Ok(v) = res else {
            eprintln!("[pool] node: {}", res.unwrap_err());
            return;
        };
        let (Some(tid), Some(height)) = (
            v.get("template_id").and_then(|x| x.as_u64()),
            v.get("height").and_then(|x| x.as_u64()),
        ) else { return };
        let Some(seed) = v.get("seed").and_then(|x| x.as_str()).and_then(parse_hex32) else { return };
        let Some(block_target) = v.get("target").and_then(|x| x.as_str()).and_then(parse_hex32) else { return };
        let reward = v.get("reward").and_then(|x| x.as_u64()).unwrap_or(0);

        let need = { self.job.lock().unwrap().as_ref().map(|j| j.height != height).unwrap_or(true) };
        if !need { return; }

        let share_target = self.derive_share_target(&block_target);
        let job = Arc::new(Job {
            id: self.next_job.fetch_add(1, Ordering::SeqCst),
            template_id: tid,
            height,
            seed,
            block_target,
            share_target,
            ham: Arc::new(Hamiltonian::from_seed(&seed)),
            reward,
        });
        let block_work = U256::from_be_bytes(&block_target).work_from_target();
        let two_blocks = (block_work.saturating_mul(2)).min(u64::MAX as u128) as u64;
        self.ledger.lock().unwrap().set_window_target(two_blocks);

        *self.job.lock().unwrap() = Some(Arc::clone(&job));
        println!("[pool] job {} for height {}  window {} attempts", job.id, height, two_blocks);
        self.broadcast_job(&job);
    }

    /// Check a submitted share and, when it clears the block target, send the block.
    fn handle_submit(&self, miner: Address, v: &Value) -> Value {
        let job = { self.job.lock().unwrap().clone() };
        let Some(job) = job else {
            return json!({"type":"result","accepted":false,"reason":"no job"});
        };
        let job_id = v.get("job_id").and_then(|x| x.as_u64()).unwrap_or(u64::MAX);
        if job_id != job.id {
            self.stale.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"stale job"});
        }
        let (Some(nonce), Some(solution)) = (
            v.get("nonce").and_then(|x| x.as_u64()),
            v.get("solution").and_then(|x| x.as_u64()),
        ) else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"malformed"});
        };
        let Some(traj_root) = v.get("traj_root").and_then(|x| x.as_str()).and_then(parse_hex32) else {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"malformed traj_root"});
        };

        // Cheap checks before the replay.
        if job.ham.energy(solution) > ENERGY_GATE {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"above energy gate"});
        }
        let ph = pow_hash(&traj_root, solution, nonce);
        if !hash_meets_target(&ph, &job.share_target) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"below share target"});
        }
        // Full replay: proves the training actually ran.
        if !verify_pow(&job.ham, &job.seed, nonce, solution, &traj_root, &job.share_target) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return json!({"type":"result","accepted":false,"reason":"proof does not replay"});
        }

        let weight = self.share_weight(&job.share_target);
        self.ledger.lock().unwrap().add_share(miner, weight);
        self.accepted.fetch_add(1, Ordering::Relaxed);

        // Does it also win the block?
        if hash_meets_target(&ph, &job.block_target) {
            println!("[pool] share from {} clears the block target", miner);
            match self.node.call("submitblock", json!({
                "template_id": job.template_id,
                "nonce": nonce,
                "solution": solution,
                "traj_root": hex::encode(traj_root),
            })) {
                Ok(r) => {
                    let h = r.get("height").and_then(|x| x.as_u64()).unwrap_or(job.height);
                    let hash = r.get("hash").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    println!("[pool] BLOCK {} accepted by the node: {}", h, hash);
                    self.ledger.lock().unwrap().record_block(h, hash, job.reward, miner);
                    return json!({"type":"result","accepted":true,"block":true});
                }
                Err(e) => println!("[pool] node rejected our block: {}", e),
            }
        }
        json!({"type":"result","accepted":true,"block":false})
    }

    /// Mature blocks and send anything over the threshold.
    fn run_payouts(&self) {
        let tip = match self.node.call("getinfo", json!({})) {
            Ok(v) => v.get("height").and_then(|x| x.as_u64()).unwrap_or(0),
            Err(_) => return,
        };
        let matured = { self.ledger.lock().unwrap().mature_blocks(tip) };
        if matured > 0 {
            println!("[pool] {} block(s) matured and credited", matured);
        }

        let due = { self.ledger.lock().unwrap().due_payouts() };
        if due.is_empty() { return; }

        let me = self.key.address();
        let info = match self.node.call("getbalance", json!({ "address": me.to_string() })) {
            Ok(v) => v,
            Err(e) => { eprintln!("[pool] cannot read pool balance: {}", e); return; }
        };
        let balance = info.get("balance").and_then(|x| x.as_u64()).unwrap_or(0);
        let mut nonce = info.get("nonce").and_then(|x| x.as_u64()).unwrap_or(0);

        // One recipient per transaction: this chain uses an account model, so a
        // batch is a run of transactions rather than one many-output payment.
        let fee: u64 = COIN / 10;
        for (miner, amount) in due {
            let needed = amount.saturating_add(fee);
            if balance < needed {
                println!("[pool] holding payouts: balance {} below {} needed", balance, needed);
                break;
            }
            // The fee comes out of the miner's amount, as a pool would.
            let send_amount = amount.saturating_sub(fee);
            if send_amount == 0 { continue; }

            let mut tx = Transaction {
                kind: TxKind::Transfer,
                pubkey: self.key.public_bytes(),
                to: miner,
                amount: send_amount,
                fee,
                nonce,
                signature: Vec::new(),
            };
            let msg = tx.signing_message(self.chain_id);
            tx.signature = self.key.sign(&msg);
            let raw = hex::encode(tx.encode());

            match self.node.call("sendrawtransaction", json!({ "hex": raw })) {
                Ok(r) => {
                    let txid = r.get("txid").and_then(|x| x.as_str()).unwrap_or("").to_string();
                    println!("[pool] paid {} {}.{:08} SQT  tx {}", miner,
                        send_amount / COIN, send_amount % COIN, txid);
                    self.ledger.lock().unwrap().mark_paid(&miner, amount);
                    nonce += 1;
                }
                Err(e) => {
                    eprintln!("[pool] payout to {} failed: {}", miner, e);
                    break;
                }
            }
        }
    }

    fn stats(&self) -> Value {
        let l = self.ledger.lock().unwrap();
        let miners: Vec<Value> = l.miners.iter().map(|(a, m)| json!({
            "address": a.to_string(),
            "shares": m.shares,
            "pending": m.pending,
            "paid": m.paid,
        })).collect();
        json!({
            "version": VERSION,
            "connected": self.clients.lock().unwrap().len(),
            "accepted": self.accepted.load(Ordering::Relaxed),
            "rejected": self.rejected.load(Ordering::Relaxed),
            "stale": self.stale.load(Ordering::Relaxed),
            "window_shares": l.window_len(),
            "window_weight": l.window_weight(),
            "scheme": l.scheme.name(),
            "pps_rate": l.pps_rate,
            "pps_owed": l.pps_owed,
            "mode": l.scheme.name(),
            "pps_rate": l.pps_rate,
            "pps_owed": l.pps_owed,
            "fee_percent": l.fee_percent,
            "min_payout": l.min_payout,
            "confirmations": l.confirmations,
            "blocks_found": l.blocks.len(),
            "total_pending": l.total_pending(),
            "pool_address": self.key.address().to_string(),
            "miners": miners,
        })
    }
}

fn serve_client(pool: Arc<Pool>, stream: TcpStream, id: u64) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    let Ok(out) = stream.try_clone() else { return };
    pool.clients.lock().unwrap().insert(id, Client { out, miner: None });

    let reader = BufReader::new(stream);
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");

        let reply: Value = match method {
            "authorize" => {
                match v.get("address").and_then(|x| x.as_str()).and_then(Address::parse) {
                    Some(addr) => {
                        if let Some(c) = pool.clients.lock().unwrap().get_mut(&id) {
                            c.miner = Some(addr);
                        }
                        println!("[pool] {} authorized as {}", peer, addr);
                        let job = pool.job.lock().unwrap().clone();
                        if let Some(j) = job {
                            if let Some(c) = pool.clients.lock().unwrap().get_mut(&id) {
                                let _ = send_json(&mut c.out, &json!({
                                    "type": "job",
                                    "job_id": j.id,
                                    "height": j.height,
                                    "seed": hex::encode(j.seed),
                                    "share_target": hex::encode(j.share_target),
                                    "block_target": hex::encode(j.block_target),
                                    "energy_gate": ENERGY_GATE,
                                }));
                            }
                        }
                        json!({"type":"authorized","ok":true})
                    }
                    None => json!({"type":"authorized","ok":false,"reason":"bad address"}),
                }
            }
            "submit" => {
                // A share may name its own payee, which is how a miner pays a
                // dev fee without opening a second connection. Crediting someone
                // else is only ever giving away your own work, so it is allowed.
                let authorized = pool.clients.lock().unwrap().get(&id).and_then(|c| c.miner);
                let payee = v.get("address").and_then(|x| x.as_str()).and_then(Address::parse);
                match payee.or(authorized) {
                    Some(m) => pool.handle_submit(m, &v),
                    None => json!({"type":"result","accepted":false,"reason":"not authorized"}),
                }
            }
            _ => json!({"type":"error","reason":"unknown method"}),
        };

        let mut clients = pool.clients.lock().unwrap();
        if let Some(c) = clients.get_mut(&id) {
            if send_json(&mut c.out, &reply).is_err() { break; }
        }
    }
    pool.clients.lock().unwrap().remove(&id);
}

fn serve_stats(pool: Arc<Pool>, addr: String) {
    let Ok(listener) = TcpListener::bind(&addr) else {
        eprintln!("[pool] cannot bind stats on {}", addr);
        return;
    };
    println!("[pool] stats on http://{}", addr);
    for s in listener.incoming() {
        let Ok(mut s) = s else { continue };
        let body = pool.stats().to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(), body
        );
        let _ = s.write_all(resp.as_bytes());
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut node = "127.0.0.1:19777".to_string();
    let mut bind = "0.0.0.0:19790".to_string();
    let mut stats_bind = "127.0.0.1:19791".to_string();
    let mut key_name = "pool".to_string();
    let mut fee_percent = 1.0f64;
    let mut min_payout_sqt = 1.0f64;
    let mut confirmations = 10u64;
    let mut share_factor = 4096u64;
    let mut scheme = Scheme::Pplns;
    let mut testnet = false;
    let mut datadir = PathBuf::from(
        std::env::var("SWQ_POOLDIR").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            format!("{}/.swarmquantum/pool", home)
        }),
    );

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--node" => { i += 1; node = args[i].replace("http://", "").trim_end_matches('/').to_string(); }
            "--bind" => { i += 1; bind = args[i].clone(); }
            "--stats" => { i += 1; stats_bind = args[i].clone(); }
            "--key" => { i += 1; key_name = args[i].clone(); }
            "--fee" => { i += 1; fee_percent = args[i].parse().unwrap_or(fee_percent); }
            "--min-payout" => { i += 1; min_payout_sqt = args[i].parse().unwrap_or(min_payout_sqt); }
            "--confirmations" => { i += 1; confirmations = args[i].parse().unwrap_or(confirmations); }
            "--share-factor" => { i += 1; share_factor = args[i].parse().unwrap_or(share_factor); }
            "--mode" => {
                i += 1;
                match Scheme::parse(&args[i]) {
                    Some(m) => scheme = m,
                    None => { eprintln!("--mode must be pplns, pps or solo"); return; }
                }
            }
            "--scheme" => {
                i += 1;
                match Scheme::parse(&args[i]) {
                    Some(s) => scheme = s,
                    None => { eprintln!("--scheme must be pplns, pps or solo"); return; }
                }
            }
            "--datadir" => { i += 1; datadir = PathBuf::from(&args[i]); }
            "--testnet" => { testnet = true; }
            "--help" | "-h" => {
                println!("swarmqpool [--node HOST:PORT] [--bind ADDR] [--stats ADDR] [--key NAME]");
                println!("           [--fee PERCENT] [--min-payout SQT] [--confirmations N]");
                println!("           [--share-factor N] [--scheme pplns|pps|solo] [--datadir DIR] [--testnet]");
                return;
            }
            other => { eprintln!("unknown argument: {}", other); return; }
        }
        i += 1;
    }

    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let key_path = format!("{}/.swarmquantum/wallets/{}.key", home, key_name);
    let Ok(text) = std::fs::read_to_string(&key_path) else {
        eprintln!("cannot read pool key at {}", key_path);
        eprintln!("create one with: swarmqwallet-cli new {}", key_name);
        std::process::exit(1);
    };
    let mut pk = Vec::new();
    let mut sk = Vec::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("public ") { pk = hex::decode(v.trim()).unwrap_or_default(); }
        else if let Some(v) = line.strip_prefix("secret ") { sk = hex::decode(v.trim()).unwrap_or_default(); }
    }
    let Some(key) = KeyPair::from_bytes(&pk, &sk) else {
        eprintln!("pool key at {} is not valid", key_path);
        std::process::exit(1);
    };

    let _ = std::fs::create_dir_all(&datadir);
    // Under PPS a share is worth its expected contribution to a block reward,
    // less the pool fee: one block is worth share_factor shares.
    let pps_rate = ((swq_chain::BLOCK_SUBSIDY as f64 * (1.0 - fee_percent / 100.0))
        / share_factor as f64) as u64;

    let ledger = Ledger::new(
        &datadir.join("ledger.json"),
        // Placeholder: retuned to two blocks of work when the first job arrives.
        share_factor.saturating_mul(1024),
        fee_percent,
        (min_payout_sqt * COIN as f64) as u64,
        confirmations,
        scheme,
        pps_rate,
    );

    println!("SWARMQpool v{}", VERSION);
    println!("  pool address     {}", key.address());
    println!("  node             {}", node);
    println!("  fee              {}%", fee_percent);
    println!("  minimum payout   {} SQT", min_payout_sqt);
    println!("  confirmations    {} blocks", confirmations);
    println!("  share difficulty 1/{} of a block", share_factor);
    
    match scheme {
        Scheme::Pplns => println!("                   last {} shares of work split per block found", share_factor * 2),
        Scheme::Pps => println!("                   every share paid on acceptance, pool carries the variance"),
        Scheme::Solo => println!("                   whoever finds the block takes it, less the fee"),
    }
    println!("  payout scheme    {}", scheme.name());
    if scheme == Scheme::Pps {
        println!("  pay per share    {}.{:08} SQT", pps_rate / COIN, pps_rate % COIN);
        println!("  reserve needed   the pool pays every share whether or not it finds");
        println!("                   a block, so fund it before opening to miners");
    }
    println!("  ledger           {}", datadir.join("ledger.json").display());
    println!();
    println!("  The pool key signs payouts, so it stays unlocked while the pool runs.");
    println!("  Keep only an operating balance here and sweep the rest to cold storage.");
    if scheme == Scheme::Pps {
        println!();
        println!("  PPS pays for every share whether or not a block is found, so the pool");
        println!("  absorbs the variance. Fund this wallet with a reserve before opening,");
        println!("  and watch pps_owed in the stats: it is what you have paid out ahead of");
        println!("  the blocks you have actually earned.");
    }
    println!();

    let pool = Arc::new(Pool {
        node: NodeRpc::new(&node),
        key,
        chain_id: if testnet { CHAIN_ID_TESTNET } else { CHAIN_ID_MAINNET },
        ledger: Mutex::new(ledger),
        job: Mutex::new(None),
        clients: Mutex::new(HashMap::new()),
        next_client: AtomicU64::new(1),
        next_job: AtomicU64::new(1),
        share_factor,
        scheme,
        accepted: AtomicU64::new(0),
        rejected: AtomicU64::new(0),
        stale: AtomicU64::new(0),
    });

    {
        let p = Arc::clone(&pool);
        let a = stats_bind.clone();
        std::thread::spawn(move || serve_stats(p, a));
    }
    {
        let p = Arc::clone(&pool);
        std::thread::spawn(move || loop {
            p.refresh_job();
            std::thread::sleep(Duration::from_secs(3));
        });
    }
    {
        let p = Arc::clone(&pool);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(20));
            p.run_payouts();
        });
    }

    let listener = match TcpListener::bind(&bind) {
        Ok(l) => l,
        Err(e) => { eprintln!("cannot bind {}: {}", bind, e); std::process::exit(1); }
    };
    println!("[pool] miners connect on {}", bind);
    for s in listener.incoming() {
        let Ok(s) = s else { continue };
        let id = pool.next_client.fetch_add(1, Ordering::SeqCst);
        let p = Arc::clone(&pool);
        std::thread::spawn(move || serve_client(p, s, id));
    }
}
