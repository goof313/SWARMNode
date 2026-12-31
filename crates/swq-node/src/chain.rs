//! Chain manager: tip tracking, state replay, template construction, block intake.

use crate::store::Store;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use swq_chain::*;
use swq_core::{block_seed, Hamiltonian, ENERGY_GATE};
use swq_crypto::Address;

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A mining job handed to a miner and held until it is solved or expires.
#[derive(Clone)]
pub struct Template {
    pub id: u64,
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
    pub seed: [u8; 32],
}

/// Most transactions the mempool holds, and most one account may have waiting at once.
/// A transfer is about 3.8 KB, so the whole pool stays under about 20 MB.
pub const MAX_MEMPOOL: usize = 5000;
pub const MAX_MEMPOOL_PER_SENDER: usize = 16;
/// How far past its current nonce an account may queue a transaction.
pub const MAX_NONCE_AHEAD: u64 = 16;

pub struct Chain {
    pub store: Store,
    pub state: State,
    pub chain_id: u32,
    pub mempool: Vec<Transaction>,
    mempool_ids: HashSet<[u8; 32]>,
    pub templates: HashMap<u64, Template>,
    next_template_id: u64,
}

impl Chain {
    pub fn open(dir: &Path, chain_id: u32) -> std::io::Result<Self> {
        let store = Store::open(dir)?;
        let mut c = Chain {
            store,
            state: State::default(),
            chain_id,
            mempool: Vec::new(),
            mempool_ids: HashSet::new(),
            templates: HashMap::new(),
            next_template_id: 1,
        };
        if c.store.is_empty() {
            let g = genesis_block();
            c.store.append(&g)?;
        }
        c.replay_state();
        Ok(c)
    }

    /// Rebuild account state by replaying every stored block.
    fn replay_state(&mut self) {
        let mut st = State::default();
        let n = self.store.len();
        for h in 0..n {
            if let Some(b) = self.store.get(h as u64) {
                // Credit the coinbase and apply transfers. Blocks already in the
                // store were validated when accepted.
                for (i, tx) in b.txs.iter().enumerate() {
                    if i == 0 {
                        let e = st.accounts.entry(tx.to).or_default();
                        e.balance = e.balance.saturating_add(tx.amount);
                    } else if let Some(from) = tx.from_address() {
                        let total = tx.amount.saturating_add(tx.fee);
                        let e = st.accounts.entry(from).or_default();
                        e.balance = e.balance.saturating_sub(total);
                        e.nonce += 1;
                        let d = st.accounts.entry(tx.to).or_default();
                        d.balance = d.balance.saturating_add(tx.amount);
                        // Fees go to the block's coinbase recipient, already
                        // included in the coinbase amount above.
                    }
                }
            }
        }
        self.state = st;
    }

    pub fn height(&self) -> u64 {
        self.store.height().unwrap_or(0)
    }

    pub fn tip(&self) -> Block {
        self.store.get(self.height()).expect("tip must exist")
    }

    /// Median timestamp of the last 11 blocks, as the lower bound for a new block.
    pub fn median_time_past(&self) -> u64 {
        let h = self.height();
        let start = h.saturating_sub(10);
        let mut times: Vec<u64> = (start..=h)
            .filter_map(|x| self.store.get(x))
            .map(|b| b.header.timestamp)
            .collect();
        if times.is_empty() {
            return 0;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    /// Target for the block at `height`.
    pub fn target_for_height(&self, height: u64) -> [u8; 32] {
        if height == 0 {
            return genesis_target();
        }
        let prev = match self.store.get(height - 1) {
            Some(b) => b,
            None => return genesis_target(),
        };
        // Retarget only on interval boundaries; otherwise inherit.
        if height % RETARGET_INTERVAL != 0 {
            return prev.header.target;
        }
        let window_start_height = height.saturating_sub(RETARGET_INTERVAL);
        let first = match self.store.get(window_start_height) {
            Some(b) => b,
            None => return prev.header.target,
        };
        let elapsed = prev.header.timestamp.saturating_sub(first.header.timestamp);
        next_target(&prev.header.target, elapsed, RETARGET_INTERVAL)
    }

    /// Build a mining job paying to `miner`.
    pub fn build_template(&mut self, miner: Address) -> Template {
        let height = self.height() + 1;
        let prev = self.tip();
        let target = self.target_for_height(height);

        // Pick transactions that are valid against current state.
        let mut chosen: Vec<Transaction> = Vec::new();
        let mut fees: u64 = 0;
        let mut seen_nonce: HashMap<Address, u64> = HashMap::new();
        for tx in self.mempool.iter() {
            if chosen.len() + 1 >= MAX_BLOCK_TXS {
                break;
            }
            let Some(from) = tx.from_address() else { continue };
            let expected = *seen_nonce.get(&from).unwrap_or(&self.state.nonce(&from));
            if tx.nonce != expected {
                continue;
            }
            let total = tx.amount.saturating_add(tx.fee);
            if self.state.balance(&from) < total {
                continue;
            }
            seen_nonce.insert(from, expected + 1);
            fees = fees.saturating_add(tx.fee);
            chosen.push(tx.clone());
        }

        let mut txs = vec![Transaction::coinbase(miner, subsidy_at(height) + fees, height)];
        txs.extend(chosen);

        let mut timestamp = now_secs();
        let floor = self.median_time_past() + 1;
        if timestamp < floor {
            timestamp = floor;
        }

        let header = BlockHeader {
            version: 1,
            height,
            prev_hash: prev.header.hash(),
            merkle_root: merkle_root(&txs),
            timestamp,
            target,
            nonce: 0,
            solution: 0,
            traj_root: [0u8; 32],
        };
        let seed = block_seed(
            &header.prev_hash,
            &header.merkle_root,
            header.height,
            header.timestamp,
            ENERGY_GATE,
        );

        let id = self.next_template_id;
        self.next_template_id += 1;
        let t = Template { id, header, txs, seed };
        // Keep only recent templates.
        if self.templates.len() > 64 {
            let cutoff = id.saturating_sub(64);
            self.templates.retain(|k, _| *k > cutoff);
        }
        self.templates.insert(id, t.clone());
        t
    }

    /// Complete a template with a submitted proof and try to accept it.
    pub fn submit_solution(
        &mut self,
        template_id: u64,
        nonce: u64,
        solution: u64,
        traj_root: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let t = self
            .templates
            .get(&template_id)
            .ok_or_else(|| "unknown or expired template".to_string())?
            .clone();
        let mut block = Block { header: t.header.clone(), txs: t.txs.clone() };
        block.header.nonce = nonce;
        block.header.solution = solution;
        block.header.traj_root = traj_root;
        self.accept_block(block)
    }

    /// Validate and append a block that extends the current tip.
    pub fn accept_block(&mut self, block: Block) -> Result<[u8; 32], String> {
        let h = block.header.height;
        let tip_height = self.height();
        if h != tip_height + 1 {
            return Err(format!("height {} does not extend tip {}", h, tip_height));
        }
        let prev = self.tip();
        if block.header.prev_hash != prev.header.hash() {
            return Err("prev_hash does not match tip".to_string());
        }
        let expected_target = self.target_for_height(h);
        let mtp = self.median_time_past();
        let new_state = validate_block(
            &block,
            Some(&prev.header),
            &expected_target,
            mtp,
            now_secs(),
            &self.state,
            self.chain_id,
        )
        .map_err(|e| e.to_string())?;

        self.store.append(&block).map_err(|e| e.to_string())?;
        self.state = new_state;

        // Drop mined transactions from the mempool.
        let mined: Vec<[u8; 32]> = block.txs.iter().map(|t| t.txid()).collect();
        self.mempool.retain(|t| !mined.contains(&t.txid()));
        self.mempool_ids = self.mempool.iter().map(|t| t.txid()).collect();
        self.templates.clear();

        Ok(block.header.hash())
    }

    /// Accept a transaction into the mempool after checking it fully.
    ///
    /// The cheap checks run first and the signature last: verifying an ML-DSA
    /// signature costs real CPU, and anyone on the network can send us junk.
    pub fn accept_tx(&mut self, tx: Transaction) -> Result<[u8; 32], String> {
        if tx.kind != TxKind::Transfer {
            return Err("only transfers may be submitted".into());
        }
        let from = tx.from_address().ok_or("bad sender")?;
        let cur_nonce = self.state.nonce(&from);
        if tx.nonce < cur_nonce {
            return Err(format!("nonce {} already used (account at {})", tx.nonce, cur_nonce));
        }
        if tx.nonce > cur_nonce.saturating_add(MAX_NONCE_AHEAD) {
            return Err("nonce too far ahead".into());
        }
        let total = tx.amount.saturating_add(tx.fee);
        if self.state.balance(&from) < total {
            return Err("insufficient funds".into());
        }
        let id = tx.txid();
        if self.mempool_ids.contains(&id) {
            return Err("already in mempool".into());
        }
        if self.mempool.len() >= MAX_MEMPOOL {
            return Err("mempool is full".into());
        }
        let queued = self.mempool.iter().filter(|t| t.from_address() == Some(from)).count();
        if queued >= MAX_MEMPOOL_PER_SENDER {
            return Err("too many transactions waiting from this account".into());
        }
        let msg = tx.signing_message(self.chain_id);
        if !swq_crypto::verify_signature(&tx.pubkey, &msg, &tx.signature) {
            return Err("invalid signature".into());
        }
        self.mempool_ids.insert(id);
        self.mempool.push(tx);
        Ok(id)
    }

    /// Estimated network difficulty, as expected attempts per block.
    pub fn difficulty(&self) -> u128 {
        U256::from_be_bytes(&self.tip().header.target).work_from_target()
    }

    /// Energy of the tip's solution, the quality of its training run.
    pub fn tip_energy(&self) -> i64 {
        let tip = self.tip();
        if tip.header.height == 0 {
            return 0;
        }
        let ham = Hamiltonian::from_seed(&tip.header.seed());
        ham.energy(tip.header.solution)
    }
}
