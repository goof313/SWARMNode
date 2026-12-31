//! Share accounting and the payout ledger.
//!
//! Follows the shape a Bitcoin pool uses: miners submit shares against an easier
//! target than the block target, shares go into a PPLNS window, and when the pool
//! finds a block the window at that moment decides who earned what. Rewards stay
//! immature until the block has enough confirmations behind it, then they land in
//! each miner's pending balance and are paid out once they clear a threshold.

/// How miners are paid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scheme {
    /// Pay per last N shares. Miners are paid out of blocks the pool actually
    /// finds, so the pool carries no variance risk and earnings swing with luck.
    Pplns,
    /// Pay per share. Every accepted share earns a fixed amount the moment it
    /// lands, whether or not a block is ever found. Steady for the miner; the
    /// pool absorbs the variance and must hold a reserve to do it.
    Pps,
    /// Solo. Whoever finds a block takes the whole reward less the pool fee.
    /// Shares are still verified so the pool can show hashrate, but they split
    /// nothing. Highest variance of the three for the miner.
    Solo,
}

impl Scheme {
    pub fn parse(s: &str) -> Option<Scheme> {
        match s.to_lowercase().as_str() {
            "pplns" => Some(Scheme::Pplns),
            "pps" => Some(Scheme::Pps),
            "solo" => Some(Scheme::Solo),
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Scheme::Pplns => "PPLNS",
            Scheme::Pps => "PPS",
            Scheme::Solo => "solo",
        }
    }
}

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use swq_crypto::Address;

/// One accepted share.
#[derive(Clone)]
pub struct Share {
    pub miner: Address,
    /// Work this share represents, in attempts.
    pub weight: u64,
}

/// A block the pool found, waiting to mature.
#[derive(Clone)]
pub struct PendingBlock {
    pub height: u64,
    pub hash: String,
    /// Coinbase value in base units.
    pub reward: u64,
    /// Who had how much weight in the PPLNS window when this block was found.
    pub snapshot: Vec<(Address, u64)>,
    /// Who actually found it, for solo mode.
    pub finder: Option<Address>,
    pub credited: bool,
}

#[derive(Clone, Copy, Default)]
pub struct MinerAccount {
    /// Matured, not yet sent.
    pub pending: u64,
    /// Sent in confirmed payout transactions.
    pub paid: u64,
    /// Accepted shares, for display.
    pub shares: u64,
}

pub struct Ledger {
    path: PathBuf,
    /// PPLNS window, newest at the back.
    window: VecDeque<Share>,
    window_weight: u64,
    /// Target total weight held in the window, in attempts.
    pub window_target: u64,
    pub miners: HashMap<Address, MinerAccount>,
    pub blocks: Vec<PendingBlock>,
    pub fee_percent: f64,
    pub min_payout: u64,
    pub confirmations: u64,
    pub scheme: Scheme,
    /// Base units credited per accepted share under PPS.
    pub pps_rate: u64,
    /// Total credited under PPS, for reserve accounting.
    pub pps_owed: u64,
}

impl Ledger {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: &Path,
        window_target: u64,
        fee_percent: f64,
        min_payout: u64,
        confirmations: u64,
        scheme: Scheme,
        pps_rate: u64,
    ) -> Self {
        let mut l = Ledger {
            path: path.to_path_buf(),
            window: VecDeque::new(),
            window_weight: 0,
            window_target,
            miners: HashMap::new(),
            blocks: Vec::new(),
            fee_percent,
            min_payout,
            confirmations,
            scheme,
            pps_rate,
            pps_owed: 0,
        };
        l.load();
        l
    }

    /// Record an accepted share.
    ///
    /// Under PPS the share earns its fixed rate immediately. Under PPLNS it
    /// joins the window and earns only when the pool next finds a block.
    pub fn add_share(&mut self, miner: Address, weight: u64) {
        self.window.push_back(Share { miner, weight });
        self.window_weight += weight;
        {
            let acct = self.miners.entry(miner).or_default();
            acct.shares += 1;
            if self.scheme == Scheme::Pps {
                acct.pending += self.pps_rate;
            }
        }
        if self.scheme == Scheme::Pps {
            self.pps_owed += self.pps_rate;
        }
        while self.window_weight > self.window_target {
            match self.window.pop_front() {
                Some(s) => self.window_weight -= s.weight,
                None => break,
            }
        }
    }

    /// Resize the PPLNS window to track current block difficulty. The window
    /// should hold a couple of blocks' worth of work, so it is set in attempts
    /// rather than in a share count: if difficulty moves, the window moves with
    /// it and a share keeps its true relative value.
    pub fn set_window_target(&mut self, attempts: u64) {
        let t = attempts.max(1);
        if t == self.window_target {
            return;
        }
        self.window_target = t;
        while self.window_weight > self.window_target {
            match self.window.pop_front() {
                Some(s) => self.window_weight -= s.weight,
                None => break,
            }
        }
    }

    pub fn window_weight(&self) -> u64 {
        self.window_weight
    }

    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    /// Collapse the current window into per-miner weights.
    fn snapshot(&self) -> Vec<(Address, u64)> {
        let mut m: HashMap<Address, u64> = HashMap::new();
        for s in self.window.iter() {
            *m.entry(s.miner).or_insert(0) += s.weight;
        }
        m.into_iter().collect()
    }

    /// Record a block the pool found. Nothing is credited until it matures.
    pub fn record_block(&mut self, height: u64, hash: String, reward: u64, finder: Address) {
        let snapshot = self.snapshot();
        // Under PPS the pool has already paid for the work, so the block's value
        // is the pool's own: it settles what PPS has been handing out.
        if self.scheme == Scheme::Pps {
            self.pps_owed = self.pps_owed.saturating_sub(reward.min(self.pps_owed));
        }
        self.blocks.push(PendingBlock {
            height,
            hash,
            reward,
            snapshot,
            finder: Some(finder),
            credited: true_if_pps(self.scheme),
        });
        self.save();
    }

    /// Credit every block that now has enough confirmations. Returns how many.
    pub fn mature_blocks(&mut self, tip_height: u64) -> usize {
        let conf = self.confirmations;
        let fee = self.fee_percent;
        let mut credited = 0usize;
        let mut credits: Vec<(Address, u64)> = Vec::new();

        // Under PPS miners were paid when they submitted, so block rewards stay
        // with the pool as the reserve those payments came out of.
        if self.scheme == Scheme::Pps {
            for b in self.blocks.iter_mut() {
                if !b.credited && tip_height >= b.height + conf {
                    b.credited = true;
                    credited += 1;
                }
            }
            if credited > 0 { self.save(); }
            return credited;
        }

        for b in self.blocks.iter_mut() {
            if b.credited || tip_height < b.height + conf {
                continue;
            }
            // Solo: the finder takes the block, less the pool fee.
            if self.scheme == Scheme::Solo {
                if let Some(f) = b.finder {
                    let paid = (b.reward as f64 * (1.0 - fee / 100.0)) as u64;
                    credits.push((f, paid));
                }
                b.credited = true;
                credited += 1;
                continue;
            }
            let total_weight: u64 = b.snapshot.iter().map(|(_, w)| *w).sum();
            if total_weight == 0 {
                b.credited = true;
                continue;
            }
            // Pool fee off the top, then split the rest by share weight.
            let distributable = (b.reward as f64 * (1.0 - fee / 100.0)) as u64;
            let mut handed_out: u64 = 0;
            for (i, (addr, w)) in b.snapshot.iter().enumerate() {
                let share = if i == b.snapshot.len() - 1 {
                    // Last miner absorbs the rounding remainder so nothing is lost.
                    distributable.saturating_sub(handed_out)
                } else {
                    ((distributable as u128 * *w as u128) / total_weight as u128) as u64
                };
                handed_out += share;
                credits.push((*addr, share));
            }
            b.credited = true;
            credited += 1;
        }

        for (addr, amount) in credits {
            self.miners.entry(addr).or_default().pending += amount;
        }
        if credited > 0 {
            self.save();
        }
        credited
    }

    /// Miners whose pending balance has cleared the payout threshold.
    pub fn due_payouts(&self) -> Vec<(Address, u64)> {
        let mut v: Vec<(Address, u64)> = self
            .miners
            .iter()
            .filter(|(_, a)| a.pending >= self.min_payout)
            .map(|(addr, a)| (*addr, a.pending))
            .collect();
        v.sort_by_key(|(a, _)| a.0);
        v
    }

    /// Move an amount from pending to paid once its transaction is accepted.
    pub fn mark_paid(&mut self, miner: &Address, amount: u64) {
        if let Some(a) = self.miners.get_mut(miner) {
            a.pending = a.pending.saturating_sub(amount);
            a.paid += amount;
        }
        self.save();
    }

    /// Undo a mark_paid when the payment did not go out.
    pub fn unmark_paid(&mut self, miner: &Address, amount: u64) {
        if let Some(a) = self.miners.get_mut(miner) {
            a.pending = a.pending.saturating_add(amount);
            a.paid = a.paid.saturating_sub(amount);
        }
        self.save();
    }

    pub fn total_pending(&self) -> u64 {
        self.miners.values().map(|a| a.pending).sum()
    }

    pub fn save(&self) {
        let miners: Vec<serde_json::Value> = self
            .miners
            .iter()
            .map(|(addr, a)| {
                serde_json::json!({
                    "address": addr.to_string(),
                    "pending": a.pending,
                    "paid": a.paid,
                    "shares": a.shares
                })
            })
            .collect();
        let blocks: Vec<serde_json::Value> = self
            .blocks
            .iter()
            .map(|b| {
                serde_json::json!({
                    "height": b.height,
                    "hash": b.hash,
                    "reward": b.reward,
                    "credited": b.credited,
                    "finder": b.finder.map(|f| f.to_string()),
                    "snapshot": b.snapshot.iter()
                        .map(|(a, w)| serde_json::json!({"address": a.to_string(), "weight": w}))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let doc = serde_json::json!({ "version": 1, "miners": miners, "blocks": blocks });
        if let Ok(text) = serde_json::to_string_pretty(&doc) {
            let tmp = self.path.with_extension("tmp");
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, &self.path);
            }
        }
    }

    fn load(&mut self) {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return };
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else { return };
        if let Some(ms) = doc.get("miners").and_then(|v| v.as_array()) {
            for m in ms {
                let Some(addr) = m.get("address").and_then(|v| v.as_str()).and_then(Address::parse) else { continue };
                self.miners.insert(addr, MinerAccount {
                    pending: m.get("pending").and_then(|v| v.as_u64()).unwrap_or(0),
                    paid: m.get("paid").and_then(|v| v.as_u64()).unwrap_or(0),
                    shares: m.get("shares").and_then(|v| v.as_u64()).unwrap_or(0),
                });
            }
        }
        if let Some(bs) = doc.get("blocks").and_then(|v| v.as_array()) {
            for b in bs {
                let snapshot = b.get("snapshot").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter().filter_map(|e| {
                        let a = e.get("address").and_then(|v| v.as_str()).and_then(Address::parse)?;
                        let w = e.get("weight").and_then(|v| v.as_u64())?;
                        Some((a, w))
                    }).collect::<Vec<_>>()
                }).unwrap_or_default();
                self.blocks.push(PendingBlock {
                    height: b.get("height").and_then(|v| v.as_u64()).unwrap_or(0),
                    hash: b.get("hash").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    reward: b.get("reward").and_then(|v| v.as_u64()).unwrap_or(0),
                    snapshot,
                    finder: b.get("finder").and_then(|v| v.as_str()).and_then(Address::parse),
                    credited: b.get("credited").and_then(|v| v.as_bool()).unwrap_or(false),
                });
            }
        }
    }
}


/// PPS blocks need no maturity crediting: the shares were already paid for.
fn true_if_pps(scheme: Scheme) -> bool {
    scheme == Scheme::Pps
}
