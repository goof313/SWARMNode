# Running a SWARMQuantum pool

A pool operator runs two processes: a node that follows the chain, and the pool
that hands out work, checks shares and pays miners in SQT. Miners point
`swarmqminer` at the pool and are paid to their own `sqt1…` addresses.

## Install

```bash
curl -sL https://raw.githubusercontent.com/goof313/SWARMNode/main/install/install-node.sh -o install-node.sh
chmod +x install-node.sh
./install-node.sh
```

## Start

```bash
cd ~/swarmquantum
export PATH="$PATH:$HOME/swarmquantum/bin"

# 1. the node
swarmnode

# 2. a wallet for the pool, in another shell
swarmqwallet-cli new pool

# 3. the pool
swarmqpool --key pool --fee 1 --scheme pplns --min-payout 1
```

Miners then connect:

```bash
swarmqminer --pool your.pool.host:19790 --address sqt1theirAddress
```

## Payout schemes

`--scheme` takes one of three.

**pplns** — pay per last N shares. When the pool finds a block, the shares in
the window at that moment split it. The pool carries no variance: it only ever
pays out what it has actually earned. Miners' earnings swing with the pool's
luck. This is the default and the safest way to open a pool.

**pps** — pay per share. Every accepted share is credited the moment it lands,
at its expected value, whether or not a block is ever found. Miners get a steady
income; the pool absorbs all the variance and **needs a funded reserve**. Watch
`pps_owed` in the stats: it is what you have paid out ahead of the blocks you
have earned. If it climbs and stays high, you are paying for bad luck out of
pocket.

**solo** — whoever finds the block takes it, less your fee. Shares are still
verified so you can show hashrate, but they split nothing. Highest variance for
the miner, no risk for you.

## Your fee

`--fee` is your cut, as a percentage, taken off the top of every block before
miners are credited (and off each share under PPS). `--fee 1` is 1%.

## Settings worth understanding

| Flag | Default | Notes |
|---|---|---|
| `--share-factor` | 4096 | How much easier a share is than a block. Higher means more shares, finer accounting, more verification load on the pool. |
| `--confirmations` | 10 | Blocks to wait before a found block is credited. Protects you from crediting a block that gets reorganised away. |
| `--min-payout` | 1 SQT | Miners accumulate until they clear this, then are paid. Each payout is its own transaction with its own fee. |
| `--bind` | 0.0.0.0:19790 | Where miners connect. |
| `--stats` | 127.0.0.1:19791 | JSON stats over HTTP. Put a reverse proxy in front if you want it public. |

Share verification costs one training replay, about a millisecond. At
`--share-factor 4096` and a few hundred miners that is a small fraction of one
core, but it is not free: if you lower the share factor a long way, watch your
CPU.

## The hot wallet

The pool signs payouts, so its key is unlocked the whole time the pool runs.
That is how every pool works, and it is the main thing an attacker would go for.

- Keep only an operating balance on the pool key. Sweep the rest to a cold
  address you never put on the server.
- `~/.swarmquantum/wallets/` is created 0700 and keys 0600. Keep it that way.
- Back up the pool key. ML-DSA-44 keys have no seed phrase and no derivation:
  lose the file and the balance is gone.
- The node holds no keys at all, so it can run with much tighter permissions.
  The supplied systemd units do exactly that.

## Watching it

```bash
curl -s http://127.0.0.1:19791 | jq
```

Gives connected miners, accepted/rejected/stale shares, the PPLNS window,
blocks found, each miner's shares, pending and paid totals, and under PPS the
running `pps_owed`.

## What a miner sees

Miners are paid in SQT to the address they authorized with. Nothing is held
back beyond your fee and the per-transaction network fee. A miner can check
their balance against any node:

```bash
curl -s -X POST http://node:19777 \
  -d '{"method":"getbalance","params":{"address":"sqt1…"}}'
```


## Finding the network

A node needs to meet one peer; after that it manages itself. It gossips
addresses with everyone it meets, writes what it learns to `peers.txt` in its
data directory, and reconnects from that file on restart. A node that has run
once does not need to be told about peers again.

For the first contact it uses, in order:

1. `--peer HOST:PORT` on the command line, repeatable.
2. The addresses in `peers.txt` from previous runs.
3. The DNS seeds compiled into the build.

Seeds are hostnames rather than baked-in addresses, so a seed can be replaced
without shipping a new client. They live in `DNS_SEEDS` in
`crates/swq-node/src/p2p.rs`. **That list is empty until a public seed node
exists**, which is why a node currently has to be pointed at a peer the first
time it runs.

The node keeps up to 8 outbound connections and tops them up every 30 seconds.
It will not connect to itself: each node puts a random nonce in its handshake
and drops any connection that answers with its own.

### Running a seed node

A seed node is an ordinary node that accepts inbound connections. It needs its
P2P port reachable from outside:

```
swarmnode --datadir /var/lib/swarmnode --rpc 127.0.0.1:19777 --p2p 0.0.0.0:19778
```

Bind the RPC to localhost unless you intend to serve wallets with it. The P2P
port must be open. Behind NAT, forward it: a node advertises only its port,
and peers pair that with the address they see the connection arrive from, so
the forwarded port has to match the one the node listens on.
