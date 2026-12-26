# SWARMNode

The full node and mining pool for [SWARMQuantum](https://github.com/goof313/SWARMQuantum).

| Binary | What it does |
|---|---|
| `swarmnode` | Follows the chain: validates blocks, gossips with peers, serves JSON-RPC. Holds no keys. |
| `swarmqpool` | A mining pool. Hands out work, verifies shares, pays miners in SQT. |
| `swarmqwallet-cli` | Creates keys, shows addresses, signs transactions. |

## Install

```bash
curl -sL https://raw.githubusercontent.com/goof313/SWARMNode/main/install/install-node.sh -o install-node.sh
chmod +x install-node.sh
./install-node.sh
```

## Run a node

```bash
swarmnode                                   # mainnet, ~/.swarmquantum
swarmnode --testnet --datadir /tmp/swqtest  # a throwaway chain
swarmnode --peer other.node.host:19778      # connect to a peer
```

RPC listens on `127.0.0.1:19777`, P2P on `0.0.0.0:19778`.

```bash
curl -s -X POST http://127.0.0.1:19777 -d '{"method":"getinfo","params":{}}'
```

Methods: `getinfo`, `getblock`, `getbalance`, `getblocktemplate`, `submitblock`,
`sendrawtransaction`, `getpeers`, `addpeer`.

## Run a pool

```bash
swarmqwallet-cli new pool
swarmqpool --key pool --fee 1 --scheme pplns --min-payout 1
```

Three payout schemes: `pplns`, `pps`, `solo`. Full guidance, including what each
costs you in variance and what the hot wallet means for your security, is in
[docs/POOL-OPERATORS.md](docs/POOL-OPERATORS.md).

Miners connect on port 19790; pool stats are JSON on 19791.

## Mine solo

Point the miner straight at your own node:

```bash
swarmqminer --node 127.0.0.1:19777 --address sqt1yourAddress
```

## systemd

Units for both services are in `systemd/`. The node unit runs with no key access
at all; the pool unit is the one that holds the hot payout key.

## Before mainnet

`PREMINE_ADDRESS` in `swq-chain` decides who receives the 100 billion SQT
genesis premine. While it is unset the premine goes to an unspendable address
and the node says so loudly at startup. Set it, and start from an empty datadir,
before launching a real network.

MIT licensed.
