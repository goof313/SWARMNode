# Running under systemd

The node and the pool run as DIFFERENT users. The node holds no keys and cannot
see the pool's home directory; the pool user owns the hot payout key.

```bash
sudo useradd --system --home /var/lib/swarmnode --shell /usr/sbin/nologin swarmnode
sudo useradd --create-home --shell /usr/sbin/nologin swarmq
sudo install -m 0755 ~/swarmquantum/bin/swarmnode ~/swarmquantum/bin/swarmqpool \
     ~/swarmquantum/bin/swarmqwallet-cli /usr/local/bin/

# the pool key is created by the pool user and stays 0600 in a 0700 directory
sudo -u swarmq swarmqwallet-cli new pool

sudo cp swarmnode.service swarmqpool.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now swarmnode swarmqpool
```

Firewall: open only the node's P2P port (19778) and the pool's miner port
(19790) to the internet. The RPC (19777) and stats (19791) bind to localhost and
must stay closed.

Check what systemd thinks of the sandboxing with
`systemd-analyze security swarmnode swarmqpool`.
