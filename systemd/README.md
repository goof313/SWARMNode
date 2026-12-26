# Running under systemd

Copy both units to `/etc/systemd/system/`, adjust the `User` and paths, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now swarmnode
sudo systemctl enable --now swarmqpool
```

The node unit runs with no access to any key. The pool unit is the one holding
the hot payout key, so it is the one to watch.
