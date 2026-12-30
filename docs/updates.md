# Updates

By hand:

    sudo proxyctl update            # core, geo files and subscriptions
    sudo proxyctl update geo        # or core, or subs: only that part
    sudo proxyctl update self       # proxyctl itself, when it was installed from the .deb

By itself: `init` sets up a systemd timer. Once a day, at a random moment in the hour after
midnight, it updates the geo files and the subscriptions. A run missed while the machine was off
is made up for after the next start.

    proxyctl update auto                 # what is on
    sudo proxyctl update auto off        # stop it; stays off after an upgrade
    sudo proxyctl update auto on

How often and what is in `config.toml`:

    [update]
    auto = true
    interval = "daily"      # hourly | daily | weekly
    geo = true
    subs = true
    core = false
    self = false

Run `sudo proxyctl apply` after a change. `sudo journalctl -u proxyctl-update` shows what the runs
did, `systemctl list-timers proxyctl-update.timer` when the next one is.

On macOS a launchd job does this and `update self` does not work; see
[setup-macos.md](setup-macos.md#what-is-different-from-linux). The same goes for the service that does
it on Windows; see [setup-windows.md](setup-windows.md#what-is-different-from-linux).

## What can go wrong

- Downloads go through the local proxy and need a published SHA-256, as by hand.
- The core restarts only when something changed. That ends open connections.
- If the core rejects a new file, or does not come up with it, the old one comes back and the core
  runs on it. The other parts are still updated.
- A subscription that does not answer, or answers with nothing usable, keeps its connections.
- While the core is stopped nothing is updated.
- `core = true` installs each new Xray release. `sudo proxyctl core rollback` goes back.
- `self = true` installs proxyctl's latest release with apt. The .deb must match `SHA256SUMS` of
  the same release. The core restarts if it ran, the kill switch stays on.
