# proxyctl

proxyctl is a command-line tool for a Linux machine whose traffic should leave through a local
proxy, on a desktop or a server.

It can:

- run the Xray core on `127.0.0.1` and manage your connections and subscriptions;
- pick the fastest connection, send chosen sites through chosen connections, and give one
  connection its own local port;
- point apt, the shell, git, ssh, Docker and other tools at the proxy, and prove with real
  requests that they use it;
- keep geo files and subscriptions up to date with a timer, and on request the core and itself;
- guard the machine: a kill switch (nftables) and split DNS, with DNS over HTTPS through the
  proxy.

It does not give you a server. You need your own connection (a `vless://`, `vmess://`,
`trojan://` or `ss://` link, a subscription, or an Xray config). It has no graphical interface
and no TUN mode: programs have to be set to use the proxy, and the proxy carries TCP only.

## Status: 0.1.0, not yet tried on a real machine

All testing so far was done in Docker containers with stand-ins for parts of the system. Real
systemd, NetworkManager, reboots, a real v2rayN and real providers have
not been tried. Read [what was never tested](docs/install.md#what-was-never-tested)
before you use the kill switch. Try it first on a machine you can reach with a keyboard.

## Which setup is yours?

**A. A server with no proxy app.** proxyctl downloads and runs the core itself and does all of
the above. Guide: [docs/setup-server.md](docs/setup-server.md).

**B. A desktop that has v2rayN, with proxyctl next to it.** proxyctl runs its own core and
copies your profiles from v2rayN, once or continuously. Guide:
[docs/setup-desktop-v2rayn.md](docs/setup-desktop-v2rayn.md).

**C. A desktop where v2rayN stays in charge. "I only want the kill switch."** proxyctl runs no
core and keeps no connections. It adds the kill switch, split DNS, tool settings and checks
around v2rayN. Guide: [docs/setup-kill-switch.md](docs/setup-kill-switch.md).

## Locked out?

If the network or DNS stops working after you turned the kill switch on:

    sudo proxyctl guard off         # normal network and DNS again
    sudo proxyctl guard disable     # the same, and it stays off after a reboot

Both work even when the config file is broken. A trial started with `guard try` also turns
itself off. More ways, for when proxyctl itself does not run:
[docs/guard.md](docs/guard.md#getting-back-in-when-locked-out).

## Install

Debian 13 is what the tests use. Other systems with systemd, apt and Python 3.11 or newer may
work but were not tried. Short version, with the package file in the current folder:

    sudo apt install ./proxyctl_0.1.0_all.deb
    sudo proxyctl init

Everything about getting the package, including for an offline machine:
[docs/install.md](docs/install.md).

## Documentation

The package installs these pages in `/usr/share/doc/proxyctl/docs/`, so they can be read on a
machine with no internet.

| Page | What is in it |
|---|---|
| [install.md](docs/install.md) | install, upgrade, remove, machines without internet |
| [setup-server.md](docs/setup-server.md) | setup A |
| [setup-desktop-v2rayn.md](docs/setup-desktop-v2rayn.md) | setup B |
| [setup-kill-switch.md](docs/setup-kill-switch.md) | setup C |
| [guard.md](docs/guard.md) | how the kill switch works, its limits, getting back in |
| [v2rayn.md](docs/v2rayn.md) | copying and mirroring v2rayN's profiles |
| [tools.md](docs/tools.md) | `tools` and `doctor` |
| [routing-and-geo.md](docs/routing-and-geo.md) | routes, presets, geo files |
| [updates.md](docs/updates.md) | manual and automatic updates |
| [config.md](docs/config.md) | every key of `config.toml` |
| [cli.md](docs/cli.md) | every command and option (also `man proxyctl`) |
| [troubleshooting.md](docs/troubleshooting.md) | when something does not work |
| [migrating.md](docs/migrating.md) | from the older scripts proxyctl replaces |
| [design-notes.md](docs/design-notes.md) | why it behaves the way it does |
| [development.md](docs/development.md) | code layout, tests, releases |

## License

MIT, see [LICENSE](LICENSE). Xray, dnsmasq, dnscrypt-proxy and nftables are separate programs
with their own licenses; proxyctl only starts them.
