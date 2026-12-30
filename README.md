# proxyctl

A command-line tool for a Linux machine that should send its traffic through a local proxy, on
a desktop or a server.

It runs the Xray core on `127.0.0.1` and manages your connections and subscriptions. It can
pick the fastest connection, send chosen sites through chosen connections, point apt, the
shell, git, ssh and Docker at the proxy and check with real requests that they use it, keep geo
files and subscriptions up to date, and turn on a kill switch (nftables) with split DNS.

You bring the server: a `vless://`, `vmess://`, `trojan://` or `ss://` link, a subscription or
an Xray config. There is no GUI and no TUN mode, so programs have to be set to use the proxy.
The proxy carries TCP only.

0.1 is an early version; try the kill switch first on a machine you can reach with a keyboard.

## Setups

- A server with no proxy app. proxyctl downloads and runs the core.
  [docs/setup-server.md](docs/setup-server.md)
- A desktop with v2rayN, proxyctl next to it. proxyctl runs its own core and copies or mirrors
  your v2rayN profiles. [docs/setup-desktop-v2rayn.md](docs/setup-desktop-v2rayn.md)
- A desktop where v2rayN stays in charge. proxyctl adds only the kill switch, split DNS, tool
  settings and checks. [docs/setup-kill-switch.md](docs/setup-kill-switch.md)

## Install

proxyctl is written for Debian 13. Other systems with systemd, apt and Python 3.11 or newer
may work.

    sudo apt install ./proxyctl_0.1.0_all.deb
    sudo proxyctl init

How to get the package, also for a machine without internet: [docs/install.md](docs/install.md).

First versions for macOS and Windows are ready for testing:
[docs/setup-macos.md](docs/setup-macos.md), [docs/setup-windows.md](docs/setup-windows.md).

## Locked out?

If the network or DNS stops working after you turned the kill switch on:

    sudo proxyctl guard off         # normal network and DNS again
    sudo proxyctl guard disable     # the same, and it stays off after a reboot

Both work when the config file is broken. A trial started with `guard try` also turns itself
off. If proxyctl itself does not run, see
[getting back in](docs/guard.md#getting-back-in-when-locked-out).

## Documentation

The package installs these pages in `/usr/share/doc/proxyctl/docs/`.

- [install.md](docs/install.md): install, upgrade, remove, offline machines
- [guard.md](docs/guard.md): the kill switch, its limits, getting back in
- [routing-and-geo.md](docs/routing-and-geo.md): routes, presets, geo files
- [v2rayn.md](docs/v2rayn.md): copying and mirroring v2rayN's profiles
- [tools.md](docs/tools.md): `tools` and `doctor`
- [updates.md](docs/updates.md): manual and automatic updates
- [config.md](docs/config.md): every key of `config.toml`
- [cli.md](docs/cli.md): every command and option (also `man proxyctl`)
- [troubleshooting.md](docs/troubleshooting.md)
- [setup-macos.md](docs/setup-macos.md): macOS, for testers
- [setup-windows.md](docs/setup-windows.md): Windows, for testers
- [roadmap.md](docs/roadmap.md): macOS and Windows
- [migrating.md](docs/migrating.md): from the older private scripts
- [design-notes.md](docs/design-notes.md): why it behaves the way it does
- [development.md](docs/development.md): code layout, tests, releases

## License

MIT, see [LICENSE](LICENSE). Xray, dnsmasq, dnscrypt-proxy and nftables are separate programs
with their own licenses; proxyctl only starts them.
