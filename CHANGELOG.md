# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [semantic versioning](https://semver.org/).

## 0.1.0

First version. Tested in containers only; see
[what was never tested](docs/install.md#what-was-never-tested).

### Added

- Run the Xray core: connections from `vless`, `vmess`, `trojan` and `ss` links, core configs
  and subscriptions; routes, pinned ports, automatic selection, latency and speed tests.
- Routes through the fastest connection (`route add ... --via auto`), also when everything else
  goes direct. `doctor` accepts a direct answer when a route says so.
- Checked core and geo file installs, updates and core rollback; optional presets.
- Automatic updates with a systemd timer: geo files and subscriptions daily, and if you want the
  core and proxyctl itself. `[update]` in the config, `update auto on|off`, `update self`.
- The default geo files that come with the core are updated too, from where Xray takes them.
- Guard: a kill switch (`domains` or `all`) and split DNS with DNS over HTTPS through the
  proxy, with trial, keep and automatic revert.
- `kill_switch = "all"` lets chrony and ntpsec set the clock, not only systemd-timesyncd.
- `tools` for apt, the shell, git, ssh, Docker and other tools, and `doctor`.
- v2rayN import and mirroring, and an external mode where v2rayN runs the proxy.
- A Debian package, offline bundles, and migration from the older scripts.
- `guard.forward_allow_from`: interfaces whose forwarded traffic guard leaves alone, for a
  machine that routes for others on purpose (a WireGuard server, a shared hotspot).
- The package installs the guides in `/usr/share/doc/proxyctl/docs/`, with the changelog and
  license next to the README, so the README's links work on a machine with no internet.

### Fixed

- A reboot during a trial always ends with working DNS and the kept state. Before, a reboot
  during the first `guard try` without `guard setup` left `/etc/resolv.conf` pointing at
  guard's DNS, which was no longer running. `try` now enables the boot unit first; without
  `guard setup` only for that trial.
- `kill_switch = "all"` holds forwarded traffic from every interface, so virtual machines on
  `virbr0` and other bridges are held like containers. Before, only interfaces named `docker*`
  and `br-*` were. After upgrading, machines this one routes for lose direct internet in `all`
  mode unless their interface is in `guard.forward_allow_from`.
