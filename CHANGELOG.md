# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [semantic versioning](https://semver.org/).

## Unreleased

- macOS, for testing: the core, connections, subscriptions, routes, pins, tests and automatic
  updates as launchd jobs, the system proxy (`tools on system-proxy`), and the shell, git and ssh
  settings. See `docs/setup-macos.md`.
- The kill switch and split DNS on macOS, with pf and a DNS service of its own. Same commands, modes
  and trials as on Linux.
- Windows, for testing: the same as on macOS, as Windows services, with v2rayN mirroring and external
  mode. The kill switch uses filters of its own in the Windows Filtering Platform and one DNS rule; both
  are gone after a restart unless kept. New key `guard.allow_programs`. See `docs/setup-windows.md`.

## 0.1.0

First version.

- Runs the Xray core: connections from `vless`, `vmess`, `trojan` and `ss` links, core configs
  and subscriptions; routes (also through the fastest connection), pinned ports, automatic
  selection, latency and speed tests. Works with Xray 26.12.
- Checked core and geo file installs and updates, core rollback, optional presets.
- Automatic updates by a systemd timer: geo files and subscriptions daily, and the core and
  proxyctl itself if you turn that on.
- Guard: a kill switch (`domains` or `all`) and split DNS with DNS over HTTPS through the
  proxy, with trial, keep and automatic revert. In `all` mode, forwarded traffic of containers
  and VMs is held too; `guard.forward_allow_from` leaves chosen interfaces alone.
- `tools` for apt, the shell, git, ssh, Docker and Claude Code, and `doctor`.
- v2rayN import and mirroring, and an external mode where v2rayN runs the proxy.
- A Debian package with the guides, offline bundles, and migration from the older scripts.
