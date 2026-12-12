# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [semantic versioning](https://semver.org/).

## 0.1.0

First version. Tested in containers only; see
[what was never tested](docs/install.md#what-was-never-tested).

### Added

- Run the Xray core: connections from `vless`, `vmess`, `trojan` and `ss` links, core configs
  and subscriptions; routes, pinned ports, automatic selection, latency and speed tests.
- Checked core and geo file installs, updates and core rollback; presets for some regions and
  for AI services.
- Guard: a kill switch (`domains` or `all`) and split DNS with DNS over HTTPS through the
  proxy, with trial, keep and automatic revert.
- `tools` for apt, the shell, git, ssh, Docker and Claude Code, and `doctor`.
- v2rayN import and mirroring, and an external mode where v2rayN runs the proxy.
- A Debian package, offline bundles, and migration from the older scripts.
