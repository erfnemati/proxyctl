# Roadmap: macOS and Windows

proxyctl runs on Linux, and on macOS without the kill switch and split DNS
([setup-macos.md](setup-macos.md), being tested). The connections, subscriptions, routing and Xray config code does not
care about the system. What does is in `platform/`, `guard/`, `tools/` and the packaging.

## What each system needs

| Part | Linux | macOS | Windows |
|---|---|---|---|
| Service and timer | systemd | launchd | Windows service, Task Scheduler |
| Kill switch | nftables | pf, with its own anchor | Windows Filtering Platform |
| Split DNS | dnsmasq, dnscrypt-proxy | `/etc/resolver`, networksetup | adapter DNS, NRPT |
| Tool settings | apt, shell, git, ssh, Docker | shell, git, ssh, Docker, system proxy | shell, git, ssh, system proxy |
| Package | .deb | install script (now), Homebrew tap or .pkg | .msi or winget |

## Order

macOS first, it is closer to Linux.

1. Done on the branch `macos`: what assumes Linux is behind the `Platform` class (paths, users,
   service names).
2. Written and tested on GitHub's macOS machines, now to be tried on real ones: macOS without the
   kill switch (core, connections, subscriptions, routes, system proxy, updates, install script).
3. macOS kill switch and DNS, with the same trial and revert rules as on Linux.
4. Windows without the kill switch.
5. Windows kill switch and DNS.

Each step needs a real machine or a VM of that system to test on. The kill switch in
particular must not ship before it has been tried there.
