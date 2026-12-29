# Troubleshooting

Start here:

    sudo proxyctl status
    sudo proxyctl test
    sudo proxyctl doctor

**Before you post output in public:** system logs (`journalctl`) can contain your server
addresses. Of proxyctl's commands only `conn export` prints a key, but many show your
connection names.

## The network is dead after turning the kill switch on

    sudo proxyctl guard off

Then see [getting back in](guard.md#getting-back-in-when-locked-out).

## No connection works

`sudo proxyctl test` tries each one. If all fail:

- check the clock (`date`): TLS fails when it is far off;
- update the subscription: `sudo proxyctl sub update`;
- check that your network lets you reach the server at all;
- a full-tunnel WireGuard connection carries the proxy's traffic too. `doctor` warns about it.

## The core does not start

    sudo proxyctl apply
    sudo journalctl -u proxyctl-core -n 50

proxyctl keeps the old config when a new one fails. A common cause is that another program
(often v2rayN) already uses the port. Change `proxy.port` or `proxy.api_port` with
`sudo proxyctl config edit`, then run `sudo proxyctl apply`.

## A link is skipped

proxyctl reads `vless`, `vmess`, `trojan` and `ss` links. It does not run hysteria2, tuic,
`ss` with a plugin, or the old h2 and QUIC transports. Recent Xray versions also removed
`allowInsecure`. The message gives the reason.

## The core or geo download fails

The download goes through proxyctl's proxy when it runs. Before that, use another proxy
(`sudo env https_proxy=http://127.0.0.1:10808 proxyctl core install`), a file
(`core install --from FILE`, `preset apply NAME --geosite FILE --geoip FILE`), or a
[bundle](install.md#a-machine-with-no-open-internet).

A geo file from a URL is installed only when a SHA-256 is published for it.

## The core restarts once a day

New geo files or a changed subscription need a restart of the core, which ends open connections.
`sudo proxyctl update auto off` stops the automatic updates; see [updates.md](updates.md).

## A program ignores the proxy

- Shell settings apply to new sessions. Log out and in again.
- `sudo proxyctl tools status` shows `stale` when settings point at an old port. Run
  `sudo proxyctl tools on` again.
- Browsers and desktop programs have their own settings. proxyctl does not change them.
- Inside a container, `127.0.0.1` is the container, not your machine. `tools on docker` sets
  up the Docker daemon (for pulling images), not the programs inside containers. For a build,
  `docker build --network host` with the proxy variables works.

## Docker cannot pull images (403 or time out)

Some registries refuse some countries. Run `sudo proxyctl tools on docker` so that pulls go
through the proxy.

## A site refuses your exit country

Send it through a connection in another country:

    sudo proxyctl route add domain:example.org --via de-1

`auto` can move to a different country when delays change. Choose one connection with
`sudo proxyctl use NAME`, or give a program its own port:

    sudo proxyctl pin add 10810 de-1

## A route or pin blocks everything

A route or pin whose connection is gone blocks, on purpose, so that traffic does not take
another way. `sudo proxyctl route list` marks it. Remove it or add it again.

## Names do not resolve with the kill switch on

    sudo proxyctl dns which name.example.com

says where a name is asked. Names that only your network knows need a rule:

    sudo proxyctl dns add domain:example.com --via network

If nothing resolves except names with such rules, the proxy is down: DNS over HTTPS goes
through it.

## guard try refuses to start

- `nft`, `dnsmasq` or `dnscrypt-proxy is not installed`: `sudo apt install nftables
  dnsmasq-base dnscrypt-proxy`.
- `kill_switch = "all"` with no allowed user or group: set `guard.allow_groups` or
  `guard.allow_users`. In managed mode, run `sudo proxyctl init` and `core install` first, so
  that the core's user exists.
- `guard`'s DNS does not start: something else may use port 53. `sudo proxyctl guard setup`
  says what. Look at `sudo journalctl -u proxyctl-dns -n 50`.

## A VM, container or routed machine has no internet with `all` mode

That is the kill switch working: forwarded traffic may reach the internet only through the
proxy. Point the program in the VM or container at the proxy (from inside, `127.0.0.1` is the
guest itself: it needs an address of the host that `proxy.address` listens on). For machines
this one routes for on purpose (a WireGuard server, a hotspot), list their interface in
`guard.forward_allow_from` and run `sudo proxyctl guard try`. See
[guard.md](guard.md#what-it-does).

## After a reboot the kill switch is gone

Only kept rules come back: run `sudo proxyctl guard keep` during a trial. An enabled
`nftables.service` erases all firewall tables at boot; `guard setup` warns about it.
