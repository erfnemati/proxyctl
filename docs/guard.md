# The kill switch (guard)

`proxyctl guard` closes the ways around the proxy and keeps DNS from leaking or lying. It is
off until you turn it on. Installing or upgrading never turns it on.

## What it does

Two modes, set by `guard.kill_switch` in [config.toml](config.md):

| | `domains` (default) | `all` |
|---|---|---|
| Closed to direct connections | the addresses of the names and ranges on the kill list | everything on the internet |
| Who may still go there directly | the proxy's user or group | the proxy's user or group |
| Stays open for everyone | everything else | your local network, DHCP, marked WireGuard packets, `direct_allow`, and NTP from the time service (systemd-timesyncd, chrony or ntpsec) |
| Use it when | a few services must never see your real address | nothing may leave without the proxy |

The "proxy's user or group" is the core's own user `_proxyctl` when proxyctl runs the core,
plus `guard.allow_users` and `guard.allow_groups`.

Traffic this machine forwards for others (containers, virtual machines, anything it routes) is
held to the same rules while `guard.block_forward` is on, the default. In `domains` mode the
kill list is closed to it. In `all` mode every new forwarded connection to the internet is
blocked, whatever interface it comes in on (`docker0`, `virbr0`, any bridge or tunnel); replies,
the local network's ranges and `direct_allow` pass. Containers and VMs have no user that could
be allowed, so in `all` mode they reach the internet only through the proxy.

If this machine routes for other machines whose traffic should pass, for example as a WireGuard
server (`wg0`) or a shared hotspot connection, list those interfaces in
`guard.forward_allow_from`: forwarded traffic that comes in on them is left alone in both modes.
A name ending in `*` matches every interface starting with it (`"wg*"`). This is a trade-off:
those machines then go out directly, past the kill switch.

    [guard]
    forward_allow_from = ["wg0"]

The kill list is empty at first. In `domains` mode, fill it:

    sudo proxyctl guard kill add geosite:openai domain:example.org 198.51.100.0/24
    sudo proxyctl guard kill list
    sudo proxyctl preset apply ai-services

In both modes a small DNS server (dnsmasq) on `127.0.0.1` answers this machine:

| Name | Asked from |
|---|---|
| a proxy server's name, a WireGuard peer's name | the network's DNS, or the proxy could never start |
| a name on the kill list | DNS over HTTPS through the proxy |
| a name with a `network` rule | the network's DNS |
| a name with a `proxy` rule | DNS over HTTPS through the proxy |
| a name with a resolver's rule | that resolver while its VPN is up, else the network's DNS |
| every other name | `domains`: the network's DNS. `all`: DNS over HTTPS through the proxy |

On a filtered network the network's DNS may give false answers. In `domains` mode you can send
every other name through the proxy too: set `other = "proxy"` under `[dns]`.

    sudo proxyctl dns add domain:lan domain:example.com --via network
    sudo proxyctl dns list
    sudo proxyctl dns which example.com

## Limits

Know these before you rely on it.

- **`domains` mode only knows addresses that were looked up through it.** A program with its
  own DNS (a browser's "secure DNS"), or a fixed IP address, gets past the names. Turn secure
  DNS off, list address ranges too, or use `all`.
- **Shared addresses.** Many sites share the addresses of large CDNs. Closing one name can close
  others, and can close your own proxy server if it sits behind the same CDN. Then give the
  proxy's user or group in `allow_users` or `allow_groups`.
- **Open connections.** In `all` mode, connections that were already open stay open. Restart
  programs, or reboot, after turning it on.
- **Bridged virtual machines.** A VM bridged straight onto your network (its own address
  from your router, on a bridge that also holds the network card) is not routed by this
  machine. Guard sees its traffic only when the kernel passes bridged traffic through the
  firewall (the `br_netfilter` module, which Docker loads). VMs behind NAT (libvirt's default
  `virbr0`, Docker, Podman, LXC) are routed and held.
- **Forwarded incoming connections in `all` mode.** A new connection from the internet to a
  container or VM with a public address (routed IPv6, for example) is blocked like an outgoing
  one. Port forwards to private addresses (Docker's `-p`) pass. List the interface it comes in
  on in `guard.forward_allow_from` if you need it.
- **The proxy carries TCP only.** In `all` mode, things that need UDP (QUIC, many games and
  calls) do not work.
- **Time sync goes out directly in `all` mode.** The clock has to be right before TLS, and so
  the proxy, works. Only the users of the time services that exist may send NTP: `systemd-timesync`,
  `_chrony` or `chrony`, and `ntpsec`. ntpsec sends from a socket root opened, so with it root may
  also send from port 123 to port 123. Other programs' NTP is blocked.
- **Incoming connections to this machine are never filtered.** This is not an inbound
  firewall.
- **The network sees your proxy server's name** when it is looked up.
- **Any local user can use the proxy** on `127.0.0.1`.
- **Root can undo it.** It protects against leaks by mistake, not against a program with root.

## Turning it on

First install the hooks, once:

    sudo proxyctl guard setup

With NetworkManager, this tells it to leave `/etc/resolv.conf` alone, refreshes the rules when
the network changes, and marks the WireGuard connections you list in `guard.wireguard` so their
packets may leave. Without NetworkManager it stops the DHCP client from rewriting
`resolv.conf`. It also installs the boot unit. Read its warnings.

Then try it:

    sudo proxyctl guard try          # 120 seconds by default (guard.trial_seconds)
    sudo proxyctl guard try 600

The timer that turns it off again is started before anything changes, and does not depend on
your terminal or ssh session. `try` ends by checking with real requests that direct
connections are blocked, that the proxy answers and that names resolve. `sudo proxyctl guard
check` repeats that.

    sudo proxyctl guard keep         # keep these rules, also after a reboot
    sudo proxyctl guard revert       # end the trial now

A trial that runs out puts things back as they were: the rules you kept if guard was on, else
off. A reboot during a trial does the same: the boot unit puts the kept rules back, or turns
guard off and gives DNS back to the network. If the boot unit was not installed yet (no `guard
setup`), `try` enables it for that trial only and it is disabled again when the trial ends
without `keep`.

`sudo proxyctl guard on` turns on rules you kept before. With settings that were never kept it
starts a trial instead; `--no-trial` skips that.

To see the generated firewall and DNS files without changing anything:

    sudo proxyctl guard render
    sudo proxyctl guard status

## Changing it while it is on

- A new DNS rule or kill entry applies at once and needs no trial.
- A change in `[guard]` or `[dns]` in the config needs a new trial: `sudo proxyctl guard try`.
  `guard status` says when the config and the running rules differ.
- Network changes, core config changes and new geo files refresh the rules by themselves.
  `sudo proxyctl guard refresh` does it by hand.

## Turning it off

| Command | Effect |
|---|---|
| `sudo proxyctl guard off` | normal network and DNS now. If you had kept the rules, they return at the next boot |
| `sudo proxyctl guard disable` | off now and after reboots. `guard on` undoes it |
| `sudo proxyctl guard teardown` | removes what `guard setup` installed. Guard must be off |

`off`, `disable`, `revert` and `status` work even when `config.toml` cannot be read.

## Getting back in when locked out

Try these in order. You need root, so keep a way to get a root shell (the console of your
server provider, a local keyboard). This page is also on the machine, for when nothing loads:
`less /usr/share/doc/proxyctl/docs/guard.md`.

**1. Wait.** A trial turns itself off. `sudo proxyctl guard status` shows the time left.

**2. Turn it off.**

    sudo proxyctl guard disable

**3. If programs still cannot connect,** they may be pointed at a proxy that is down:

    sudo proxyctl tools off

Then log out and in again.

**4. If DNS does not work after a reboot,** `/etc/resolv.conf` may still point at guard's DNS
server (`nameserver 127.0.0.1`) while it is not running, for example when the boot unit could
not run. `sudo proxyctl guard off` puts it back.

**5. If proxyctl itself does not run,** undo it by hand.

    sudo nft delete table inet proxyctl
    sudo systemctl disable --now proxyctl-guard.service proxyctl-guard-refresh.path
    sudo systemctl stop proxyctl-dns.service proxyctl-doh.service
    echo off | sudo tee /var/lib/proxyctl/guard/mode

If you use NetworkManager, give DNS back to it:

    sudo rm -f /etc/NetworkManager/conf.d/90-proxyctl.conf /etc/NetworkManager/dispatcher.d/90-proxyctl
    sudo systemctl restart NetworkManager

Without NetworkManager, remove the DHCP client hook:

    sudo rm -f /etc/dhcp/dhclient-enter-hooks.d/proxyctl

and delete the line `nohook resolv.conf` from `/etc/dhcpcd.conf` if proxyctl added it.

Then look at `/etc/resolv.conf`. If it still says `nameserver 127.0.0.1`, put the old one back.
If the file `/var/lib/proxyctl/guard/resolv.conf.link` exists, the old one was a link:

    sudo ln -sfn "$(cat /var/lib/proxyctl/guard/resolv.conf.link)" /etc/resolv.conf

Otherwise:

    sudo cp /var/lib/proxyctl/guard/resolv.conf.orig /etc/resolv.conf

If neither file exists, write `nameserver` and your router's address into `/etc/resolv.conf`.

Rebooting alone removes the firewall table, but kept rules come back at boot. Use step 2 or 5
first.
