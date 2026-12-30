# macOS

proxyctl on a Mac runs the core, connections, subscriptions, routes, pins, speed tests, automatic
updates, the system proxy, the shell, git and ssh settings, and the kill switch with split DNS
(`guard`).

This is a test version, on the branch `macos`. There is no release of it. It is tested on GitHub's
macOS machines against a test server: macOS 26 on Apple silicon with Python from Homebrew, macOS 15
on Intel with Python from python.org. It has not run on a Mac somebody works on yet. See
[Please test](#please-test).

## What you need

- macOS 15 or 26. Older ones may work.
- An administrator account. Almost every command needs `sudo`.
- Python 3.11 or newer. Apple's own `python3` is older. Get one of these:
  - the macOS installer from <https://www.python.org/downloads/macos/>
  - `brew install python`, if you use Homebrew
- One connection: a `vless://`, `vmess://`, `trojan://` or `ss://` link, or a subscription.

Python and the core are downloaded from the internet. If a download needs another proxy, see
[When a download fails](#when-a-download-fails).

## Install

    curl -fL -o proxyctl.tar.gz https://github.com/erfnemati/proxyctl/archive/refs/heads/macos.tar.gz
    tar -xzf proxyctl.tar.gz
    cd proxyctl-macos
    sudo ./install-macos.sh

This installs the command and turns nothing on. The code goes to `/usr/local/lib/proxyctl`, the
command to `/usr/local/bin/proxyctl`. To upgrade, do the same again; settings stay.

## Set up

    sudo proxyctl init
    sudo proxyctl core install

macOS may show a notice that a background item was added. Leave it on, or the core does not start
after a restart. It is in System Settings, General, Login Items & Extensions.

Add your connection. This reads the link from the keyboard, so that it does not stay in the shell's
history: paste it, press Return, then Ctrl+D.

    sudo proxyctl add -

Or a subscription:

    sudo proxyctl sub add https://example.com/sub --name main

Then see what works. The proxy is on `127.0.0.1:10808`, for HTTP and SOCKS:

    sudo proxyctl test
    sudo proxyctl status

## Use it

    sudo proxyctl tools on
    sudo proxyctl doctor

`tools on` changes these. `tools off` puts them back.

| Tool | What it changes |
|---|---|
| `system-proxy` | The HTTP, HTTPS and SOCKS proxy of every network service in System Settings. Browsers and most apps use it. |
| `shell` | A block in `/etc/zshenv` and `/etc/profile`, and `/etc/sudoers.d/proxyctl`. For new terminal windows. |
| `git` | The hosts in `tools.git_hosts`, in the system config of Apple's git and of Homebrew's git. |
| `ssh` | The same hosts, in `/etc/ssh/ssh_config.d/proxyctl.conf`. |

One at a time works too: `sudo proxyctl tools on system-proxy`. `claude-code` is the same as on
Linux, see [tools.md](tools.md). Docker Desktop has its own proxy settings; proxyctl does not change
them.

`system-proxy` keeps a record of the proxy settings from before and puts exactly those back. A
network service added later (a new USB adapter, for example) needs `tools on system-proxy` again;
`doctor` tells you.

Routes, pins, presets and the rest are the same as on Linux: [routing-and-geo.md](routing-and-geo.md),
[config.md](config.md), [cli.md](cli.md).

## The kill switch

`guard` has the same commands and the same two modes as on Linux; [guard.md](guard.md) explains them.
It is off until you turn it on. Put what must not go around the proxy on the kill list, then try it:

    sudo proxyctl guard kill add domain:example.org
    sudo proxyctl guard try

The trial lasts 120 seconds and turns itself off. A restart ends it too. To keep the rules, also after
a restart, run this during the trial:

    sudo proxyctl guard keep

To turn it off, for now or for good:

    sudo proxyctl guard off
    sudo proxyctl guard disable

What it does on a Mac:

- The rules are in a pf anchor of their own, `com.apple/proxyctl`, which macOS's standard rules
  already call. `/etc/pf.conf` and other rules are never changed. If your main pf rules do not have
  the line `anchor "com.apple/*"`, guard refuses to start. After guard is off, `pfctl -s Anchors -v`
  lists the anchor's name until the next restart. It is empty then.
- A small DNS server, part of proxyctl, answers on `127.0.0.1` port 53. If another program uses that
  port (dnsmasq, for example), guard refuses to start.
- The system's DNS setting is changed only in memory. System Settings keeps showing your own DNS
  servers, and a restart always brings them back.

[What is different from Linux](#what-is-different-from-linux) lists its limits here. Read them before
you rely on it.

## If the network stops working

If guard is on, this one command gives the network back. It removes guard's rules, puts the DNS
setting back and keeps guard off after a restart. It works when `proxyctl` or Python does not:

    sudo /usr/local/lib/proxyctl/guard-off.sh

Browsers have no network while the system proxy is on and the core is not running. Turn the settings
off:

    sudo proxyctl tools off

If `proxyctl` itself does not run, turn the three proxies off by hand in System Settings, Network,
your network, Details, Proxies.

## When a download fails

Point it at another proxy you have:

    sudo env https_proxy=http://127.0.0.1:1080 proxyctl core install

Or download the core in a browser and give the file. It is `Xray-macos-arm64-v8a.zip` for Apple
silicon and `Xray-macos-64.zip` for Intel, from the
[Xray releases](https://github.com/XTLS/Xray-core/releases):

    sudo proxyctl core install --from ~/Downloads/Xray-macos-arm64-v8a.zip

## What is different from Linux

- No `bundle` and `migrate`, no `guard wrap`, and no mirroring of v2rayN (`source add`). A one-time
  copy works with `source import v2rayn --db PATH`.
- The services are launchd jobs: `proxyctl.core`, `proxyctl.update` and `proxyctl.logs`, with their
  files in `/Library/LaunchDaemons`.

      sudo launchctl print system/proxyctl.core
      sudo launchctl bootout system/proxyctl.core      # stop the core until the next start
      sudo proxyctl apply                              # start it again

- Logs are files in `/var/log/proxyctl/`, cut to 1 MB when they pass 10 MB. `core.log` can name your
  servers.
- The update job runs every hour and does something when the last good update is a day old (or what
  `update.interval` says), so a Mac that was off or asleep catches up.
- `update self` does not work. Run the install script again.

The kill switch:

- Traffic that macOS forwards for others (Internet Sharing, virtual machines behind NAT) is always
  held to the rules. `block_forward` and `forward_allow_from` have no effect.
- A virtual machine bridged onto your network has its own address there and is not held.
- `guard.wireguard` has no effect. For a WireGuard tunnel in `all` mode, put its server's address in
  `direct_allow`.
- A VPN that brings its own DNS servers, and a profile with encrypted DNS, win over guard's DNS
  server. Names looked up that way do not close the kill list's addresses. Address ranges on the list
  and the `all` mode do not depend on DNS.
- In `all` mode, answers over UDP to requests that came in from the internet are blocked too.
- After a restart there are a few seconds before guard's job runs in which the rules are not there.
- The servers in `dns.doh` must speak HTTP/1.1. The default ones do.
- `resolver.when_connection` takes the name of a VPN as `scutil --nc list` shows it.
- The jobs are `proxyctl.dns`, `proxyctl.guard`, `proxyctl.guard-refresh` and, during a trial,
  `proxyctl.guard-revert`. Their logs are `dns.log` and `guard.log` in `/var/log/proxyctl/`.

## Remove

    sudo /usr/local/lib/proxyctl/uninstall.sh

It puts the system proxy and the other settings back, stops the jobs and deletes everything,
connections included. If guard is on, it is turned off first. `--keep-settings` leaves
`/etc/proxyctl` and `/var/lib/proxyctl`; after installing again, `sudo proxyctl apply` starts the core with them.

## Please test

Takes about 30 minutes. Before you start, note your proxy, DNS and pf settings, to compare at the end:

    scutil --proxy > ~/proxy-before.txt
    scutil --dns > ~/dns-before.txt
    sudo sh -c 'pfctl -s info | head -1 | cut -c1-16; pfctl -s rules' 2>/dev/null > ~/pf-before.txt

Keep the [command that gives the network back](#if-the-network-stops-working) at hand: this page is
not reachable without a network.

1. Install and set up, as above. `sudo proxyctl test` should say that at least one connection works.
2. `sudo proxyctl tools on`, then `sudo proxyctl doctor`. Expected: `all checks passed`.
3. Open a page that shows your address in Safari and in one other browser. Expected: the address of
   your server. In a new terminal window, `echo $https_proxy` shows `http://127.0.0.1:10808`.
4. Switch the network, for example from Wi-Fi to a phone's hotspot. Browsing should still work.
5. Let the Mac sleep for a few minutes and wake it. Browsing should work again within a few seconds.
6. Restart the Mac. `sudo proxyctl status` should say that the core is running, and browsing should
   work without doing anything.
7. If you use a VPN, connect it and say what happens.
8. `sudo proxyctl tools off`, then `scutil --proxy | diff ~/proxy-before.txt -`. Expected: no output.
   Browsing works without the proxy.

Then the kill switch, with the tools off:

9. `sudo proxyctl guard kill add domain:example.org`, then `sudo proxyctl guard try 180`. Expected:
   no line with `FAIL`. While the trial runs:
   - `curl -m 10 https://example.org` fails;
   - `curl -m 20 -x http://127.0.0.1:10808 https://example.org` works;
   - other pages open in the browser as usual.
10. Wait until the three minutes are over. Expected: `sudo proxyctl guard status` says that it is off,
    `curl -m 10 https://example.org` works, and these two show no difference:

        scutil --dns | diff ~/dns-before.txt -
        sudo sh -c 'pfctl -s info | head -1 | cut -c1-16; pfctl -s rules' 2>/dev/null | diff ~/pf-before.txt -

    If you changed the network since the start, the DNS servers may differ.
11. `sudo proxyctl guard try 600`, and restart the Mac during the trial. Expected: guard is off
    afterwards and browsing works.
12. `sudo proxyctl guard try`, then `sudo proxyctl guard keep`, and restart. Expected: `guard status`
    says that it is on, and `curl -m 10 https://example.org` fails.
13. With guard on, switch the network, let the Mac sleep and wake it, and connect your VPN if you use
    one. Browsing should work each time, and `curl -m 10 https://example.org` should still fail.
14. `sudo proxyctl guard disable`. Expected: as in step 10.
15. `sudo proxyctl tools on system-proxy` and `sudo proxyctl guard on --no-trial`, then remove proxyctl
    as above. Expected: browsing works, and the `diff` commands from steps 8 and 10 show nothing.

Send back:

- which steps did not go as expected, and what you saw;
- `sw_vers` and `uname -m`;
- where Python came from, python.org or Homebrew;
- after step 2: `sudo proxyctl doctor` and `sudo proxyctl tools status`;
- what `guard try` printed in step 9, and `sudo proxyctl guard status` during the trial;
- if something failed: the message, and `sudo proxyctl status`.

These show connection names, so replace a name that says too much. Do not send links, subscription
addresses, server names, keys, `config.json`, `state.json`, or anything from `/var/log/proxyctl/`.
