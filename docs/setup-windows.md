# Windows

proxyctl on Windows runs the core, connections, subscriptions, routes, pins, speed tests, automatic
updates, the system proxy, the settings for the terminal, git and ssh, v2rayN's profiles, and the
kill switch with split DNS (`guard`).

This is a test version, on the branch `windows`. There is no release of it. It is tested on GitHub's
Windows Server 2025 machines (Intel and AMD) against a test server. To try it on your own PC and report back,
see [Please test](#please-test).

## What you need

- Windows 10 (1809) or newer, or Windows 11, 64 bit.
- An administrator account. Every command here goes into a terminal opened as administrator:
  right-click Start, then Terminal (Admin) or Windows PowerShell (Admin).
- One connection: a `vless://`, `vmess://`, `trojan://` or `ss://` link, a subscription, or v2rayN
  with your profiles in it.

You do not need Python. The install script downloads one from python.org, checks it and keeps it for
proxyctl alone. If a download needs another proxy, see [When a download fails](#when-a-download-fails).

If v2rayN runs, turn off its system proxy and quit it first, or use another port: both use port 10808.
To keep v2rayN as your proxy, see [With v2rayN](#with-v2rayn).

## Install

    cd $HOME
    Invoke-WebRequest -UseBasicParsing https://github.com/erfnemati/proxyctl/archive/refs/heads/windows.zip -OutFile proxyctl.zip
    Expand-Archive -Force proxyctl.zip .
    powershell -ExecutionPolicy Bypass -File .\proxyctl-windows\install-windows.ps1

This installs the command and turns nothing on. The program goes to `C:\Program Files\proxyctl`,
settings and connections to `C:\ProgramData\proxyctl`, which only administrators can open. To upgrade,
do the same again; settings stay.

Close the terminal and open a new one, again as administrator, so that it finds the command.

## Set up

    proxyctl init
    proxyctl core install

Add your connection. This reads the link from the keyboard, so that it does not stay in the
terminal's history: paste it, press Enter, then Ctrl+Z and Enter.

    proxyctl add -

Or a subscription:

    proxyctl sub add https://example.com/sub --name main

Or copy the profiles from v2rayN:

    proxyctl source import v2rayn

Then see what works. The proxy is on `127.0.0.1:10808`, for HTTP and SOCKS:

    proxyctl test
    proxyctl status

## Use it

    proxyctl tools on
    proxyctl doctor

`tools on` changes these. `tools off` puts them back.

| Tool | What it changes |
|---|---|
| `system-proxy` | The proxy in Settings, Network & internet, Proxy, of the user at the desktop. Browsers and most apps use it. |
| `shell` | `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` in the system's environment variables. For new terminal windows. |
| `git` | The hosts in `tools.git_hosts`, in the system config of Git for Windows. |
| `ssh` | The same hosts, in a block at the top of `C:\ProgramData\ssh\ssh_config` and of Git's own `ssh_config`. |

One at a time works too: `proxyctl tools on system-proxy`. The settings from before are recorded and
put back exactly. A value that you change yourself in the meantime stays as you set it.

Routes, pins, presets and the rest are the same as on Linux: [routing-and-geo.md](routing-and-geo.md),
[config.md](config.md), [cli.md](cli.md). Where these pages say `sudo proxyctl`, type `proxyctl`.

## The kill switch

`guard` has the same commands and the same two modes as on Linux; [guard.md](guard.md) explains them.
It is off until you turn it on. Put what must not go around the proxy on the kill list, then try it:

    proxyctl guard kill add domain:example.org
    proxyctl guard try

The trial lasts 120 seconds and turns itself off. A restart ends it too. To keep the rules, also after
a restart, run this during the trial:

    proxyctl guard keep

To turn it off, for now or for good:

    proxyctl guard off
    proxyctl guard disable

What it does on Windows:

- The rules are filters of its own in the Windows Filtering Platform, the layer below Windows
  Firewall. Windows Firewall's rules and settings are never changed. The filters are not stored, so a
  restart always removes them; after `keep`, a service puts them back.
- A small DNS server, part of proxyctl, answers on `127.0.0.1` port 53. If another program uses that
  port, guard refuses to start.
- One name resolution rule (NRPT) sends all names there. It is in a part of the registry that Windows
  drops at a restart. The DNS servers of your network adapters are never changed.

[What is different from Linux](#what-is-different-from-linux) lists its limits here. Read them before
you rely on it.

## If the network stops working

If guard is on, this one command gives the network back. It removes guard's filters and DNS rule and
keeps guard off after a restart. It works when `proxyctl` does not:

    powershell -ExecutionPolicy Bypass -File "C:\Program Files\proxyctl\guard-off.ps1"

Restarting the PC also ends a trial. "Shut down" does not, because Windows then only sleeps (Fast
Startup); choose Restart.

Browsers have no network while the system proxy is on and the core is not running. Turn the settings
off:

    proxyctl tools off

If `proxyctl` itself does not run, turn off "Use a proxy server" by hand in Settings, Network &
internet, Proxy.

## When a download fails

Point it at another proxy you have:

    $env:HTTPS_PROXY = "http://127.0.0.1:1080"
    proxyctl core install

For the install script itself, download the Python file it names in a browser and add
`-PythonZip` with its path. It must be exactly that version; the script checks it.

Or download the core in a browser and give the file. It is `Xray-windows-64.zip` for Intel and AMD and
`Xray-windows-arm64-v8a.zip` for ARM, from the
[Xray releases](https://github.com/XTLS/Xray-core/releases):

    proxyctl core install --from $HOME\Downloads\Xray-windows-64.zip

## With v2rayN

proxyctl finds v2rayN's database when v2rayN runs, or in `%LOCALAPPDATA%\v2rayN`. Otherwise add
`--db PATH`; the file is `guiConfigs\guiNDB.db` in v2rayN's folder.

- Copy the profiles once: `proxyctl source import v2rayn`
- Follow v2rayN's changes: `proxyctl source add v2rayn --sync`

To let v2rayN run the proxy and use proxyctl only for the kill switch and the tools, quit v2rayN's TUN
mode if you use it, and run:

    proxyctl init --mode external
    proxyctl config edit

In the `[guard]` section, name v2rayN's folder and the config it writes. Use single quotes:

    allow_programs = ['C:\path\to\v2rayN']
    external_configs = ['C:\path\to\v2rayN\binConfigs\config.json']

`allow_programs` lets every program in that folder reach the internet directly, v2rayN's core among
them. Then go on with [the kill switch](#the-kill-switch). More about this way of working is in
[setup-kill-switch.md](setup-kill-switch.md); `guard wrap` is not needed on Windows and not available.

## What is different from Linux

- No `bundle` and `migrate`, no `guard wrap`, and no tools for apt, Docker and Claude Code.
- The parts are Windows services: `proxyctl-core`, `proxyctl-update`, one for a mirrored v2rayN, and
  `proxyctl-dns`, `proxyctl-guard` and `proxyctl-guard-revert` for the kill switch.

      Get-Service proxyctl-*
      Stop-Service proxyctl-core       # stop the core until the next start
      proxyctl apply                   # start it again

- The core runs under an account of its own that Windows makes for the service,
  `NT SERVICE\proxyctl-core`. `core.user` has no effect.
- Logs are files in `C:\ProgramData\proxyctl\logs`, cut to 1 MB when they pass 10 MB. `core\core.log`
  can name your servers.
- The update service looks every hour and does something when the last good update is a day old (or
  what `update.interval` says).
- `update self` does not work. Run the install script again.

The kill switch:

- **WSL, containers and virtual machines are not held.** Windows passes their traffic on by a way that
  these filters do not see. `block_forward` and `forward_allow_from` have no effect. guard says so
  when it sees such a network adapter.
- `allow_programs` lets out programs by their file, besides `allow_users` and `allow_groups`. It is
  only for Windows. A name in `allow_users` can be `NAME`, `DOMAIN\NAME` or a SID.
- If your organization sets name resolution rules by group policy, Windows ignores guard's, so guard
  refuses to start.
- A browser with its own secure DNS (DNS over HTTPS) and a program with its own DNS client do not ask
  guard. Names looked up that way do not close the kill list's addresses. Address ranges on the list
  and the `all` mode do not depend on DNS.
- In `all` mode, connections that are open when guard starts stay open until they end.
- `guard.wireguard` has no effect. For a VPN in `all` mode, put its server's address in
  `direct_allow`.
- After a restart there are a few seconds before guard's service runs in which the rules are not there.
- The servers in `dns.doh` must speak HTTP/1.1. The default ones do.
- `resolver.when_connection` takes the name of a network adapter, as `Get-NetAdapter` shows it.

## Remove

    powershell -ExecutionPolicy Bypass -File "C:\Program Files\proxyctl\uninstall.ps1"

It puts the system proxy and the other settings back, stops the services and deletes everything,
connections included. If guard is on, it is turned off first. `-KeepSettings` leaves
`C:\ProgramData\proxyctl`; after installing again, `proxyctl apply` starts the core with it.

## Please test

Takes about 30 minutes. Before you start, note your settings, to compare at the end. Paste this into
the terminal; it makes a command `Show-Net` for this window and saves what it shows:

    function Show-Net {
      Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable, ProxyServer, ProxyOverride, AutoConfigURL | Format-List | Out-String -Width 300
      Get-DnsClientServerAddress | Out-String
      Get-DnsClientNrptRule | Out-String
      netsh wfp show filters file="$env:TEMP\wfp.xml" | Out-Null
      "filters of proxyctl: " + @(Select-String -Path "$env:TEMP\wfp.xml" -SimpleMatch "<name>proxyctl").Count
    }
    Show-Net > $HOME\net-before.txt

To compare later, also in another window after pasting the function again:

    Show-Net > $HOME\net-now.txt
    Compare-Object (Get-Content $HOME\net-before.txt) (Get-Content $HOME\net-now.txt)

Keep the [command that gives the network back](#if-the-network-stops-working) at hand: this page is
not reachable without a network.

1. Install and set up, as above. `proxyctl test` should say that at least one connection works.
2. `proxyctl tools on`, then `proxyctl doctor`. Expected: `all checks passed`.
3. Open a page that shows your address in Edge and in one other browser. Expected: the address of your
   server. In a new terminal, `$env:HTTPS_PROXY` shows `http://127.0.0.1:10808`.
4. Switch the network, for example from Wi-Fi to a phone's hotspot. Browsing should still work.
5. Let the PC sleep for a few minutes and wake it. Browsing should work again within a few seconds.
6. Restart the PC. `proxyctl status` should say that the core is running, and browsing should work
   without doing anything.
7. If you use v2rayN: `proxyctl source add v2rayn --sync`, then rename a profile in v2rayN. Expected:
   `proxyctl list` shows the new name after a few seconds. `proxyctl source remove v2rayn` ends it.
8. If you use a VPN, connect it and say what happens.
9. `proxyctl tools off`, then compare as above. Expected: no output. Browsing works without the proxy.

Then the kill switch, with the tools off:

10. `proxyctl guard kill add domain:example.org`, then `proxyctl guard try 180`. Expected: no line with
    `FAIL`. While the trial runs:
    - `curl.exe -m 10 https://example.org` fails;
    - `curl.exe -m 20 -x http://127.0.0.1:10808 https://example.org` works;
    - other pages open in the browser as usual.
11. Wait until the three minutes are over. Expected: `proxyctl guard status` says that it is off,
    `curl.exe -m 10 https://example.org` works, and comparing shows nothing. If you changed the network
    since the start, the DNS servers may differ.
12. `proxyctl guard try 600`, and restart the PC during the trial. Expected: guard is off afterwards
    and browsing works.
13. `proxyctl guard try 300`, choose Shut down instead, wait until the five minutes are over and start
    the PC. Expected: guard is off within a few seconds and browsing works.
14. `proxyctl guard try`, then `proxyctl guard keep`, and restart. Expected: `guard status` says that it
    is on, and `curl.exe -m 10 https://example.org` fails.
15. With guard on, switch the network, let the PC sleep and wake it, and connect your VPN if you use
    one. Browsing should work each time, and `curl.exe -m 10 https://example.org` should still fail.
16. `proxyctl guard disable`. Expected: as in step 11.
17. `proxyctl tools on system-proxy` and `proxyctl guard on --no-trial`, then remove proxyctl as above.
    Expected: browsing works and comparing shows nothing.

Send back:

- which steps did not go as expected, and what you saw;
- what `cmd /c ver` prints, and whether the PC is Intel/AMD or ARM;
- whether you have WSL, Docker Desktop, a VPN or another firewall or antivirus program;
- after step 2: `proxyctl doctor` and `proxyctl tools status`;
- what `guard try` printed in step 10, and `proxyctl guard status` during the trial;
- if something failed: the message, `proxyctl status` and `Get-Service proxyctl-*`.

These show connection names, so replace a name that says too much. Do not send links, subscription
addresses, server names, keys, `config.json`, `state.json`, or anything from
`C:\ProgramData\proxyctl\logs`.
