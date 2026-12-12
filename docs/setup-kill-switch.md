# Setup C: a desktop with v2rayN, I only want the kill switch

v2rayN keeps running your proxy and keeps your profiles. proxyctl adds the kill switch and
split DNS around it, and can point apt, git and other tools at it. proxyctl installs no core.

Read the limits first:

- It has not been tried with a real v2rayN or a real desktop. Keep a way back:
  `sudo proxyctl guard off`.
- v2rayN's TUN mode is not covered. Use v2rayN as a normal local proxy.
- The proxy must be set in your programs. With everything closed, a program that does not use
  the proxy has no internet at all. That is the point of a kill switch.

Install the package first: [install.md](install.md).

## 1. Check v2rayN's local port

Start v2rayN and connect. Its local port is usually 10808. It must answer both as SOCKS and
HTTP. This should print a status line with `204`:

    curl -sI -x http://127.0.0.1:10808 https://www.gstatic.com/generate_204

## 2. Set proxyctl up in external mode

    sudo proxyctl init --mode external

Use `--port N` if v2rayN uses another port.

## 3. Choose how much to close

**Everything except v2rayN** (the usual meaning of "kill switch"). Run
`sudo proxyctl config edit`. The file already has a `[guard]` section. Change these three lines
in it, with your own user name in the path:

    kill_switch = "all"
    allow_groups = ["proxyctl-out"]
    external_configs = ["/home/YOU/.local/share/v2rayN/binConfigs/config.json"]

`allow_groups` names the group that may reach the internet directly. `external_configs` is the
config v2rayN writes for its running server; proxyctl reads the server's name from it, so that
v2rayN can still look it up when everything else goes through the proxy. Check that the file
exists.

Then make v2rayN start in that group (`YOU` is your login name):

    sudo proxyctl guard wrap v2rayn --user YOU

This creates the group, adds you to it, and adds menu and autostart entries in your own
folders that start v2rayN with `sg proxyctl-out`. Now:

1. In v2rayN, turn off its own "start on boot" setting.
2. Quit v2rayN. Log out and log in again.
3. Start v2rayN from the menu.

If the menu entry is not found, give the program: `--exec PATH`.

**Or only a list of services.** Keep `kill_switch = "domains"` (the default) and say what to
close. Then only those are unreachable without v2rayN, and everything else works as before. You
do not need the group or `wrap` for this.

    sudo proxyctl preset apply ai-services
    sudo proxyctl guard kill add domain:example.org

guard will note that no user is allowed out. That is fine here, unless v2rayN's server shares
an address with a listed name.

In this mode, turn off "secure DNS" (DNS over HTTPS) in your browser. See
[the limits](guard.md#limits).

## 4. Point your tools at the proxy

In "everything" mode, nothing else reaches the internet, not even apt. So:

    sudo proxyctl tools on

Set your browser and desktop to use the proxy (v2rayN's "set system proxy" does this for many
programs).

## 5. Try, check, keep

    sudo proxyctl guard setup
    sudo proxyctl guard try 300

The last line starts a 5 minute trial and runs the checks. Use your browser, then quit v2rayN
and see that nothing loads. Start it again. If all is well:

    sudo proxyctl guard keep

If something is wrong, wait, or run `sudo proxyctl guard off`.

## Good to know

- Names that only your network's DNS knows (a router, a company server) need a rule:
  `sudo proxyctl dns add domain:lan --via network`.
- If your selected server is dead, v2rayN may be unable to update its subscription, because
  names are looked up through the dead proxy. Allow that one name on the network's DNS:
  `sudo proxyctl dns add domain:sub.example.com --via network`.
- After changing the DNS or kill lists you do not need a new trial. After changing `[guard]`
  in the config you do: `sudo proxyctl guard try`.

## Undo

    sudo proxyctl guard disable
    sudo proxyctl guard unwrap
    sudo proxyctl guard teardown
    sudo proxyctl tools off
