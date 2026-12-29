# Setup A: a server with no proxy app

proxyctl runs the core itself. Install the package first: [install.md](install.md).

## 1. Create the settings and get the core

    sudo proxyctl init
    sudo proxyctl core install

If the download fails because of filtering, see
[the core](install.md#the-core-setups-a-and-b) or
[bundles](install.md#a-machine-with-no-open-internet).

To add ready-made rules at the same time, use presets (see
[routing-and-geo.md](routing-and-geo.md)), for example `sudo proxyctl init --preset generic`.

## 2. Add your connections

A share link (put it in quotes):

    sudo proxyctl add 'vless://...#de-1'

Or a subscription:

    sudo proxyctl sub add https://example.com/sub --name main

Or one server from an Xray config file:

    sudo proxyctl conn import-config config.json --name de-2

A link typed on the command line stays in your shell history. Running
`sudo proxyctl add -` reads links from standard input instead. Paste them, then press Ctrl+D.

## 3. Check which connections work

    sudo proxyctl list
    sudo proxyctl test
    sudo proxyctl use auto       # or: sudo proxyctl use de-1
    sudo proxyctl status

`auto` picks the connection with the lowest delay. The proxy is now on `127.0.0.1:10808`, for
both HTTP and SOCKS.

## 4. Point your programs at it

    sudo proxyctl tools on
    sudo proxyctl doctor

`tools on` covers apt, the shell, git, ssh, Docker and Claude Code, where they are installed.
Log out and in again for the shell settings. See [tools.md](tools.md).

## 5. The kill switch (optional)

Read [guard.md](guard.md) first. Then pick what to close. To close only some services:

    sudo proxyctl preset apply ai-services          # or: sudo proxyctl guard kill add domain:example.org

To close everything except the proxy, run `sudo proxyctl config edit` and change this line
in the `[guard]` section:

    kill_switch = "all"

Then try it. It turns itself off after the trial time unless you keep it:

    sudo proxyctl guard setup
    sudo proxyctl guard try 300
    sudo proxyctl guard check
    sudo proxyctl guard keep       # only if everything you need still works

On a server you reach over ssh: the kill switch never filters incoming connections, but open a
second ssh session during the trial and check that it works before you run `keep`.

If names inside your own network stop resolving, send them to the network's DNS:

    sudo proxyctl dns add domain:lan --via network

## Later

    sudo proxyctl update            # core, geo files and subscriptions
    sudo proxyctl core rollback     # go back to the previous core

Geo files and subscriptions update by themselves every day; `sudo proxyctl update auto off` stops
that. See [updates.md](updates.md).
