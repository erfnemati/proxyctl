# Setup B: a desktop with v2rayN, proxyctl next to it

proxyctl runs its own core. It takes your profiles from v2rayN. v2rayN can stay installed.
Install the package first: [install.md](install.md).

If you want v2rayN to keep running the proxy and only want the kill switch, use
[setup C](setup-kill-switch.md) instead.

## 1. Pick a port

Two programs cannot listen on the same port. v2rayN normally uses 10808, and so does
proxyctl. Choose one:

- You will quit v2rayN, or use it only now and then to edit profiles while its proxy is off:
  keep the default.

      sudo proxyctl init

- v2rayN keeps running: give proxyctl another port.

      sudo proxyctl init --port 10818

  proxyctl also uses port 10809 for the core's API. If v2rayN has that one, set another
  `proxy.api_port` with `sudo proxyctl config edit`.

## 2. Get the core

    sudo proxyctl core install

While v2rayN is running you can download through it:

    sudo env https_proxy=http://127.0.0.1:10808 proxyctl core install

## 3. Take the profiles from v2rayN

Once (a copy that proxyctl then owns):

    sudo proxyctl source import v2rayn

Or mirrored, so that changes in v2rayN arrive in proxyctl:

    sudo proxyctl source add v2rayn --sync

proxyctl only reads v2rayN's database. The difference between the two, and what is skipped, is
in [v2rayn.md](v2rayn.md).

## 4. Check and use

    sudo proxyctl list
    sudo proxyctl test
    sudo proxyctl use auto
    sudo proxyctl tools on
    sudo proxyctl doctor

Set your browser and desktop to the proxy at `127.0.0.1` and the port from step 1. `tools on`
does not change browser settings.

## 5. The kill switch (optional)

As in [setup A, step 5](setup-server.md#5-the-kill-switch-optional).

With `kill_switch = "all"`, only proxyctl's core can reach the internet. A v2rayN that is still
running is then cut off, so quit it, or use [setup C](setup-kill-switch.md).
