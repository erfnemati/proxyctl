# Install, upgrade, remove

## What you need

- Linux with systemd and apt. Debian 13 is what the tests use.
- Python 3.11 or newer (the package depends on it).
- Root (`sudo`). Almost every command needs it.
- For the kill switch only: `nftables`, `dnsmasq-base` and `dnscrypt-proxy`.

## Get the package

You need one file, `proxyctl_0.1.0_all.deb`. It is the same file for every CPU.

- If the project has a published release, download the file and `SHA256SUMS` from it and check
  them: `sha256sum -c SHA256SUMS`.
- Otherwise build it from the source. This needs only `python3` and `make`:

      git clone https://github.com/erfnemati/proxyctl.git
      cd proxyctl
      make deb            # writes dist/proxyctl_0.1.0_all.deb

## Install it

    sudo apt install ./proxyctl_0.1.0_all.deb

apt also installs the three kill switch packages, because the package recommends them. If you
turned recommended packages off, and you want the kill switch:

    sudo apt install nftables dnsmasq-base dnscrypt-proxy

Installing changes nothing about your network. It adds the command, the man pages, these
guides (in `/usr/share/doc/proxyctl/docs/`, readable offline), shell completion, a system user
`_proxyctl`, and the folders `/etc/proxyctl` and `/var/lib/proxyctl`.

Debian's `dnscrypt-proxy` package may start its own service. proxyctl runs its own copy, so
turn the other one off (`proxyctl guard setup` warns about it):

    sudo systemctl disable --now dnscrypt-proxy.socket dnscrypt-proxy.service

Then follow the guide for your setup:

- [A: a server with no proxy app](setup-server.md)
- [B: a desktop with v2rayN, proxyctl next to it](setup-desktop-v2rayn.md)
- [C: a desktop where v2rayN stays in charge, only the kill switch](setup-kill-switch.md)

## The core (setups A and B)

The package does not contain Xray. proxyctl gets it in one of these ways.

From the internet. It downloads the latest release from GitHub and checks its SHA-256:

    sudo proxyctl core install

It uses proxyctl's own proxy when that runs, and your environment otherwise. So if you have
another proxy you can reach, point the download at it:

    sudo env https_proxy=http://127.0.0.1:10808 proxyctl core install

From a file you brought yourself (the release zip for your CPU, for example
`Xray-linux-64.zip`, or the bare `xray` program). proxyctl does not check a checksum for a
file you give it, so check it yourself first:

    sudo proxyctl core install --from Xray-linux-64.zip

## A machine with no open internet

On a machine that can reach the internet, with proxyctl installed, set up and with the core
installed, make a bundle. It is one file with the package, the core, the geo files and, if you
ask, your connections:

    sudo proxyctl bundle create /tmp/srv.tar --arch amd64 --with-connections --deb proxyctl_0.1.0_all.deb

`--arch` is the target's CPU as Debian names it (`dpkg --print-architecture` on the target).
With `--with-connections` the file holds your keys. Keep it private and delete it after use.

Copy the file to the target. It needs Python 3.11 or newer already. There:

    tar -xf srv.tar proxyctl_0.1.0_all.deb
    sudo apt install --no-install-recommends ./proxyctl_0.1.0_all.deb
    sudo proxyctl init
    sudo proxyctl bundle apply srv.tar

Connections are taken only if the target has none. The kill switch packages are not in the
bundle. Once the proxy works, point apt at it and install them:

    sudo proxyctl tools on apt
    sudo apt install nftables dnsmasq-base dnscrypt-proxy

## Upgrade

    sudo apt install ./proxyctl_<new version>_all.deb

The core restarts only if it was running. The kill switch is reloaded only if it is on, and it
is never turned off during an upgrade.

`sudo proxyctl update self` does this from the latest release. To go back, install the older file:
`sudo apt install --allow-downgrades ./proxyctl_<old version>_all.deb`. Geo files and
subscriptions update by themselves once `init` ran; see [updates.md](updates.md).

## Remove

    sudo apt remove proxyctl     # turns tools and the kill switch off; keeps your settings
    sudo apt purge proxyctl      # also deletes settings, connections, the core and the user

Before you remove it, `sudo proxyctl guard off` and `sudo proxyctl tools off` do the same
undoing by hand, and show you any problem.

## What was never tested

Version 0.1.0 was tested only in Docker containers. systemd, the firewall's surroundings and
several programs were replaced by stand-ins. None of the following has been tried on a real
machine:

- real systemd: the units' sandbox options, restarts, timers, boot order, and a reboot;
- NetworkManager: its hooks, per-device DNS, handing DNS back, WireGuard firewall marks;
- real WireGuard tunnels, DHCP client hooks, suspend, changing Wi-Fi;
- a real Docker daemon, with and without the kill switch;
- v2rayN itself, including starting it under the allowed group from a real desktop;
- a filtered network, and real providers' servers;
- the presets' real geo files, a real Claude Code, ssh to real Git hosts, the default test
  addresses of `doctor`;
- `config edit` with a real editor, apt upgrades from a repository, the release workflow;
- CPUs other than amd64 (x86-64);
- migration from a real installation of the older scripts.

The v2rayN database reader was written from the known column names. It has not read a database
made by a real v2rayN.

If you try one of these, please report what happened.
