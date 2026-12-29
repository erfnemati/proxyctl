# Design notes

Behaviour that looks odd and is on purpose. Please keep it when you change the code.

## Changes and failures

- Every change is rendered, tested by the core, swapped in and checked. On failure the old
  config returns, and state is saved only after success. A bad change must not cut off a
  machine that may only be reachable through the proxy.
- The core's start-limit state is cleared before a restart. After several failed starts systemd
  refuses even a good config.
- After a restart proxyctl looks again a second later. A core that cannot open a second port
  can open the first and then exit.
- A route or pin whose connection is gone blocks. Falling back to another way can expose your
  own address.
- The last connection cannot be removed, and a sync that would remove all changes nothing. A
  half-read database or an empty subscription answer must not empty the setup.
- Output shows verdicts, not the core's log lines. The log can name servers, and people paste
  output into chats.
- The same server is not added twice, and names are made safe for the shell. Subscriptions
  repeat servers, and remarks hold any text.
- Downloads are installed only with a published SHA-256.
- A scheduled update does nothing while the core is stopped. Somebody stopped it on purpose,
  and the downloads would go around the proxy.
- A new geo file must still have the lists the rules use. The core only checks its own routes;
  a kill list would get shorter without a word.
- proxyctl's own update runs last and holds no lock. apt replaces the running program, and the
  package's scripts take the lock to restart the core.
- `update auto off` writes a marker file, not the config. `config.toml` belongs to the person
  who wrote it.
- The user agent is set per subscription. Some panels answer differently depending on it.
- `test` runs a second core as the core's own user. Live traffic is not touched, and the kill
  switch lets the test out.
- Outbound settings are written flat (no `vnext` or `servers`), also for outbounds kept as they
  were imported. Xray 26.12 refuses the nested form.

## Kill switch and DNS

- Installing or upgrading never turns the switch on. `guard on` with settings that were never
  kept starts a trial.
- The revert timer starts before anything changes, outside your shell, with a token. The
  session that started the trial may die, and an old timer must not end a newer trial.
- `try` ends by running `guard check`.
- A trial that runs out returns to the kept rules, not to the new ones; with none, guard goes
  off. An untested change must not stay.
- `try` enables the boot unit before anything changes, also without `guard setup` (for that
  trial only, marked by `trial-boot`). The timer does not survive a reboot; without the boot
  unit, `resolv.conf` would keep pointing at a DNS service that no longer runs.
- At boot the kept rules are rendered again. If that fails the last kept files are used, and
  with neither guard stays off and says so.
- `off` and `disable` need no valid config. They are the way out when something is broken.
- Names that must be private are asked with DNS over HTTPS through the proxy. Plain DNS to a
  public server can be intercepted.
- Proxy server names and WireGuard peer names are asked from the network's DNS. Asking through
  the proxy needs the proxy, which needs the name.
- Names of your own network are asked from the network's DNS, with rules. Public DNS does not
  know them.
- The DoH servers are fixed addresses with their names, so the DoH program needs no lookup of
  its own.
- One firewall table, changed in place and never deleted while on. The sets of closed addresses
  must survive a refresh, or cached names would leak.
- Only outgoing and forwarded traffic is filtered, and open connections pass in `all` mode. An
  ssh session must survive turning the switch on.
- In `all` mode forwarded traffic is held whatever interface it comes in on, unless the
  interface is in `forward_allow_from`. Containers and VMs use bridges with any name
  (`virbr0`, `lxcbr0`, `podman0`), and a list of names always misses one.
- In `all` mode root may send NTP from port 123 when ntpsec is installed. `ntpd` opens its
  sockets before it changes to its own user, and the firewall sees who opened them.
- `resolv.conf` is recorded once and put back exactly, also when it was a link.
- NetworkManager is told to leave `resolv.conf` alone. Otherwise it overwrites guard's DNS at
  the next network change.
- A full-tunnel WireGuard connection only gets a warning. It carries the proxy's own traffic,
  but changing it could cut you off.
- An enabled `nftables.service` gets a warning. Its default config erases every table at boot.
- `all` mode refuses to start when nobody is allowed out. That would block the proxy itself.
- An upgrade never turns the switch off; removing the package does. No gap during upgrades, no
  dead DNS after removal.

## Tools and v2rayN

- Each tool gets its own drop-in file or marked block, so turning it off removes exactly what
  was added.
- `doctor` wants the core's log to show that a test request went to a proxy. A request can
  succeed without the proxy.
- Docker restarts only if it was running or had failed, because restarting it stops containers.
- v2rayN's database is read from a snapshot, by column name. It is not a public interface and
  it changes.
- The mirror is keyed on v2rayN's row id and ignores test results, so renames stay renames and
  a speed test does not restart the core.
- `wrap` writes its own autostart entry, as the user. v2rayN rewrites its own, and root must
  not follow links in a user's folder.
