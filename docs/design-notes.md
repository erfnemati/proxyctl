# Design notes

Behaviour that looks odd and is on purpose. Most of it was learned from running the older
scripts on filtered networks. Please keep it when you change the code.

## Changes and failures

| Behaviour | Reason |
|---|---|
| Every change is rendered, tested by the core, swapped in, and checked; on failure the old config returns, and state is saved only after success. | A bad change must not cut a machine off, often one that is only reachable through the proxy. |
| The core's start-limit state is cleared before a restart. | After several failed starts systemd refuses even a good config. |
| After a restart proxyctl looks again a second later. | A core that cannot open a second port can open the first and then exit. |
| A route or pin whose connection is gone blocks. | Falling back to another way can show your real address, or use the wrong country. |
| The last connection cannot be removed, and a sync that would remove all changes nothing. | A half-read database or an empty subscription answer must not empty the setup. |
| Output shows verdicts, not the core's log lines. | The log can name servers, and people paste output into chats. |
| The same server is not added twice, and names are made safe for the shell. | Subscriptions repeat servers, and remarks hold any text. |
| Downloads are installed only with a published SHA-256. | Downloads can be tampered with on the way. |
| A scheduled update does nothing while the core is stopped. | Somebody stopped it on purpose, and downloads would go around the proxy. |
| A new geo file must still have the lists the rules use. | The core only checks its own routes; a kill list would get shorter without a word. |
| proxyctl's own update runs last and holds no lock. | apt replaces the running program, and the package's scripts take the lock to restart the core. |
| `update auto off` writes a marker file, not the config. | `config.toml` belongs to the person who wrote it. |
| The user agent is set per subscription. | Some panels answer differently, or not at all, depending on it. |
| `test` runs a second core as the core's own user. | Live traffic is not touched, and the kill switch lets the test out. |

## Kill switch and DNS

| Behaviour | Reason |
|---|---|
| Names that must be private are asked with DNS over HTTPS through the proxy. | Plain DNS to a public server can be intercepted or given false answers on a filtered network. |
| Proxy server names and WireGuard peer names are asked from the network's DNS. | Asking through the proxy needs the proxy, which needs the name. |
| Names of your own network are asked from the network's DNS, with rules. | Public DNS does not know them. |
| The DoH servers are fixed addresses with their names. | The DoH program needs no lookup of its own. |
| One firewall table, changed in place, never deleted while on. | The sets of closed addresses must survive a refresh, or cached names would leak. |
| Only outgoing and forwarded traffic is filtered; open connections pass in `all` mode. | An ssh session must survive turning the switch on. |
| In `all` mode forwarded traffic is held whatever interface it comes in on, unless the interface is in `forward_allow_from`. | Containers and VMs use bridges with any name (`virbr0`, `lxcbr0`, `podman0`); a list of names always misses one. A machine that routes for others opts out per interface. |
| In `all` mode root may send NTP from port 123 when ntpsec is installed. | `ntpd` opens its sockets before it changes to its own user, and the firewall sees who opened them. |
| The revert timer starts before anything changes, outside your shell, with a token. | The session that started the trial may die, and an old timer must not end a newer trial. |
| `try` enables the boot unit before anything changes, also without `guard setup` (for that trial only, marked by `trial-boot`). | The timer does not survive a reboot; without the boot unit, `resolv.conf` would stay pointed at a DNS service that no longer runs. |
| A trial that runs out returns to the kept rules, not to the new ones. | An untested change must not stay. |
| `off` and `disable` need no valid config. | They are the way out when something is broken. |
| `resolv.conf` is recorded once and put back exactly, also when it was a link. | Turning off must give the machine its own DNS again. |
| NetworkManager is told to leave `resolv.conf` alone. | Otherwise it overwrites guard's DNS at the next network change. |
| A full-tunnel WireGuard connection only gets a warning. | It carries the proxy's own traffic, but changing it could cut you off. |
| An enabled `nftables.service` gets a warning. | Its default config erases every table at boot. |
| `all` mode refuses to start when nobody is allowed out. | That would block the proxy itself. |
| An upgrade never turns the switch off; removing the package does. | No gap during upgrades; no dead DNS after removal. |

## Tools and v2rayN

| Behaviour | Reason |
|---|---|
| Each tool gets its own drop-in file or marked block. | Turning off removes exactly what was added. |
| `doctor` wants the core's log to show a test request went to a proxy. | A request can succeed without the proxy. |
| Docker restarts only if it was running or had failed. | Restarting it stops containers. |
| v2rayN's database is read from a snapshot, by column name. | It is not a public interface and it changes. |
| The mirror is keyed on v2rayN's row id, and ignores test results. | Renames stay renames, and a speed test does not restart the core. |
| `wrap` writes its own autostart entry, as the user. | v2rayN rewrites its own; and root must not follow links in a user's folder. |
