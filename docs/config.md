# config.toml

`/etc/proxyctl/config.toml` (mode 0600) holds the settings. A person writes it; proxyctl only
reads it. A missing file means all defaults. Unknown keys and wrong types are refused with the
key's full name. `proxyctl init` writes a commented example, `proxyctl config show` prints the values in
use, `config edit` opens the file and `config check` checks it.

What commands add and remove (connections, subscriptions, routes, pins, DNS rules, the kill
list, geo sources) is not here but in `/var/lib/proxyctl/state.json`, written only by proxyctl.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `mode` | `"managed"` | `managed`: proxyctl runs its own core. `external`: another app (v2rayN) runs the proxy; proxyctl only guards and points tools at it. |

## `[core]`

| Key | Default | Meaning |
|---|---|---|
| `kind` | `"xray"` | the proxy core; only Xray for now |
| `probe_url` | `https://www.gstatic.com/generate_204` | URL that `auto` and `test` probe; must answer 204 |
| `probe_interval` | `"5m"` | how often `auto` probes every connection (`30s`, `5m`, `1h`) |
| `speed_url` | `https://cachefly.cachefly.net/50mb.test` | file `test --speed` downloads |
| `releases` | `https://api.github.com/repos/XTLS/Xray-core/releases` | release API that `core install` and `core update` read (GitHub format) |
| `user` | `"_proxyctl"` | system user the core runs as; the kill switch lets only it out |

## `[proxy]`

| Key | Default | Meaning |
|---|---|---|
| `address` | `"127.0.0.1"` | where the proxy listens; in external mode, where the other app listens |
| `port` | `10808` | HTTP and SOCKS on one port |
| `api_port` | `10809` | the core's API (routing service only), which tells which connection `auto` picked |
| `no_proxy` | `["localhost", "127.0.0.1", "::1", ".local"]` | names tools reach directly; the private ranges are added |

## `[tools]`

| Key | Default | Meaning |
|---|---|---|
| `git_hosts` | `["github.com", "gitlab.com"]` | hosts `tools on git` sends through the proxy (a host name, or an `http(s)://` URL) and `tools on ssh` covers |

## `[update]`

Automatic updates, see [updates.md](updates.md). After a change run `sudo proxyctl apply`, or wait
for the next run.

| Key | Default | Meaning |
|---|---|---|
| `auto` | `true` | `false` turns automatic updates off |
| `interval` | `"daily"` | `hourly`, `daily` or `weekly` |
| `geo` | `true` | the geo files |
| `subs` | `true` | the subscriptions |
| `core` | `false` | the core, to its latest release |
| `self` | `false` | proxyctl itself, when it was installed from the .deb |
| `self_releases` | `https://api.github.com/repos/erfnemati/proxyctl/releases` | release API for proxyctl itself (GitHub format) |

## `[completion]`

| Key | Default | Meaning |
|---|---|---|
| `names` | `true` | keep the connection names (nothing else) in `/run/proxyctl/names`, readable by every user, so tab completion can offer them |

## `[doctor]`

The real requests `proxyctl doctor` makes. Change them when a default is not reachable from where
you are.

| Key | Default | Proves |
|---|---|---|
| `shell_url` | `https://pypi.org/simple/` | the `/etc/environment` variables |
| `apt_url` | `https://download.docker.com/linux/debian/gpg` | apt |
| `git_url` | `https://github.com/git/git.git` | git |
| `ssh_host` | `gitlab.com` | ssh |
| `docker_image` | `hello-world:latest` | Docker (pulled, and removed again when it was not there) |
| `claude_url` | `https://api.anthropic.com/v1/models` | Claude Code; asked without a key, so 401 is the good answer |

## `[guard]`

How these work together is in [guard.md](guard.md).

| Key | Default | Meaning |
|---|---|---|
| `kill_switch` | `"domains"` | `domains`: only the kill list is closed to everyone but the proxy; `all`: only the proxy may reach the internet |
| `allow_users` | `[]` | users that may go out directly, besides the core's own user |
| `allow_groups` | `[]` | groups that may go out directly (for example the group v2rayN runs under) |
| `allow_programs` | `[]` | Windows only: program files, or folders with programs, that may go out directly. Use single quotes: `['C:\path\to\v2rayN']` |
| `direct_allow` | `[]` | CIDRs any program may reach directly |
| `block_forward` | `true` | forwarded traffic (containers, VMs, anything this machine routes) is held to the same rules: the kill list with `domains`; with `all`, every new connection to an address outside the local ranges and `direct_allow`, from any interface |
| `forward_allow_from` | `[]` | interfaces whose forwarded traffic guard leaves alone, for machines this one routes for (a WireGuard server's `wg0`, a hotspot); `"wg*"` matches a prefix. See [guard.md](guard.md#what-it-does) |
| `external_configs` | `[]` | external mode: core configs to read the proxy servers' names from |
| `trial_seconds` | `120` | how long `guard try` waits for `guard keep` (30 to 3600) |
| `wireguard` | `{ connections = [], mark_base = 51820 }` | NetworkManager WireGuard connections whose packets are marked and let out |

## `[dns]`

| Key | Default | Meaning |
|---|---|---|
| `network_servers` | `"auto"` | the network's own DNS servers, or a fixed list of addresses |
| `other` | `"auto"` | names with no DNS rule: `proxy`, `network`, or `auto` (proxy when `kill_switch = "all"`) |
| `doh` | Cloudflare and Google | DoH servers used through the proxy, each `{ ip, name }` |
| `resolver` | `[]` | named DNS servers that answer while a VPN connection is up: `{ name, servers, when_connection }`; DNS rules use them with `--via NAME` |
