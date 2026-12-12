# proxyctl: design and implementation plan

Status: design only, nothing is built yet. This file is the brief for the implementation.

## 1. What it is

One command-line tool for a Linux machine whose traffic should leave through a local proxy. It
runs a proxy core (Xray first) and manages connections, subscriptions, routes, pinned ports,
automatic selection and speed tests. It guards the machine with a kill switch (nftables) and
split DNS (dnsmasq, DoH through the proxy). It points other tools (apt, shell, git, ssh, Docker)
at the proxy and proves with real requests that they use it. It replaces four private scripts (a
single-file `proxyctl`, the `netguard` shell script, `use-proxy`, `check-proxy`) and their
installers; everything they do must keep working (sections 6 and 8). Not in scope now: a GUI,
TUN mode, two-way sync, Windows, serving other machines.

| Setup | Who runs the proxy | What proxyctl does |
|---|---|---|
| A. Server with no proxy app | proxyctl (`mode = "managed"`) | downloads and runs its own core, and all of the above |
| B. Desktop that has v2rayN | proxyctl, next to v2rayN | imports v2rayN's profiles once, or mirrors them (sync) |
| C. Desktop where v2rayN stays in charge | v2rayN (`mode = "external"`) | guard, tools and checks only; no connections |

## 2. Decisions

- Python 3.11+ (for `tomllib`), standard library only at run time; developed and tested on
  Debian 13 (Python 3.13). `unittest` for tests; `ruff` and `shellcheck` are dev-only.
- License: MIT (open question 1). The core, dnsmasq and dnscrypt-proxy are separate programs
  that proxyctl only starts, so their licenses do not reach it.
- Fresh git history. No commit, fixture or example carries a real address, name, link or key,
  only `example.com` and the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`). `tools/check_public.py` checks this in CI and as a pre-commit hook, also
  against an optional deny list kept outside the repo.
- One binary; guard is a command group in it. One apply path for every change: render, test,
  swap, restart, verify, roll back on failure. Root for anything that changes the system.
- Two files, one writer each: `config.toml` is written by a person and only read by proxyctl;
  `state.json` is written only by proxyctl and holds what commands add and remove.
- Nothing tied to a region or a person is hard-coded; such defaults ship as presets (data).

## 3. Architecture and repo layout

Pure logic (model, parsers, renderers) never touches the system; only `platform/linux.py`,
`cores/` and the apply modules run commands. Only `Core`, `Tool` and `Platform` are interfaces
with more than one planned implementation; the rest is plain modules and dataclasses.

```
src/proxyctl/
  cli/          argparse tree (a module per command group), help texts, completion
  model.py settings.py store.py    dataclasses; config.toml loader; state.json (atomic, locked)
  match.py links.py geo.py         matchers; share links <-> Endpoint; geo sources, geosite reader
  subscriptions.py net.py pipeline.py   downloads through the proxy; the apply path with rollback
  cores/        base.py (Core interface, registry), xray.py
  sources/      v2rayn.py (database reader, import, sync), coreconfig.py (import a core config)
  guard/        plan.py (pure), nft.py dnsmasq.py doh.py (renderers), apply.py, checks.py
  tools/        base.py (Tool interface), apt.py shell.py git.py ssh.py docker.py claude_code.py
  platform/     base.py (paths, services, firewall, resolver hooks), linux.py, windows.py (stub)
  migrate/      legacy.py (read old files), run.py (plan, run, keep, rollback, finish)
  doctor.py data/    end-to-end checks; systemd units, NetworkManager hook, presets, example config
packaging/debian/  tools/ (gen_docs.py, check_public.py)  docs/  tests/{unit,container,fixtures}/
```

- `Core`: `install`, `update`, `version`, `supports(endpoint)`, `render(state, settings)`,
  `check(config)`, `unit()`, `auto_pick()`, `test_config(connections)`. Another core is one file.
- `Endpoint`: the core-neutral form of a connection (the fields of a share link). Links,
  subscriptions and v2rayN rows parse into it and each core renders from it. A connection
  imported from a raw core config with chained outbounds keeps `raw` and works only there.
- `Tool`: `installed`, `status`, `on`, `off`. `Platform`: paths, services, firewall and resolver
  backend; Linux only now. A Windows guard would need its own backend and is not promised.
- Room left, not built: `frontends/` and a `share` command group for a front proxy (for example
  Squid) so other machines can use this one; more guard rule kinds (`GuardPlan` is data, so a
  new rule is a field plus a renderer line); plain-text domain lists as geo sources.

## 4. CLI

Global options: `--root DIR` (every path under a prefix, for tests and offline bundles),
`--json` (status, lists, doctor), `-q`, `-v`, `--no-color`, `--version`, `-h/--help` on every
level. Exit codes: 0 ok, 1 failed, 2 wrong usage. A connection is given by name or list number.
Only `conn export` prints a secret, and only to a terminal.

```
proxyctl init [--mode managed|external] [--port N] [--preset NAME]...   | status | apply
proxyctl doctor [--tools] [--guard]          real requests that prove each part works
proxyctl config show|check|edit|path | preset list|show NAME|apply NAME
proxyctl conn list|add LINK...|import-config FILE|remove N...|rename OLD NEW|show N|export N
proxyctl use [NAME|auto]                     one connection, or the fastest; no argument: a menu
proxyctl test [NAME...] [--speed [MB]] [--timeout S]
proxyctl sub list|add URL [--name N] [--user-agent UA]|update [NAME]|remove NAME
proxyctl source list|import v2rayn|add v2rayn --sync|sync [NAME] [--dry-run]|remove NAME
proxyctl route list|add MATCH... --via NAME|direct|block [--at N] [--always]|remove N...|move N M
proxyctl pin list|add PORT NAME|remove PORT  an extra local port tied to one connection
proxyctl geo list|add NAME --geosite URL|FILE [--geoip URL|FILE]|remove NAME|update [NAME]|search W
proxyctl dns list|add MATCH... --via network|proxy|RESOLVER|remove N...|which NAME
proxyctl guard status|try [SECONDS]|keep|on [--no-trial]|off|disable|check|refresh|render
proxyctl guard kill list|add MATCH...|remove N...   | guard wrap v2rayn --user NAME | guard unwrap
proxyctl guard setup|teardown                system hooks: resolver, NetworkManager, WireGuard marks
proxyctl core list|install [--from FILE]|update [--force]|rollback   | update [core|geo|subs|all]
proxyctl tools list|status|on [TOOL...]|off [TOOL...]   | completion bash|zsh|fish | version
proxyctl bundle create FILE [--arch A] [--with-connections] | bundle apply FILE
proxyctl migrate plan|run|keep|rollback|finish
```

Shortcuts: `list`, `add`, `remove` mean `conn list`, `conn add`, `conn remove`. Examples:

```
sudo proxyctl init --mode managed && sudo proxyctl core install
sudo proxyctl add 'vless://...#de-1' && sudo proxyctl sub add https://example.com/sub --name main
sudo proxyctl test --speed && sudo proxyctl use auto && sudo proxyctl pin add 10810 de-1
sudo proxyctl geo add extra --geosite https://example.com/extra.dat
sudo proxyctl route add geosite:openai geosite:extra:streaming domain:example.org --via de-1
sudo proxyctl dns add geosite:ir domain:lan --via network
sudo proxyctl guard kill add geosite:openai 198.51.100.0/24 && sudo proxyctl guard try 300
```

Matchers are the same everywhere: `geosite:NAME` (default source), `geosite:SOURCE:NAME` (an
added source), `geoip:CC`, `domain:NAME` (a bare name means this), `full:`, `keyword:`,
`regexp:`, a CIDR. Routes take all of them. DNS rules and kill entries take `domain:`, `full:`
and `geosite:` (a category's domain and full entries; the rest is counted and reported); kill
entries also take CIDRs. In DNS the most specific name wins, so DNS rules have no order; two
rules for the same name are refused, and the kill list wins over any rule.

Every command has a description and examples in `--help`. `tools/gen_docs.py` builds
`docs/cli.md`, the man pages and the completion scripts from the same parser, and CI fails when
they are stale. Completion reads names from `/run/proxyctl/names` (names only; can be turned off).

## 5. Files and formats

| Path | What |
|---|---|
| `/etc/proxyctl/config.toml` (0600) | settings, written by the admin; every key explained in `docs/config.md` |
| `/var/lib/proxyctl/state.json` (0600) | connections, subscriptions, sources, routes, pins, DNS rules, kill list, geo sources |
| `/var/lib/proxyctl/cores/xray/<version>/`, `current` | core binaries side by side, for rollback |
| `/var/lib/proxyctl/geo/`, `core/config.json` (0640) | geo files per source; the generated core config |
| `/var/lib/proxyctl/guard/`, `/run/proxyctl/` | generated nft, dnsmasq and DoH files, `last-good/`, boot mode; lock, trial marker |

```toml
mode = "managed"                # managed | external
core = { kind = "xray", probe_url = "https://www.gstatic.com/generate_204" }
[proxy]
address = "127.0.0.1"           # external mode: where the other app listens
port = 10808                    # HTTP and SOCKS on one port
api_port = 10809                # core API: tells which connection "auto" picked
no_proxy = ["localhost", "127.0.0.1", "::1", ".local"]    # the private ranges are added
[guard]
kill_switch = "domains"         # domains: only the kill list is closed; all: everything is
allow_users = []                # besides the core's own user
allow_groups = []               # e.g. the group v2rayN is started under
direct_allow = []               # CIDRs any program may reach directly
block_forward = true            # containers and VMs are held to the same rules
external_configs = []           # external mode: core configs to read server names from
trial_seconds = 120
wireguard = { connections = [], mark_base = 51820 }    # NetworkManager WireGuard connections
[dns]
network_servers = "auto"        # the network's own DNS, or fixed addresses
other = "auto"                  # names with no rule: proxy | network | auto (by kill_switch)
doh = [{ ip = "1.1.1.1", name = "cloudflare-dns.com" }, { ip = "8.8.8.8", name = "dns.google" }]
# a DNS that only answers while a VPN connection is up; DNS rules name it with --via office
resolver = [{ name = "office", servers = ["192.0.2.53"], when_connection = ["Office-VPN"] }]
```

`state.json` has a schema `version`; an upgrade keeps the previous file as `state.json.v<N>`:

```json
{"version": 1, "active": "auto",
 "connections": [{"name": "de-1", "remark": "DE 1", "test": {"ok": true, "ms": 420, "mbs": 8.1},
   "origin": {"kind": "link|sub|source|config", "ref": "main", "id": "row id in the source"},
   "endpoint": {"protocol": "vless", "address": "example.com", "port": 443, "secret": "...",
                "params": {"type": "ws", "security": "tls", "sni": "example.com"}}}],
 "subscriptions": {"main": {"url": "https://example.com/sub", "user_agent": null}},
 "sources": {"v2rayn": {"kind": "v2rayn", "db": "/home/user/...", "sync": true, "digest": "..."}},
 "routes": [{"match": ["geosite:openai"], "via": "de-1", "always": false}],
 "dns": [{"match": ["geosite:ir", "domain:lan"], "via": "network"}],
 "pins": {"10810": "de-1"}, "kill": ["domain:example.org", "198.51.100.0/24"],
 "geo": {"default": {"geosite": {"url": "...", "version": "..."}, "geoip": {"url": "..."}}}}
```

Routes, pins and `active` refer to connections by name, on purpose: a subscription update drops
and re-adds its connections, and the same name keeps the route. `rename` and sync rewrite them.

## 6. Core behaviour to carry over

- Apply path: validate, render, let the core test the file, keep the old config, swap, clear a
  start-limit state, restart, wait for the port and the unit; on failure restore the old config
  and say whether the core runs again. State is saved only after success.
- Rule order: private addresses direct; `--always` routes (for example a region's own sites,
  direct); pinned ports; the other routes in list order; then the active connection or `auto`.
- Fail closed: a route or pin whose connection is gone blocks, and says so. Removing a
  connection removes its pins and warns about its routes.
- `auto` is a least-ping balancer probed every few minutes. The core API exposes only the
  routing service, so `status` can show the pick and no secret can come out.
- `test` runs a separate temporary core (live traffic untouched) as the core's own user, so the
  kill switch lets it out; latency in parallel, speed one connection at a time.
- Names come from the link's remark: shell-safe, any script, never only digits, unique with
  `-2`, `-3`. The same server (protocol, address, port, key) is not added twice. Links the core
  cannot run are skipped with a counted reason. Subscriptions answer with share links, base64
  or a JSON list; some panels look at the user agent, so it is set per subscription.
- Core and geo updates come from the upstream release through the local proxy, are SHA-256
  checked, tested against the current config and rolled back if the core does not start.
- The core's log can quote server addresses, so proxyctl prints verdicts only. The core runs as
  its own user (`_proxyctl`) in the old unit's sandbox, on localhost only. `doctor` checks that
  and proves each tool with a real request that must show in the core's log as sent to a proxy.

## 7. v2rayN import and sync

Read-only: `guiConfigs/guiNDB.db` under v2rayN's data folder (`--db PATH`, or `--db -` for a
copy on stdin), tables `ProfileItem`, `SubItem` (subscriptions and groups) and `ProfileExItem`
(order). The database has no schema version, so the reader looks columns up by name, accepts the
older columns and the newer JSON columns (`ProtoExtra`, `TransportExtra`), and stops with a clear
message when a required column is missing. It reads a snapshot made with SQLite's backup call.

- `source import v2rayn`: a one-time copy. Profiles become connections; v2rayN subscriptions with
  a URL become proxyctl subscriptions that proxyctl updates itself. Options: `--only GROUPS`,
  `--selected` (the profile selected in v2rayN), `--replace`.
- `source add v2rayn --sync`: a mirror. Each sync makes the connections of this origin equal to
  v2rayN's: added, updated, removed, renamed (the key is v2rayN's row id, not the name). v2rayN
  keeps updating its own subscriptions and proxyctl does not fetch those URLs. Connections added
  by hand or from proxyctl's own subscriptions are never touched.
- When: `source sync`, and on the same machine a systemd path unit that watches the database.
  A digest of the fields that matter is kept, so v2rayN saving test results does not restart
  the core. For a server, the database is piped over ssh into `source sync --db -`.
- Safety: a snapshot that is unreadable or would remove every connection changes nothing and
  exits non-zero. Removals behave as in section 6 (pins closed, routes block, both reported).
- Limits: one way only. Profile types the core cannot run are skipped (custom configs,
  hysteria2, tuic, wireguard, anytls; socks and http too unless `--include-types` asks, since
  they are usually chain proxies). v2rayN's routing rules, DNS settings, TUN mode, policy groups
  and chains are not read. The database layout is not a public interface and can change, so the
  reader is one module with schema-only fixtures for each known layout.

## 8. Guard

Two kill-switch modes, as today. `domains`: only kill-list addresses are closed to everyone but
the proxy's user or group. `all`: only the proxy may reach the internet; private ranges, DHCP,
NTP, marked WireGuard packets and `direct_allow` stay open. In both, dnsmasq on 127.0.0.1 splits
DNS: `network` rules go to the network's DNS, named resolvers answer while their VPN connection
is up, kill-list names and `proxy` rules go as DoH through the proxy (dnscrypt-proxy with static
stamps, so it needs no lookup of its own), and the addresses handed out for kill-list names go
into an nftables set. The proxy servers' own names and WireGuard endpoints always resolve on the
network's DNS, or the proxy could never start.

Carried over from the current script:

- One table (`inet proxyctl`), changed in place and never deleted while on: the dynamic sets
  must outlive a refresh, or names still cached by dnsmasq would leak. Only `output` and
  `forward` are filtered, never `input`, and established connections pass, so ssh survives.
- A refresh runs on network changes (NetworkManager dispatcher), core config changes and geo
  file changes, and restarts a DNS service only when its file changed.
- `resolv.conf` (file or symlink) is recorded once and put back exactly by `off`. NetworkManager
  is told to leave it alone; without NetworkManager the DHCP client hooks are used.
- WireGuard: each listed connection gets a firewall mark (`mark_base` + position, in hex for
  nmcli; the old value is kept for `teardown`). `doctor` warns about a full-tunnel connection,
  which carries the proxy's own traffic too.
- `guard setup` warns about an enabled `nftables.service` (it flushes every table at boot), the
  distribution's own dnscrypt-proxy units, and anything else on port 53.

Safety, the part that must not regress:

- Installing or upgrading never turns guard on. `guard try` turns it on with a systemd timer
  that turns it off again unless `guard keep` is run; the timer does not depend on the shell
  that started it. `try` ends by running `guard check`.
- `guard on` with rules that were never kept starts a trial instead (`--no-trial` skips it), and
  so does changing guard settings while it is on. One new DNS or kill entry applies directly.
- A trial that runs out goes back to the last kept rules (`last-good/`), or off when there are
  none. The current script leaves the new rules on when guard was already kept; that is fixed.
- `guard off` and `guard disable` need no valid config: they remove the table, restore DNS and
  stop the services whatever state the files are in.
- At boot the unit runs before the network comes up. If the rules cannot be rendered, the last
  kept rules are applied; with none, guard stays off and says so in the log.

Setup C: `mode = "external"`, `allow_groups` names one group, and `guard wrap v2rayn --user NAME`
makes v2rayN start under that group through desktop-entry overrides in the user's own folders
(`unwrap` undoes it). `external_configs` points at v2rayN's running config for the server names.

## 9. Install, upgrade, uninstall

- Package: one `.deb` (architecture `all`) built from `packaging/debian/`, attached to each
  release with checksums. It depends on `python3 (>= 3.11)` and recommends `nftables`,
  `dnsmasq-base` and `dnscrypt-proxy` (guard only). Files go to the usual places (`/usr/bin`,
  `/usr/lib/systemd/system`, man pages, completions, presets in `/usr/share/proxyctl`). The
  core is not packaged; `core install` fetches it, or takes a file with `--from`.
- Install: `sudo apt install ./proxyctl_<version>_all.deb`, then `proxyctl init`. The postinst
  creates the system user and directories and enables nothing that changes the network.
- No internet yet: `bundle create` on a machine with access packs the `.deb`, the core for the
  target CPU, geo files and optionally connections into one file; the target installs the `.deb`
  and runs `bundle apply`. Guard's packages are fetched through the proxy afterwards.
- Upgrade: `apt install` the new `.deb`. The postinst upgrades the state schema (keeping the old
  file), restarts the core only if it runs and refreshes guard only if it is on; guard is never
  dropped during an upgrade.
- Remove: `apt remove` first runs `tools off` and `guard off`, so apt, DNS and the network work
  without the proxy. `apt purge` also deletes `/etc/proxyctl`, `/var/lib/proxyctl`, the hooks
  from `guard setup` and the system user. (Other systems later: the same `pyproject.toml`
  builds a wheel; what is missing there is a `Platform` backend, not a redesign.)

## 10. Migration from the current install

The old tools live under `/usr/local` (scripts, core, geo files, `proxy.json`, `proxy.env`),
`/etc/netguard` and `/var/lib/netguard`, with their own units and the table `inet netguard`. The
old `proxyctl` in `/usr/local/sbin` shadows the packaged one in root's PATH until it is moved.

1. `migrate plan` changes nothing. It reads the old files (the shell-syntax guard config is
   evaluated the way the old script does), writes the new `config.toml` and `state.json` to a
   staging folder, renders the core config, nft rules and dnsmasq files from them and compares
   them with what the old tools generate now. A difference that is not on the known list (tags,
   table name, paths) blocks `run`.
2. `migrate run` backs up every old file, the unit states and the guard mode into
   `/var/lib/proxyctl/migrate/<stamp>/` (0700), then switches in an order that leaves no gap. The
   new core takes over the old one's port; if it does not come up, the old one is started again
   and the run stops. The new guard table is loaded while the old one is still there, the DNS
   services are swapped, then the old table goes. Tool files get their new names. Old scripts
   become `*.legacy`, old units are disabled, nothing is deleted.
3. The whole run is a trial: without `migrate keep` within the trial time, `migrate rollback`
   runs by itself. `rollback` also works by hand until `migrate finish` deletes the old files.

Mapping: `proxy.json` becomes `state.json` (sources become origins; links are parsed again into
endpoints; an entry without a link is mapped back from its outbound, or kept as `raw`). The old
built-in direct rules become explicit `--always` routes. Kill domains and CIDRs become kill
entries; direct domains and geosite categories become `network` DNS rules; internal DNS entries
become resolvers plus rules. WireGuard connections keep their order, so their marks stay the
same. The remaining keys map one to one to `[proxy]`, `[guard]` and `[dns]`.

Real machines are touched only on the owner's word: first a private container rehearsal with
copies of the real files (never committed), then a throwaway VM, then one machine at a time.

## 11. Tests

- Unit (no root, no network, runs in CI): link parsers, endpoint to core config (golden files),
  matchers, the geosite reader, guard renderers (golden nft, dnsmasq and DoH files), the store
  and its upgrades, legacy-file conversion, the v2rayN reader against fixture databases built
  from the schema with made-up rows, the sync diff, the CLI tree, help and completion output.
- Container (local, `make test-container`; Debian 13 image with systemd and `NET_ADMIN`): build
  and install the `.deb`. A second container is a fake upstream (a core, a web server, a
  subscription server and a release server) on a network from a documentation range, so
  nothing needs the internet. Covered: add, use, auto, test, pin, route; subscription, geo and
  core updates, including a bad checksum and a core that fails to start; v2rayN import and sync
  from a fixture database; guard in both modes (a normal user is rejected, the core's user
  passes, the kill set fills on lookup), trial timeout and keep, `off` with a broken config;
  tools on and off; package upgrade, remove and purge; migration from synthetic legacy files
  and its rollback.
- What containers cannot show: real boot ordering (rules before the network is up);
  NetworkManager (dispatcher events, per-device DNS, resolver handover, WireGuard marks through
  nmcli); real WireGuard tunnels; DHCP client hooks; a real Docker daemon's forward rules next
  to guard's; kernel log lines for blocked packets; suspend and Wi-Fi changes; v2rayN itself
  under the group wrapper; a filtered network (tampered DNS, resets); real providers' servers.
  Those need the VM stage and a written checklist run on a real machine.
- CI: one workflow, skipped for drafts and doc-only changes (`ruff`, `check_public.py`, unit
  tests on one Python version, stale-docs check), and one on a version tag that builds the
  `.deb` with checksums for the release. Container tests stay local.

## 12. Documentation

`README.md` (what it is, the three setups in a few lines each), and under `docs/`: `install.md`,
one guide per setup, `cli.md` and man pages (generated), `config.md` (every key),
`routing-and-geo.md`, `guard.md` (how it works, safety, getting back in when locked out),
`v2rayn.md`, `tools.md`, `migrating.md`, `troubleshooting.md`, `design-notes.md` (the behaviour
learned the hard way in sections 6 to 8, each with its reason) and `development.md`.

## 13. Implementation steps

Each step ends with its tests passing and its docs written. Tags: `core` is design-sensitive
logic, `routine` is porting, cleanup and docs. The legacy scripts are private and are handed
over separately: port behaviour, never text with private values.

| # | Step | Tag | Delivers |
|---|---|---|---|
| 1 | Skeleton: `pyproject`, layout, Makefile, CI, `check_public.py`, test runner | routine | an empty tool that installs and prints its version |
| 2 | `model`, `settings`, `store`, `match`, `platform/base` | core | the formats of section 5, validated and unit-tested |
| 3 | `links`, `cores/base`, `cores/xray` rendering, `pipeline` | core | core configs equal to the legacy output on synthetic inputs |
| 4 | CLI tree with `conn`, `use`, `route`, `pin`, `status`, `apply`; the core unit | core | setup A works in a container against the fake upstream |
| 5 | `core install/update/rollback`, `geo`, `sub`, `test`, `update` | core | updates with checksum and rollback; speed tests |
| 6 | Guard renderers and `guard render` (pure) | core | golden files: both modes, geosite DNS rules, WireGuard, resolvers |
| 7 | Guard apply: try, keep, on, off, disable, boot, refresh, check, setup, teardown, `dns`, `kill` | core | guard works and is safe in a container |
| 8 | External mode and `guard wrap` | core | setup C |
| 9 | `sources/v2rayn`: import, sync, path unit | core | setup B |
| 10 | `tools` and `doctor` (ports of the two shell scripts, with new file names) | routine | tools on, off, status; end-to-end proof |
| 11 | Presets, `init`, `config`, `--json`, completion, `gen_docs.py`, man pages | routine | a tidy CLI and a generated reference |
| 12 | Debian packaging, `bundle`, upgrade and removal tests | core | an installable `.deb` and a clean uninstall |
| 13 | `migrate`, with synthetic legacy fixtures | core | plan, run, keep, rollback, finish |
| 14 | Guides, design notes, troubleshooting, README, changelog; a cleanup pass over the code | routine | release 0.1.0 |
| 15 | Private rehearsal, VM checklist, then the real machines on the owner's word | owner | migrated machines |

## 14. Decisions on the open questions

1. License: MIT.
2. Ship optional region presets for countries with filtering: Iran, Russia and China at least,
   each with its direct routes, DNS rules and geosite/geoip sources, plus a generic preset.
   Also ship the AI-services kill list and the Claude Code tool target. Built-in defaults stay
   empty; presets are opt-in.
3. Sync mode: v2rayN updates its own subscriptions, proxyctl mirrors the result.
4. An automatic sync may remove connections, never all of them.
5. `netguard`, `use-proxy` and `check-proxy` stay as shims until `migrate finish`.
6. Release `.deb` files only for now.
7. A throwaway VM before real machines, the headless server before the desktop, each only when
   the owner says so. Until then, all tests run in containers.
