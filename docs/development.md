# Development

## Status

Steps 1 to 14 of `docs/plan.md` section 13 are done. Step 15 (real machines) is not started.

| Step | State |
|---|---|
| 1 Skeleton | done: `pyproject.toml`, layout, `Makefile`, CI workflow, `tools/check_public.py` (+ pre-commit hook), unittest runner |
| 2 Model, settings, store, matchers, platform base | done, unit-tested |
| 3 Links, `cores/base`, `cores/xray` rendering, pipeline | done; the renderer gives configs identical to the old private script for the synthetic inputs in `tests/fixtures/xray/` |
| 4 CLI: `conn`, `use`, `route`, `pin`, `status`, `apply`; the core unit | done; unit-tested under `--root`, and end to end in the container test |
| 5 `core install/update/rollback`, `geo`, `sub`, `test`, `update` | done; unit tests plus the container test against the fake upstream |
| 6 Guard renderers, `guard render` | done; golden files in `tests/fixtures/guard/` (`UPDATE_GOLDEN=1 make test` rewrites them) |
| 7 Guard apply, `dns`, `guard kill` | done; unit tests with a fake platform, and `guard_test.py` in the container (trial runs out, keep, revert to kept, off with broken files, boot) |
| 8 External mode, `guard wrap` | done; `external_test.py` (setup C with Xray standing in for v2rayN) |
| 9 v2rayN import and sync, path unit | done; schema-only fixtures, unit tests, `v2rayn_test.py` (setup B) |
| 10 `tools`, `doctor` | done; unit tests with a fake platform, `tools_test.py` with real apt, git, ssh, sudo and the core's log. Docker is only faked |
| 11 Presets, `init`, `config`, `--json`, completion, `gen_docs.py`, man pages | done; unit tests (completion in real bash, zsh and fish), `init_test.py`. The presets' real geo files were never downloaded |
| 12 `.deb`, upgrade, removal, `bundle` | done; `tools/build_deb.py`, `packaging/debian/`, unit tests, `package_test.py` (install, upgrade with guard on, remove, purge, a clean machine from a bundle) with the stand-in systemd |
| 13 `migrate` | done; synthetic old installs (`tests/unit/legacy_tree.py`, the guard stand-in in `tests/fixtures/legacy/`), unit tests, `migrate_test.py` (plan, run + rollback, trial running out, a new core that fails, keep, finish). Never run against a real old install |
| 14 Guides, cleanup, 0.1.0 | done: the guides in `docs/`, `CHANGELOG.md`, `AGENTS.md`; version 0.1.0, not tagged |

What later steps need to know, and the hooks already in place for them:

- `make docs` (`tools/gen_docs.py`) rewrites `docs/cli.md`, `docs/man/*.8` and
  `packaging/completion/`; run it after any change to the parser (a unit test and CI check it).
  What completes an argument is its choices, or the table `COMPLETES` in `cli/spec.py`.
- Presets: the category names in `data/presets/` come from the upstream projects' docs. Apply
  each one once with its real files (they are refused if a category is missing), with a real
  Xray, and look at guard's dnsmasq lists for `china` (very long) before calling them ready.
  Anthropic's address ranges are in `ai-services.toml`; check them now and then.
- Packaging: `make deb` (`tools/build_deb.py`, standard library, reproducible from
  `SOURCE_DATE_EPOCH` or the last commit) writes `dist/proxyctl_VERSION_all.deb`. The Debian
  version is the Python one with `~` before a pre-release (`0.1.0.dev0` -> `0.1.0~dev0`). A tag
  `vX.Y.Z` runs `.github/workflows/release.yml` (draft release with the .deb and SHA256SUMS);
  the tag must equal `proxyctl.__version__`. The control file's Maintainer is a placeholder.
- Migration: real machines only on the owner's word, in the order of plan section 10 (a
  private container rehearsal with copies of the real files first). On such a machine the old
  `/usr/local/sbin/proxyctl` comes first in root's PATH, so call `/usr/bin/proxyctl migrate
  plan|run`. Read the whole plan output: any "unknown difference" blocks the run and needs a
  look at the staged files in `/var/lib/proxyctl/migrate/plan/` (0700, they hold keys).
- Every command that changes something goes through `cli.common.change()` (lock, load, change,
  `pipeline.apply`, save only on success) or `cli.maint._save_after()` (for core and geo
  installs, which restart the core themselves through `pipeline.swap_files`).

## Where things are

- `src/proxyctl/model.py` (state dataclasses, names), `settings.py` (config.toml),
  `store.py` (state.json, lock, schema upgrades), `match.py` (matchers), `files.py` (atomic
  write).
- `links.py` (share links <-> `Endpoint`, `add_to_state`), `cores/base.py` (Core interface,
  side-by-side versions), `cores/xray.py` (rendering, unit, unpacking releases).
- `pipeline.py`: `Context`, `apply()` (render, test, swap, restart, verify, roll back, save) and
  `swap_files()` for binaries and geo files.
- `net.py` (downloads through the proxy, checksums), `geo.py` (geosite/geoip reader and writer),
  `updates.py` (core and geo install, update, rollback; proxyctl's own update), `autoupdate.py`
  (the timer and its switch), `routing.py` (which route takes a host, for `doctor`), `subscriptions.py`, `probe.py` (`test`).
- `cli/`: `common.py` (output, context, `change()`, numbering), `status.py`, `conn.py` (conn
  group, `use`, the list/add/remove shortcuts), `route.py` (route, pin), `maint.py` (core, geo,
  sub, test, update), `tools.py` (tools, doctor), `admin.py` (init, config, preset),
  `spec.py` (the parser as data), `completion.py`.
- `tools/` (one module per tool behind `base.Tool`), `doctor.py`, `presets.py`, `asuser.py`
  (run a function as another user), `tools/gen_docs.py` (in the repository root).
- `cli/guard.py` (guard, `dns`, `guard kill`), `cli/source.py` (source).
- `guard/`: `plan.py` (policy from settings and state, `build()` -> `GuardPlan`: which DNS
  server answers each name, the kill names), `env.py` (machine facts: network DNS, users,
  WireGuard endpoints), `nft.py`, `dnsmasq.py`, `doh.py` (renderers), `units.py` (unit texts),
  `apply.py` (trial, keep, on, off, boot, refresh, resolv.conf, marker files; all under one
  lock), `checks.py` (the checks `try` ends with), `setup.py` (NetworkManager, DHCP hooks,
  WireGuard marks), `wrap.py` (desktop-entry overrides).
- `sources/v2rayn.py`: snapshot, reader, import, sync, path unit texts.
- `platform/`: `base.py` (`Paths`, `Platform`), `linux.py` (systemctl, systemd-run, nft,
  useradd).
- `migrate/`: `legacy.py` (find and read the old files; the guard config is evaluated by bash
  with the old script's own defaults block), `convert.py` (old files -> config.toml text and a
  State), `compare.py` (old and new renders by meaning), `run.py` (plan, run with a journal,
  keep, rollback, finish, status), `cli/migrate.py`.
- `package.py` (what postinst and prerm do, through the hidden `proxyctl package-hook`),
  `bundle.py` and `cli/pkg.py` (`bundle create|apply`), `packaging/debian/` (control template,
  maintainer scripts, copyright), `tools/build_deb.py`.

## Running the tests

    make test             # unit tests: no root, no network, Python 3.11+
    make lint             # ruff and shellcheck when installed (dev only)
    make check-public     # no private values in tracked files
    make docs             # regenerate the reference, man pages and completion scripts
    make hooks            # install the pre-commit hook that runs check-public
    make test-container   # Docker: build the test image if needed, run the container tests
    make container-clean  # the same, then also remove the test image
    PYTHONPATH=src python3 -m proxyctl --root /tmp/x list    # try it without root

`tests/container/run.sh` builds `proxyctl-test:latest` (Debian 13, Python, Xray 26.11.9 checked
against its SHA-256). The build is the only step that needs the internet; it uses
`--network host` so a local proxy in `HTTP_PROXY`/`HTTPS_PROXY` works. The test runs two
containers on an internal network `198.51.100.0/24` with no internet: `upstream.py` (an Xray
server, web, subscription and release server, geo files, a DoH server for `doh.test` with a CA
made at start, a git repository and an sshd), the guest (`guest.py`, routes the upstream's
address through the client like a VM behind its host, for the forward checks; the client runs
with `ip_forward=1` and masquerades it) and the client, which runs `client_test.py`,
`tools_test.py`, `init_test.py`, `guard_test.py`, `v2rayn_test.py` and `external_test.py` as
root, in that order (`TESTS="client guard"` runs only some; all need `client` first).
`package_test.py` runs in a fresh client container of its own (`TESTS=package` alone works):
it removes the image's `/usr/local/bin/proxyctl`, lets dpkg install man pages and docs (the
slim image leaves them out) and gives maintainer scripts the stand-ins through `apt-get -o DPkg::Path=`.
`migrate_test.py` also gets its own container: it builds an old install (real Xray as
`xray.service`, the guard stand-in on with its table and DNS, old tool files), installs the
package and migrates it several ways; it takes a few minutes (one trial runs out on its own). The image is rebuilt when the Dockerfile or a stand-in changes
(label `proxyctl.inputs`). `KEEP=1` leaves the containers up for poking at them; remove them
with `docker rm -f proxyctl-test-client proxyctl-test-upstream proxyctl-test-guest` and
`docker network rm proxyctl-test-net`.

`make test` runs the CLI only under a temporary `--root` with a fake platform, except
`version`. To keep the machine out of it altogether (and to run the zsh and fish completion
tests without installing them), run it in the test image:

    docker run --rm --network none -v "$PWD:/src:ro" -w /src -e PYTHONPATH=/src/src \
      -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
      proxyctl-test:latest python3 -m unittest discover -s tests/unit -t .

 The repository is mounted read-only; nothing else from the host is.
No `--privileged`, only `--cap-add NET_ADMIN` on the client (for the guard steps). Containers
and the network are removed at the end; the image stays for the next run unless `--clean`.

`tools/check_public.py` also reads an optional deny list outside the repository
(`$PROXYCTL_DENY_LIST` or `~/.config/proxyctl/public-deny.txt`, one term per line).

## Differences from the plan

- systemd cannot run in an unprivileged container, so the container test uses a stand-in
  `systemctl` (`tests/container/fake_systemctl.py`) that starts units as plain processes with
  their `User`, `Group`, `Environment` and `ExecStart`. Real systemd behaviour (the unit's
  sandbox options, `Restart=always`, start limits, boot) is not verified; the VM
  stage has to cover it.
- New modules not named in the plan's layout: `updates.py` (core and geo updates) and
  `probe.py` (latency and speed tests).
- Extra config keys: `core.probe_interval`, `core.speed_url`, `core.releases` (the release API,
  so tests can use a fake one) and `core.user`. All are in `docs/config.md`.
- `geoip:SOURCE:CC` is accepted as well as `geosite:SOURCE:NAME`. Added geo sources are the
  files `geosite-NAME.dat` / `geoip-NAME.dat` in `/var/lib/proxyctl/geo/`, used by Xray as
  `ext:` files.
- A pin whose connection is gone keeps its port open and blocks (the old script closed the
  port). Removing a connection still removes its pins. Removing the last connection is refused,
  as before.
- `core install` takes the geo files bundled in the Xray zip as the default source when there
  are none yet, so a fresh install works without a region preset. They have no URL in the state;
  `updates.geo_url()` gives them the core's `geo_urls` until an update stores one.
- `auto` as a route's target is the same balancer as the default rule's; `Core.balances(state)`
  says whether the config has it.
- `proxyctl-update.timer` and `.service` are written by `autoupdate.sync()`, called by `init`,
  `apply`, `config edit`, `migrate finish`, the package's `configure` hook and the scheduled run.
- A geo file from a URL is installed only with a published SHA-256 (GitHub release digest, or a
  `.sha256sum`/`.sha256` file next to it); otherwise give a local file.
- After a restart the pipeline looks again after one second, because a core that fails on a
  second port can open the main one first and exit right after.
- `/var/lib/proxyctl` is 0755 (the core's user must reach its binary, config and geo files);
  `state.json` stays 0600 and the core config 0640 root:`_proxyctl`.
- Xray 26 refuses plain VLESS or plain trojan to a public IP address, and its freedom outbound
  blocks reserved ranges (the documentation ranges included) unless allowed. The fake upstream
  works around both (VLESS encryption, a host name, `finalRules`); real servers use TLS.

Packaging (step 12):

- Units are not shipped in `/usr/lib/systemd/system`: the core's unit is generated
  (`Core.unit()`) into `/etc/systemd/system` when a core is installed, guard's units when guard
  turns on. Purge deletes `/etc/systemd/system/proxyctl-*`.
- The package installs the Python code in `/usr/share/proxyctl/` with a launcher
  `/usr/bin/proxyctl` (`python3 -I`), not into `dist-packages`; postinst byte-compiles it and
  prerm removes the `__pycache__` directories. Man pages, completion files (bash, zsh, fish),
  copyright, README, CHANGELOG, LICENSE and every `docs/*.md` (in
  `/usr/share/doc/proxyctl/docs/`) are installed. The Markdown stays uncompressed so README's
  links work offline; a unit test checks every relative link in the package resolves.
- postinst: `_proxyctl` user, `/etc/proxyctl`, `/var/lib/proxyctl`, `daemon-reload`, then
  `proxyctl package-hook configure OLD_VERSION`: state.json upgraded if its schema is old; the
  core is re-applied and restarted only if it was running (otherwise only its unit text is
  rewritten); guard is refreshed only if it is on, and its failure leaves the old rules on;
  boot units rewritten if boot mode is on. Never fails apt.
- prerm on remove: `package-hook remove` turns every recorded tool off, guard off, guard's
  system hooks off (`guard teardown`, because NetworkManager's `rc-manager=unmanaged` would
  otherwise freeze DNS), stops and disables the core, guard and mirror units. Config and state
  stay. An upgrade does nothing in prerm, so guard is never dropped during an upgrade.
- postrm purge is plain shell: settings, state, cores, geo files, units, guard hooks, the
  `_proxyctl` user. A migration that is not finished or rolled back keeps its backup in
  `/var/lib/proxyctl-migrate-backup`.
- `bundle create FILE [--arch A] [--with-connections] [--deb FILE]` writes one tar (0600) with
  the .deb, the core (the installed binary when the arch matches, else the release asset
  downloaded through the proxy), the default geo files, optionally the connections and their
  settings, a README and `bundle.json` with SHA-256 of every member. `bundle apply` checks the
  checksums and arch, installs geo files and the core, and takes connections only when the
  target has none. Guard's apt packages are not in the bundle.
- Not verified: real systemd (unit sandbox, `daemon-reload`, `systemd-analyze` beyond the
  container), `apt` upgrades from a real repository, lintian (not installed), other
  architectures than amd64, the release workflow (never run).

Migration (step 13):

- `migrate plan` stages `config.toml`, `state.json`, the core config and guard's files in
  `/var/lib/proxyctl/migrate/plan/` and compares: the core config as JSON (paths only in the
  report), the nft rules line by line with the table, log prefix and core uid made neutral,
  dnsmasq by which server answers each name (also via parent names), dnscrypt-proxy by its
  lines. The old guard's files are rendered fresh by running the old script's `render` with
  `NETGUARD_LIB` pointing into the staging folder; if that fails, the files it wrote last are
  used. Known differences (allowed): table name, log prefix, core user, paths, comments, one
  kill name per line, CIDRs written out, `direct_allow` also for forwarded traffic, and names
  of a resolver whose VPN is down going to the network's DNS (before: like names without a
  rule). `run` refuses when anything changed since the plan (a digest of all inputs).
- Mapping details: links are parsed again and kept as endpoints only when they give exactly
  the stored outbound; other entries (imports, v2rayN rows, which had no link) stay raw Xray
  outbounds. `v2rayn` / `v2rayn:GROUP` become sources `v2rayn` / `v2rayn-group` (not synced;
  `source add --sync` later). INTERNAL_DNS entries become resolvers `internal1`, ... The old
  core's user (from `xray.service`, default `xray`) is dropped from `allow_users`. The legacy
  `NO_PROXY_LIST` is kept whole, so Docker's environment stays identical and Docker is not
  restarted. The geo files become source `default` with the Iran lists' URLs when
  `geo-version` exists. A pin to a missing connection is dropped (the old script closed it).
- `run` order: revert timer (`proxyctl-migrate-revert`, default 300 s, `--trial`), old
  `proxyctl` renamed to `.legacy` (it shadows `/usr/bin/proxyctl`), config, core binary copied
  from `/usr/local/bin/xray` and geo files from `/usr/local/share/xray`, a rule letting the
  new core's user out inserted into `inet netguard`, `xray.service` stopped and
  `proxyctl-core` started on the same port; guard: the old `resolv.conf.orig` seeded, rules
  checked, old DNS services stopped, new table and DNS on, kept if the old mode was `on`, the
  old kill sets copied into the new table, then `inet netguard` deleted; NetworkManager/DHCP
  hooks swapped (`guard setup`); tool files swapped; old units stopped and disabled; old
  `netguard`, `use-proxy`, `check-proxy` become shims calling `proxyctl guard|tools|doctor`.
  Every path is noted in the journal (`run.json`) before it changes, with a copy in `files/`
  when it existed. Any failure, the timer or `migrate rollback` restore the journal newest
  first (files on a bind mount are written in place), re-enable and start the old units, run
  `netguard refresh` and copy the kill sets back. `finish` deletes the old files, units,
  scripts, shims and every `files/` copy; the `xray` user stays. The revert timer is
  transient: a reboot during the trial cancels it (status stays `trial`; roll back or keep by
  hand). Purging the package keeps an unfinished migration's backup in
  `/var/lib/proxyctl-migrate-backup`.
- Not verified: a real old install (only the synthetic one and the guard stand-in, which
  writes the old formats as read from the old script), NetworkManager and WireGuard during
  migration, real systemd and real timers, Docker with a running daemon, Claude Code settings
  (migrate leaves them alone: the env block already points at the same port; run `proxyctl
  tools on claude-code --user NAME` after finish to add proxyctl's deny rules).

Tools, doctor, presets (steps 10 and 11):

- Tools are one module each in `tools/`, not one file. What was turned on is recorded in
  `/var/lib/proxyctl/tools.json` (needed for Claude Code's users and git's hosts).
- `doctor` reads the core's log through `journalctl` (`Platform.unit_log`); the container uses
  `tests/container/fake_journalctl.py`. Real journal timing is not verified. In external mode no
  log is read.
- Not verified on a real machine: `tools on docker` with a real Docker daemon, the Claude Code
  settings with a real Claude Code, ssh to GitHub or GitLab, `config edit` with a real editor,
  and every default URL in `[doctor]` except that it exists.
- Extra config sections: `[tools]`, `[doctor]`, `[completion]` (all in `docs/config.md`).
- `guard kill` shows a preset's entries like any other; presets cannot be removed as a whole.
- The man pages and completion scripts are committed (`docs/man/`, `packaging/completion/`).

Guard, external mode and v2rayN (steps 6 to 9):

- systemd timers cannot run in the container either: `tests/container/fake_systemd_run.py`
  stands in for `systemd-run --on-active` (a detached sleeper), and the stand-in `systemctl`
  emulates `AmbientCapabilities=` with `setpriv`. Real timers, `Before=network-pre.target`
  ordering at boot, the NetworkManager dispatcher, WireGuard marks with nmcli and v2rayN started
  from a real desktop under `sg` are not verified; the VM stage has to cover them.
- dnsmasq reads the per-domain lines with `conf-file=` (not `servers-file=`, which takes only
  `server=` lines, and the kill names also need `nftset=` lines). It runs as `dnsmasq` from the
  unit's `User=` with ambient `CAP_NET_BIND_SERVICE CAP_NET_ADMIN`, with no `user=` line.
- Units: `proxyctl-guard.service` (boot), `proxyctl-dns.service`, `proxyctl-doh.service`,
  `proxyctl-guard-refresh.path`/`.service` (core config, `external_configs`, geo files), the
  transient `proxyctl-guard-revert.timer`, and `proxyctl-source-NAME.path`/`.service` per mirror.
- What needs a trial: a change of the policy apart from DNS rules and kill entries (the
  "settings digest"). DNS rules and kill entries apply directly to the rules that are on, and
  become part of the kept rules unless a trial is running. `guard status` says when the settings
  differ from the kept ones.
- The revert timer is armed before anything changes, and carries a token, so an old timer cannot
  revert a newer trial. Before the timer, `try` makes sure the boot unit is enabled; when it was
  not, it is enabled for the trial only (`guard/trial-boot`), and `guard boot`, `revert` and
  `off` disable it again. `guard_test.py` fakes a reboot (`reboot()`: services, timers, `/run`
  and the table go, the enabled marks stay, then the boot unit's `ExecStart` runs). `guard revert` is a visible command (it ends a trial at once). A trial
  that runs out goes back to the kept policy rendered fresh, then to the `last-good/` files,
  then off.
- `guard off`, `disable`, `revert`, `boot`, `status`, `keep`, `refresh`, `unwrap` and
  `teardown` run with default settings when `config.toml` is broken (`ctx.config_error`), and
  `off`/`disable` also with a broken `state.json`.
- `all` mode refuses to start when no allowed user or group exists, so it cannot cut off
  everything. In managed mode the core's user is always allowed.
- `block_forward` in `all` mode holds new forwarded connections from every interface (the plan's
  "containers and VMs are held"; the old script and 0.1.0 matched only `docker*` and `br-*`).
  `guard.forward_allow_from` (interface names, `*` suffix) opts routed interfaces out, in both
  modes; it is in the policy only when set, so older kept policies keep their digest. `migrate
  plan` lists the change as known. Real bridges, libvirt and `br_netfilter` are not verified.
- In the container, Docker's DNS (127.0.0.11) answers only names with a dot through dnsmasq,
  so the test uses `NAME.proxyctl-test-net` and a `network` DNS rule for that domain.
- `guard wrap` writes `~/.local/share/applications/v2rayN.desktop` (a copy of the system entry
  with `Exec=sg GROUP -c "..."`) and `~/.config/autostart/proxyctl-v2rayn.desktop`, as the
  user (fork and setuid, `O_NOFOLLOW`), marked `X-proxyctl-wrap=true`; it creates the group and
  adds the user, recorded in `guard/wrap.json` so `unwrap` removes only what it added. The user
  has to log in again for the group.
- v2rayN: the column contents of `ProtoExtra` and `TransportExtra` are not known from real
  rows; the reader takes keys named like the classic columns from them, and the classic columns
  win when both are set. `tests/fixtures/v2rayn/layout-classic.sql` is reconstructed by leaving
  the newer columns out, not copied from an old release. Sync keys on `IndexId`; a mirrored
  profile that is the same server as a connection added another way is skipped. `--selected`
  reads `guiConfigs/guiNConfig.json` next to the database. `source import` of an already
  mirrored source is refused.
