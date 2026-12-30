# Development

Python 3.11 or newer, standard library only at run time, written for Debian 13. `ruff` and
`shellcheck` are only needed for `make lint`.

## Design

- One command line tool; guard is a command group in it.
- One apply path for every change: render, test, swap, restart, verify, roll back on failure.
- Two files, one writer each. `config.toml` is written by a person and only read by proxyctl.
  `state.json` is written only by proxyctl and holds what commands add and remove.
- Nothing tied to a region or a service is built in. Such defaults are presets, which are data.
- Model, parsers and renderers never touch the system. Only `platform/`, `cores/` and
  the apply modules run commands. `Core`, `Tool` and `Platform` are the interfaces; the rest is
  plain modules and dataclasses.
- Not in scope: a GUI, TUN mode, two-way sync with v2rayN, Windows, serving other machines.

`state.json` has a schema `version`; an upgrade keeps the previous file as `state.json.v<N>`.
Routes, pins and `active` refer to connections by name, so a subscription update that drops and
re-adds a connection keeps its routes. `rename` and sync rewrite them.

The reasons behind the less obvious behaviour are in [design-notes.md](design-notes.md). The
guard rules listed there are safety rules; do not weaken them.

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
  (the timer and its switch), `routing.py` (which route takes a host, for `doctor`),
  `subscriptions.py`, `probe.py` (`test`).
- `cli/`: `common.py` (output, context, `change()`, numbering), `status.py`, `conn.py` (conn
  group, `use`, the list/add/remove shortcuts), `route.py` (route, pin), `maint.py` (core, geo,
  sub, test, update), `tools.py` (tools, doctor), `admin.py` (init, config, preset),
  `guard.py` (guard, `dns`, `guard kill`), `source.py`, `spec.py` (the parser as data),
  `completion.py`.
- `tools/` (one module per tool behind `base.Tool`), `doctor.py`, `presets.py`, `asuser.py`
  (run a function as another user). `tools/gen_docs.py` in the repository root builds the
  reference.
- `guard/`: `system.py` (`GuardSystem`, what a system has to provide; `Platform.guard()` returns
  it), `linux.py`, `macos.py` (`MacGuard`, and the DNS job) and `windows.py` (`WinGuard`, the DNS
  service, `emergency_off`), `pf.py` and `wfp.py` (renderers), `resolver.py`
  (a DNS server for systems without dnsmasq's sets: plain DNS and DoH, closes a kill name's addresses
  before it answers). The rest is shared or Linux's: `plan.py` (policy from settings and state,
  `build()` -> `GuardPlan`: which DNS
  server answers each name, the kill names), `env.py` (machine facts: network DNS, users,
  WireGuard endpoints), `nft.py`, `dnsmasq.py`, `doh.py` (renderers), `units.py` (unit texts),
  `apply.py` (trial, keep, on, off, boot, refresh, resolv.conf, marker files; all under one
  lock), `checks.py` (the checks `try` ends with), `setup.py` (NetworkManager, DHCP hooks,
  WireGuard marks), `wrap.py` (desktop-entry overrides).
- `sources/v2rayn.py`: snapshot, reader, import, sync, path unit texts.
- `platform/`: `base.py` (`Paths`, `Platform`; its defaults are Linux's), `posix.py` (shared),
  `linux.py` (systemctl, systemd-run, nft, useradd), `macos.py` (launchctl, dscl, pfctl, log files),
  `macos_prefs.py` (SystemConfiguration through ctypes, the system proxy) and `macos_dns.py` (the
  DNS setting in the dynamic store).
  `no_systemd.py` is what macOS and Windows share. `windows.py` uses `win_services.py` (the service
  manager, and the program behind every service), `win_api.py` (accounts, access lists, registry,
  adapters, the DNS rule) and `win_wfp.py` (the filters), all through ctypes.
- `install-macos.sh` and `packaging/macos/` (the launcher, `uninstall.sh`, `guard-off.sh`);
  `install-windows.ps1` and `packaging/windows/` (the same for Windows).
- `migrate/`: `legacy.py` (find and read the old files; the guard config is evaluated by bash
  with the old script's own defaults block), `convert.py` (old files -> config.toml text and a
  State), `compare.py` (old and new renders by meaning), `run.py` (plan, run with a journal,
  keep, rollback, finish, status), `cli/migrate.py`.
- `package.py` (what postinst and prerm do, through the hidden `proxyctl package-hook`),
  `bundle.py` and `cli/pkg.py` (`bundle create|apply`), `packaging/debian/` (control template,
  maintainer scripts, copyright), `tools/build_deb.py`.

## Changing the code

- `make docs` (`tools/gen_docs.py`) rewrites `docs/cli.md`, `docs/man/*.8` and
  `packaging/completion/`; run it after any change to the parser (a unit test and CI check it).
  What completes an argument is its choices, or the table `COMPLETES` in `cli/spec.py`.
- Every command that changes something goes through `cli.common.change()` (lock, load, change,
  `pipeline.apply`, save only on success) or `cli.maint._save_after()` (for core and geo
  installs, which restart the core themselves through `pipeline.swap_files`).
- Presets: category names come from the upstream geo files and can change. After editing a
  preset, apply it in a container with its real files (it is refused if a category is missing),
  run Xray's config test and `dnsmasq --test` on guard's lists. The `china` list is about
  100,000 names. Check the address ranges in `ai-services.toml` now and then.
- A new Xray release can drop config fields. Bump `XRAY_VERSION` and `XRAY_SHA256` in
  `tests/container/Dockerfile` and run the container tests.

## Running the tests

    make test             # unit tests: no root, no network, Python 3.11+
    make lint             # ruff and shellcheck when installed
    make check-public     # no private values in tracked files
    make docs             # regenerate the reference, man pages and completion scripts
    make hooks            # install the pre-commit hook that runs check-public
    make test-container   # Docker: build the test image if needed, run the container tests
    make container-clean  # the same, then also remove the test image
    PYTHONPATH=src python3 -m proxyctl --root /tmp/x list    # try it without root

`tests/container/run.sh` builds `proxyctl-test:latest` (Debian 13, Python, a pinned Xray checked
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
slim image leaves them out) and gives maintainer scripts the stand-ins through
`apt-get -o DPkg::Path=`. `migrate_test.py` also gets its own container: it builds an old
install (real Xray as `xray.service`, the guard stand-in on with its table and DNS, old tool
files), installs the package and migrates it several ways; it takes a few minutes (one trial
runs out on its own). The image is rebuilt when the Dockerfile or a stand-in changes (label
`proxyctl.inputs`). `KEEP=1` leaves the containers up; remove them with
`docker rm -f proxyctl-test-client proxyctl-test-upstream proxyctl-test-guest` and
`docker network rm proxyctl-test-net`.

`make test` runs the CLI only under a temporary `--root` with a fake platform, except
`version`. To keep the machine out of it altogether (and to run the zsh and fish completion
tests without installing them), run it in the test image:

    docker run --rm --network none -v "$PWD:/src:ro" -w /src -e PYTHONPATH=/src/src \
      -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
      proxyctl-test:latest python3 -m unittest discover -s tests/unit -t .

The containers mount only the repository, read-only. None is `--privileged`; the client and
guest get `--cap-add NET_ADMIN` for the guard steps. Containers and the network are removed at
the end; the image stays unless `--clean` is given.

`tools/check_public.py` also reads an optional deny list outside the repository
(`$PROXYCTL_DENY_LIST` or `~/.config/proxyctl/public-deny.txt`, one term per line).

systemd cannot run in an unprivileged container, so the tests use stand-ins for `systemctl`
(`fake_systemctl.py`, which starts units as plain processes with their `User`, `Group`,
`Environment` and `ExecStart`), `systemd-run --on-active` (`fake_systemd_run.py`) and
`journalctl`. Unit sandbox options, timers, boot order, NetworkManager, WireGuard and a real
Docker daemon need a VM.

### macOS

`.github/workflows/macos.yml` runs the unit tests and `tests/macos/e2e.py` on a macOS runner, on
Apple silicon and Intel. The end-to-end test installs proxyctl with the install script, runs a real
Xray against `tests/container/upstream.py` on the same machine, and checks launchd, routes, updates,
the system proxy, guard with real pf rules and DNS settings, and that uninstalling puts everything
back. It changes the machine, so it refuses to
run unless `CI=true`; do not run it on a Mac you use. A restart, sleep, a VPN and the
desktop's own notices need a real Mac. `tests/unit/test_macos.py` tests the same code with a
fake launchd on any system.

### Windows

`.github/workflows/windows.yml` runs the unit tests that fit and `tests/windows/e2e.py` on a Windows
runner, in the same way: install script, services, routes, updates, v2rayN mirroring, the tools, guard
with real filters and DNS rules, uninstall. It refuses to run unless `CI=true`; do not run it on a PC you
use. A restart is only imitated (services stopped, filters and volatile keys removed); a real one, sleep,
Fast Startup, a VPN and WSL need a real PC. `tests/unit/test_windows.py` and `test_guard_windows.py` test
the same code with fakes on any system.

## Notes by area

### Core and geo

- Extra config keys: `core.probe_interval`, `core.speed_url`, `core.releases` (the release API,
  so tests can use a fake one) and `core.user`. All are in [config.md](config.md).
- `geoip:SOURCE:CC` is accepted as well as `geosite:SOURCE:NAME`. Added geo sources are the
  files `geosite-NAME.dat` / `geoip-NAME.dat` in `/var/lib/proxyctl/geo/`, used by Xray as
  `ext:` files.
- `core install` takes the geo files bundled in the Xray zip as the default source when there
  are none yet, so a fresh install works without a preset. They have no URL in the state;
  `updates.geo_url()` gives them the core's `geo_urls` until an update stores one.
- The bundled geoip file and the one in `geo_urls` are the short list (a few countries and
  services). `geoip:XX` for anything else needs other default files.
- A geo file from a URL is installed only with a published SHA-256 (GitHub release digest, or a
  `.sha256sum`/`.sha256` file next to it); otherwise give a local file.
- `auto` as a route's target is the same balancer as the default rule's; `Core.balances(state)`
  says whether the config has it.
- A pin whose connection is gone keeps its port open and blocks. Removing a connection removes
  its pins. Removing the last connection is refused.
- After a restart the pipeline looks again after one second, because a core that fails on a
  second port can open the main one first and exit right after.
- `proxyctl-update.timer` and `.service` are written by `autoupdate.sync()`, called by `init`,
  `apply`, `config edit`, `migrate finish`, the package's `configure` hook and the scheduled run.
- `/var/lib/proxyctl` is 0755 (the core's user must reach its binary, config and geo files);
  `state.json` stays 0600 and the core config 0640 root:`_proxyctl`.
- Xray 26 refuses plain VLESS or plain trojan to a public IP address, and its freedom outbound
  blocks reserved ranges (the documentation ranges included) unless allowed. The fake upstream
  works around both (VLESS encryption, a host name, `finalRules`).

### Guard, external mode, v2rayN

- dnsmasq reads the per-domain lines with `conf-file=` (not `servers-file=`, which takes only
  `server=` lines, and the kill names also need `nftset=` lines). It runs from the unit's
  `User=` with ambient `CAP_NET_BIND_SERVICE CAP_NET_ADMIN`, with no `user=` line.
- Units: `proxyctl-guard.service` (boot), `proxyctl-dns.service`, `proxyctl-doh.service`,
  `proxyctl-guard-refresh.path`/`.service` (core config, `external_configs`, geo files), the
  transient `proxyctl-guard-revert.timer`, and `proxyctl-source-NAME.path`/`.service` per mirror.
- What needs a trial: a change of the policy apart from DNS rules and kill entries (the
  "settings digest"). DNS rules and kill entries apply directly to the rules that are on, and
  become part of the kept rules unless a trial is running. `guard status` says when the settings
  differ from the kept ones.
- The revert timer is armed before anything changes and carries a token, so an old timer cannot
  revert a newer trial. Before the timer, `try` makes sure the boot unit is enabled; when it was
  not, it is enabled for the trial only (`guard/trial-boot`), and `guard boot`, `revert` and
  `off` disable it again. `guard_test.py` fakes a reboot (`reboot()`: services, timers, `/run`
  and the table go, the enabled marks stay, then the boot unit's `ExecStart` runs). A trial that
  runs out goes back to the kept policy rendered fresh, then to the `last-good/` files, then
  off.
- `guard off`, `disable`, `revert`, `boot`, `status`, `keep`, `refresh`, `unwrap` and
  `teardown` run with default settings when `config.toml` is broken (`ctx.config_error`), and
  `off`/`disable` also with a broken `state.json`.
- `all` mode refuses to start when no allowed user or group exists. In managed mode the core's
  user is always allowed.
- `guard.forward_allow_from` (interface names, `*` suffix) is in the policy only when set, so
  older kept policies keep their digest.
- In the container, Docker's DNS (127.0.0.11) answers only names with a dot through dnsmasq,
  so the test uses `NAME.proxyctl-test-net` and a `network` DNS rule for that domain.
- `guard wrap` writes `~/.local/share/applications/v2rayN.desktop` (a copy of the system entry
  with `Exec=sg GROUP -c "..."`) and `~/.config/autostart/proxyctl-v2rayn.desktop`, as the
  user (fork and setuid, `O_NOFOLLOW`), marked `X-proxyctl-wrap=true`; it creates the group and
  adds the user, recorded in `guard/wrap.json` so `unwrap` removes only what it added. The user
  has to log in again for the group.
- v2rayN: the column contents of `ProtoExtra` and `TransportExtra` are guessed; the reader takes
  keys named like the classic columns from them, and the classic columns win when both are set.
  The fixtures in `tests/fixtures/v2rayn/` hold the schema and made-up rows. Sync keys on
  `IndexId`; a mirrored profile that is the same server as a connection added another way is
  skipped. `--selected` reads `guiConfigs/guiNConfig.json` next to the database. `source import`
  of an already mirrored source is refused.

### Tools, doctor, presets

- Tools are one module each in `tools/`. What was turned on is recorded in
  `/var/lib/proxyctl/tools.json` (needed for Claude Code's users and git's hosts).
- `doctor` reads the core's log through `journalctl` (`Platform.unit_log`). In external mode no
  log is read.
- Extra config sections: `[tools]`, `[doctor]`, `[completion]` (all in [config.md](config.md)).
- `guard kill` shows a preset's entries like any other; presets cannot be removed as a whole.
- The man pages and completion scripts are committed (`docs/man/`, `packaging/completion/`).

### macOS

- Code outside `platform/` names units as on Linux; `macos.label()` turns `proxyctl-core.service`
  into the launchd job `proxyctl.core`. `disable` deletes the plist, because `launchctl disable`
  leaves an entry behind that cannot be removed.
- launchd reads a plist only when it loads the job, so a restart is `bootout` and `bootstrap`, and
  the update job never unloads itself (`XPC_SERVICE_NAME` tells it that it runs as the job).
- launchd makes up for runs missed while asleep but not while off. The update job runs every hour;
  `update_due()` compares the time of `/var/lib/proxyctl/update-last`, written after a good run.
- `/run` does not exist: the lock and the names for completion are in `/var/run/proxyctl`.
- The core logs to `/var/log/proxyctl/core.log`. launchd keeps it open for appending, so the job
  `proxyctl.logs` can cut it in place. `doctor` reads it by Xray's own time stamps.
- `networksetup` cannot restore a service that never had a proxy, so `system-proxy` changes the keys
  through SCPreferences (ctypes). The old values are saved in `tools.json` before the change.
- Python from python.org has no CA list of its own at first; `macos.system_certs()` uses
  `/etc/ssl/cert.pem` then.
- The launcher tries the Python found at install time first, then others, so that removing one
  Python does not break the update job.

- Guard does not use dnsmasq on macOS: its `ipset` and `nftset` options are not in the macOS build,
  so it cannot put a kill name's addresses into a pf table.
- The anchor `com.apple/proxyctl` is reached through the main rule `anchor "com.apple/*" all`. The
  rules keep no state. pf is turned on with `pfctl -E` and given back with the token (`-X`), so it
  stays on for others who want it.
- The table `kill` is declared without addresses, so loading the rules again keeps its contents.
- The DNS setting goes into the dynamic store (`Setup:/Network/Service/ID/DNS`), not the preferences.
  A key that was not there is added as a temporary one: configd removes it when the DNS job dies.
- The DNS job runs as root and answers from a child process as `_proxyctl_dns`; the child asks the
  parent to add addresses to pf.

### Windows

- Code outside `platform/` names units as on Linux; the service is the part before the last dot. A unit is
  a JSON file in `C:\ProgramData\proxyctl\services`, and every service is our Python running
  `proxyctl.platform.win_services` with that file. What it starts is in a job object, so nothing stays
  behind. `disable` deletes the service.
- `PAUSED` means that the program is down and will be started again; `is_active` wants `RUNNING`.
- A service never stops itself half way: its programs get `PROXYCTL_JOB` with its name.
- The core's account is `NT SERVICE\proxyctl-core`; its SID follows from the name, so access lists and
  filters can name it before the service exists. icacls cannot, hence `win_api.set_access`.
- The filters and the DNS rule must not outlive a restart: no persistent flag, a volatile registry key.
  `HKLM\SOFTWARE\proxyctl-running` is volatile too and tells the first proxyctl after a start to empty
  `run`. Fast Startup keeps all of these, and the services, so the trial's timer goes on.
- The trial's timer is a service that waits, runs `guard revert`, and calls `emergency_off()` when that
  fails or hangs. It looks at the wall clock as well, because the seconds stand still during sleep.
- The filters are in a sublayer of their own at the ALE connect layers. A block has
  `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, so no other sublayer can permit it again.
- `guard-off.ps1` repeats the keys of `win_wfp.py` and `win_api.py`; a unit test compares them.
- Files have no modes there. The data folder's access list is checked by `doctor`.
- `proxyctl.exe` is compiled at install, because a `.cmd` file cannot pass on a link with `&` in it.

### Packaging

- `make deb` (`tools/build_deb.py`, standard library, reproducible from `SOURCE_DATE_EPOCH` or
  the last commit) writes `dist/proxyctl_VERSION_all.deb`. The Debian version is the Python one
  with `~` before a pre-release (`0.1.0.dev0` -> `0.1.0~dev0`). The control file's Maintainer is
  a placeholder.
- Units are not shipped in `/usr/lib/systemd/system`: the core's unit is generated
  (`Core.unit()`) into `/etc/systemd/system` when a core is installed, guard's units when guard
  turns on. Purge deletes `/etc/systemd/system/proxyctl-*`.
- The package installs the Python code in `/usr/share/proxyctl/` with a launcher
  `/usr/bin/proxyctl` (`python3 -I`), not into `dist-packages`; postinst byte-compiles it and
  prerm removes the `__pycache__` directories. Man pages, completion files, copyright, README,
  CHANGELOG, LICENSE and every `docs/*.md` (in `/usr/share/doc/proxyctl/docs/`) are installed.
  The Markdown stays uncompressed so README's links work offline; a unit test checks every
  relative link in the package.
- postinst: `_proxyctl` user, `/etc/proxyctl`, `/var/lib/proxyctl`, `daemon-reload`, then
  `proxyctl package-hook configure OLD_VERSION`: state.json upgraded if its schema is old; the
  core is re-applied and restarted only if it was running (otherwise only its unit text is
  rewritten); guard is refreshed only if it is on, and its failure leaves the old rules on;
  boot units rewritten if boot mode is on. It never fails apt.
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

### Migration

- Order for a machine with the older scripts: a private container rehearsal with copies of the
  real files (never committed), then a throwaway VM, then one machine at a time, and only when
  the owner asks. The old `/usr/local/sbin/proxyctl` comes first in root's PATH, so call
  `/usr/bin/proxyctl migrate plan|run`. Read the whole plan output: any "unknown difference"
  blocks the run and needs a look at the staged files in `/var/lib/proxyctl/migrate/plan/`
  (0700, they hold keys).
- `migrate plan` stages `config.toml`, `state.json`, the core config and guard's files and
  compares: the core config as JSON (paths only in the report), the nft rules line by line with
  the table, log prefix and core uid made neutral, dnsmasq by which server answers each name
  (also via parent names), dnscrypt-proxy by its lines. The old guard's files are rendered fresh
  by running the old script's `render` with `NETGUARD_LIB` pointing into the staging folder; if
  that fails, the files it wrote last are used. Allowed differences: table name, log prefix,
  core user, paths, comments, one kill name per line, CIDRs written out, `direct_allow` also for
  forwarded traffic, flat outbound settings, and names of a resolver whose VPN is down going to
  the network's DNS. `run` refuses when anything changed since the plan (a digest of all
  inputs).
- Mapping: links are parsed again and kept as endpoints only when they give exactly the stored
  outbound; other entries (imports, v2rayN rows, which had no link) stay raw Xray outbounds.
  `v2rayn` / `v2rayn:GROUP` become sources `v2rayn` / `v2rayn-group` (not synced;
  `source add --sync` later). `INTERNAL_DNS` entries become resolvers `internal1`, ... The old
  core's user (from `xray.service`, default `xray`) is dropped from `allow_users`. The old
  `NO_PROXY_LIST` is kept whole, so Docker's environment stays identical and Docker is not
  restarted. The geo files become source `default` with their URLs when `geo-version` exists. A
  pin to a missing connection is dropped.
- `run` order: revert timer (`proxyctl-migrate-revert`, default 300 s, `--trial`), old
  `proxyctl` renamed to `.legacy` (it shadows `/usr/bin/proxyctl`), config, core binary copied
  from `/usr/local/bin/xray` and geo files from `/usr/local/share/xray`, a rule letting the new
  core's user out inserted into `inet netguard`, `xray.service` stopped and `proxyctl-core`
  started on the same port; guard: the old `resolv.conf.orig` seeded, rules checked, old DNS
  services stopped, new table and DNS on, kept if the old mode was `on`, the old kill sets
  copied into the new table, then `inet netguard` deleted; NetworkManager/DHCP hooks swapped
  (`guard setup`); tool files swapped; old units stopped and disabled; old `netguard`,
  `use-proxy`, `check-proxy` become shims calling `proxyctl guard|tools|doctor`.
- Every path is noted in the journal (`run.json`) before it changes, with a copy in `files/`
  when it existed. Any failure, the timer or `migrate rollback` restore the journal newest first
  (files on a bind mount are written in place), re-enable and start the old units, run
  `netguard refresh` and copy the kill sets back. `finish` deletes the old files, units,
  scripts, shims and every `files/` copy; the `xray` user stays. The revert timer is transient:
  a reboot during the trial cancels it (status stays `trial`; roll back or keep by hand).
  Purging the package keeps an unfinished migration's backup.
- Migration leaves Claude Code settings alone (the env block already points at the same port);
  `proxyctl tools on claude-code --user NAME` after finish adds proxyctl's deny rules.

## Release

1. Set `__version__` in `src/proxyctl/__init__.py`, update `CHANGELOG.md`, run `make docs`,
   all tests and `make check-public`.
2. Tag `vX.Y.Z` (equal to `__version__`). `.github/workflows/release.yml` builds the .deb and
   makes a draft release with checksums. Tag and publish only on the owner's word.
