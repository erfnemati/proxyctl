# proxyctl guidance

A CLI for Linux (and macOS, without guard) that runs Xray as a local proxy, guards the machine (nftables kill switch,
split DNS) and points tools at the proxy. Python 3.11+, standard library only. The repository
is public.

## Rules

- No personal data anywhere: no real names, addresses, domains, links, keys or server names.
  Use `example.com` and the documentation ranges. Run `make check-public` before committing.
- Runtime tests only in Docker containers. Never run proxyctl against the machine you work on.
  No `--privileged`, no `--network host` for running containers, no capability other than
  `NET_ADMIN`, and mount only the repository, read-only. Remove the containers you made.
- After a change to the command parser, run `make docs` (CI and a unit test check it).
- Do not weaken guard's safety rules: see `docs/design-notes.md`, "Kill switch and DNS".
- Docs and help text say what a command does, short and plain. Keep the safety instructions
  (getting back in, trial before keep, the kill switch's limits). Do not describe why somebody
  would want a preset, and do not claim testing beyond what the tests do.

## Map

- `src/proxyctl/`: `model.py`, `settings.py`, `store.py`, `match.py`, `files.py` (atomic
  write); `links.py`, `subscriptions.py`, `net.py`, `geo.py`, `updates.py`, `autoupdate.py`
  (timer), `probe.py`, `routing.py` (which route takes a host), `pipeline.py` (render, test,
  swap, restart, roll back).
- `cli/` (one module per command group; `common.change()` is the path for every change),
  `cores/` (Xray), `guard/` (plan, renderers, apply, checks, setup, wrap), `tools/`,
  `sources/v2rayn.py`, `migrate/`, `platform/` (the only access to systemd, nft, users),
  `presets.py`, `doctor.py`, `bundle.py`, `package.py`, `data/`.
- `tools/` (docs generator, public check, .deb builder), `packaging/`, `tests/`, `docs/`.

More detail: `docs/development.md`.

## Test

Unit tests, in a container (the image is built by the container tests):

    docker run --rm --network none -v "$PWD:/src:ro" -w /src -e PYTHONPATH=/src/src \
      -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
      proxyctl-test:latest python3 -m unittest discover -s tests/unit -t .

    make test-container     # end to end; TESTS="client guard" runs only some
    make lint               # ruff and shellcheck, when installed

## Release

1. Set `__version__` in `src/proxyctl/__init__.py`, update `CHANGELOG.md`, run `make docs`,
   all tests and `make check-public`.
2. Tag `vX.Y.Z` (equal to `__version__`). `.github/workflows/release.yml` builds the .deb and
   makes a draft release with checksums. Tag and publish only on the owner's word.
