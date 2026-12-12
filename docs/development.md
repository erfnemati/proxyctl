# Development

## Layout

See section 3 of `docs/plan.md`. Code is in `src/proxyctl/`, tests in `tests/unit/` (no root,
no network) and `tests/container/` (Docker), developer tools in `tools/`.

## Running

    make test            # unit tests, Python 3.11+, standard library only
    make lint            # ruff and shellcheck when installed (dev only)
    make check-public    # no private values in tracked files
    make hooks           # install the pre-commit hook that runs check-public
    PYTHONPATH=src python3 -m proxyctl --version

`tools/check_public.py` also reads an optional deny list outside the repository
(`$PROXYCTL_DENY_LIST` or `~/.config/proxyctl/public-deny.txt`, one term per line).
