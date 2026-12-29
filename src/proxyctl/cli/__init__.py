"""Command-line entry point: the argparse tree and error handling.

Exit codes: 0 ok, 1 failed, 2 wrong usage. Each command module has `register(subparsers)`
that adds its parsers with `fn(ctx, args, out)` as the default."""
import argparse
import sys
import traceback

from proxyctl import __version__
from proxyctl.cli import (
    admin,
    common,
    completion,
    conn,
    guard,
    maint,
    migrate,
    pkg,
    route,
    source,
    status,
    tools,
)
from proxyctl.cli.common import SAFE_ERRORS, HelpFormatter, Out, make_context
from proxyctl.presets import PresetError

MODULES = [status, conn, route, maint, source, guard, tools, admin, pkg, migrate, completion]


def cmd_version(ctx, args, out):
    print(f"proxyctl {__version__}")


def build_parser():
    ap = argparse.ArgumentParser(
        prog="proxyctl", formatter_class=HelpFormatter,
        description="Run a local proxy core (Xray), manage its connections, routes and pinned "
        "ports, and keep this machine's traffic on it.",
        epilog="examples:\n  sudo proxyctl init --preset generic\n"
        "  sudo proxyctl add 'vless://...#de-1'\n  sudo proxyctl use auto\n"
        "  sudo proxyctl route add geosite:github --via de-1\n\n"
        "Run 'proxyctl COMMAND --help' for each command's options and examples.")
    ap.add_argument("--version", action="version", version=f"proxyctl {__version__}")
    ap.add_argument("--root", metavar="DIR", default=None,
                    help="put every path under DIR (tests, offline bundles)")
    ap.add_argument("--json", action="store_true", default=False,
                    help="machine-readable output (status and lists)")
    ap.add_argument("-q", "--quiet", action="store_true", default=False, help="print only errors")
    ap.add_argument("-v", "--verbose", action="store_true", default=False, help="say more")
    ap.add_argument("--no-color", action="store_true", default=False,
                    help="no colors (also with NO_COLOR set)")
    sp = ap.add_subparsers(dest="cmd", metavar="COMMAND")
    for m in MODULES:
        m.register(sp)
    common.add_parser(sp, "version", "print the version").set_defaults(fn=cmd_version)
    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "fn", None):
        ap.print_help(sys.stderr)
        return 2
    out = Out(quiet=args.quiet, verbose=args.verbose, color=False if args.no_color else None,
              as_json=args.json)
    if args.fn is cmd_version:
        cmd_version(None, args, out)
        return 0
    if getattr(args, "no_context", False):
        args.fn(None, args, out)
        return 0
    try:
        ctx = make_context(args, out)
        why = ctx.platform.unavailable(args.cmd)
        if why:
            raise common.Fail(why)
        args.fn(ctx, args, out)
        return 0
    except (*SAFE_ERRORS, PresetError) as e:
        out.warn(str(e))
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as e:   # never print the details by default: they can quote a secret
        if args.verbose:
            traceback.print_exc()
        out.warn(f"internal error ({type(e).__name__}); run with -v for details")
        return 1


if __name__ == "__main__":
    sys.exit(main())
