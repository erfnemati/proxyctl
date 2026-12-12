"""Command-line entry point."""
import argparse
import sys

from proxyctl import __version__


def build_parser():
    ap = argparse.ArgumentParser(prog="proxyctl",
                                 description="Run a local proxy core and keep traffic on it.")
    ap.add_argument("--version", action="version", version=f"proxyctl {__version__}")
    sp = ap.add_subparsers(dest="cmd")
    sp.add_parser("version", help="print the version")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd in (None, "version"):
        print(f"proxyctl {__version__}")
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
