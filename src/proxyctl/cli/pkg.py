"""bundle create|apply, and the hidden package-hook the Debian maintainer scripts run."""
import os

from proxyctl import bundle, package
from proxyctl.cli.common import Fail, add_parser, load_state, need_root
from proxyctl.cli.maint import _save_after


def cmd_bundle_create(ctx, args, out):
    state = load_state(ctx)
    if args.arch and args.arch not in bundle.DEB_ARCH:
        raise Fail(f"--arch is one of: {', '.join(bundle.DEB_ARCH)}")
    try:
        lines = bundle.create(ctx, state, os.path.abspath(args.file), args.arch,
                              args.with_connections, args.deb)
    except bundle.BundleError as e:
        raise Fail(str(e)) from None
    out.say(*lines)


def cmd_bundle_apply(ctx, args, out):
    def fn(state):
        try:
            return bundle.apply(ctx, state, args.file)
        except bundle.BundleError as e:
            raise Fail(str(e)) from None
    _save_after(ctx, out, fn)


def cmd_package_hook(ctx, args, out):
    """Never fails as root: a maintainer script must not stop apt half way."""
    need_root(ctx)
    try:
        if args.step == "configure":
            lines = package.configure(ctx, args.old_version)
        else:
            lines = package.remove(ctx)
    except Exception as e:   # noqa: BLE001
        lines = [f"package-hook {args.step}: {type(e).__name__}"]
    for line in lines:
        out.say(f"proxyctl: {line}")


def register(sp):
    b = add_parser(sp, "bundle", "an offline bundle: the package, the core, geo files and "
                   "optionally the connections",
                   description="For a machine without internet. `create` runs on a machine with "
                   "access and writes one tar file (mode 0600). On the target: take the .deb "
                   "out of it with tar, install it, then run `bundle apply`. Guard's packages "
                   "(nftables, dnsmasq-base, dnscrypt-proxy) can be fetched through the proxy "
                   "afterwards.",
                   examples=["proxyctl bundle create /tmp/srv.tar --arch arm64 --with-connections",
                             "tar -xf srv.tar proxyctl_0.1.0_all.deb",
                             "apt install --no-install-recommends ./proxyctl_0.1.0_all.deb",
                             "proxyctl bundle apply srv.tar"])
    bsp = b.add_subparsers(dest="action", metavar="ACTION", required=True)
    p = add_parser(bsp, "create", "write a bundle for a machine without internet")
    p.add_argument("file", metavar="FILE")
    p.add_argument("--arch", metavar="A", choices=list(bundle.DEB_ARCH),
                   help="the target's CPU as Debian names it (default: this machine's)")
    p.add_argument("--with-connections", action="store_true",
                   help="also the connections, subscriptions, routes, pins, DNS rules and kill "
                   "list (the file then holds keys)")
    p.add_argument("--deb", metavar="FILE",
                   help="the package to put in (default: proxyctl_VERSION_all.deb here or in "
                   "apt's cache)")
    p.set_defaults(fn=cmd_bundle_create)
    p = add_parser(bsp, "apply", "install the core, geo files and connections of a bundle")
    p.add_argument("file", metavar="FILE")
    p.set_defaults(fn=cmd_bundle_apply)

    # Only for packaging/debian/postinst and prerm; left out of help, docs and completion.
    p = sp.add_parser("package-hook",   # no help=: argparse then lists it nowhere
                      description="Run by the Debian package's postinst (configure) and prerm "
                      "(remove). Not for people.")
    p.add_argument("step", choices=["configure", "remove"])
    p.add_argument("old_version", nargs="?")
    p.set_defaults(fn=cmd_package_hook, lenient=True)
