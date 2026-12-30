"""Shared pieces of the command-line interface: output, context, lookups, the change helper."""
import argparse
import json
import os
import shutil
import sys
import textwrap

from proxyctl import cores, pipeline, settings
from proxyctl.cores.base import CoreError
from proxyctl.geo import GeoError
from proxyctl.guard.apply import GuardError
from proxyctl.guard.plan import PlanError
from proxyctl.links import LinkError
from proxyctl.match import BadMatch
from proxyctl.model import ROUTE_TARGETS, Invalid
from proxyctl.net import NetError
from proxyctl.pipeline import ApplyError, Context
from proxyctl.platform import Paths, PlatformError
from proxyctl.platform import current as current_platform
from proxyctl.settings import BadConfig
from proxyctl.sources.v2rayn import SourceError
from proxyctl.store import Store, StoreError
from proxyctl.subscriptions import SubError
from proxyctl.tools.base import ToolError


class Fail(Exception):
    """A command failed (exit 1). The message is safe to print: no secrets in it."""


# Errors from the lower layers that are already safe to print.
SAFE_ERRORS = (Fail, Invalid, BadConfig, StoreError, ApplyError, CoreError, PlatformError,
               BadMatch, LinkError, NetError, GeoError, SubError, GuardError, PlanError,
               SourceError, ToolError)


# ---------- output ----------

WINDOWS = os.name == "nt"


def for_here(line):
    """Windows has no sudo: the whole terminal is the administrator's."""
    return line.replace("sudo proxyctl", "proxyctl") if WINDOWS and isinstance(line, str) else line


class Out:
    def __init__(self, quiet=False, verbose=False, color=None, as_json=False):
        self.quiet, self.verbose, self.as_json = quiet, verbose, as_json
        if color is None:
            color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        self.color = color

    def say(self, *lines):
        if not self.quiet and not self.as_json:
            for line in lines:
                print(for_here(line))

    def info(self, *lines):
        """Only with -v."""
        if self.verbose and not self.as_json:
            for line in lines:
                print(line)

    def warn(self, line):
        print(f"proxyctl: {for_here(line)}", file=sys.stderr)

    def json(self, data):
        print(json.dumps(data, indent=2, ensure_ascii=False))

    def paint(self, text, code):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def red(self, text):
        return self.paint(text, "31")

    def green(self, text):
        return self.paint(text, "32")


def cols():
    return max(40, shutil.get_terminal_size((100, 24)).columns)


def fit(text, width=None, tail=0):
    """Cut text to the terminal (or width) with an ellipsis, keeping the last `tail` chars."""
    w = width or cols()
    if len(text) <= w:
        return text
    if tail and tail < w - 4:
        return text[:w - 1 - tail] + "…" + text[-tail:]
    return text[:w - 1] + "…"


def wrap(text, indent="", subsequent=None):
    return textwrap.fill(text, cols(), initial_indent=indent,
                         subsequent_indent=subsequent if subsequent is not None else indent,
                         break_on_hyphens=False)


# ---------- parser helpers ----------

class HelpFormatter(argparse.RawDescriptionHelpFormatter):
    pass


def common_parent():
    """Global options, accepted after any subcommand as well (defaults stay on the top parser)."""
    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("global options")
    g.add_argument("--root", metavar="DIR", default=argparse.SUPPRESS,
                   help="put every path under DIR (tests, offline bundles)")
    g.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                   help="machine-readable output (status and lists)")
    g.add_argument("-q", "--quiet", action="store_true", default=argparse.SUPPRESS,
                   help="print only errors")
    g.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS,
                   help="say more")
    g.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS,
                   help="no colors (also with NO_COLOR set)")
    return p


_PARENT = common_parent()


def add_parser(sp, name, help, description=None, examples=None, **kw):
    """A subcommand with the global options, a description and examples in --help."""
    epilog = None
    if examples:
        epilog = "examples:\n" + "\n".join("  " + e for e in examples)
    return sp.add_parser(name, help=help, description=description or help[:1].upper() + help[1:],
                         epilog=epilog, parents=[_PARENT], formatter_class=HelpFormatter, **kw)


# ---------- context ----------

def make_context(args, out):
    """The context for a command. Commands marked `lenient` (guard off, disable, revert,
    boot, status) run with default settings when config.toml cannot be read, so a broken
    config never keeps guard on."""
    root = getattr(args, "root", None)
    paths = current_platform(Paths(os.path.abspath(root) if root else "/")).paths
    config_error = None
    try:
        s = settings.load(paths.config)
    except BadConfig as e:
        if not getattr(args, "lenient", False):
            raise
        s, config_error = settings.Settings(), str(e)
    plat = current_platform(paths)
    core = cores.get(s.core.kind, paths)
    store = Store(paths.state, paths.lock)
    ctx = Context(paths, s, plat, core, store, say=out.say)
    ctx.config_error = config_error
    return ctx


def need_root(ctx):
    """Changing the system needs root; under --root (tests, bundles) it does not."""
    if ctx.paths.root == "/" and not ctx.platform.is_root():
        raise Fail(ctx.platform.root_hint)


def change(ctx, out, fn, force_restart=False):
    """Load the state under the lock, let `fn` change it, apply. `fn` returns lines to print
    after success (or None). Nothing is saved when anything fails."""
    need_root(ctx)
    with ctx.store.locked():
        state = ctx.store.load()
        after = fn(state) or []
        verdict = pipeline.apply(ctx, state, force_restart=force_restart)
    out.info(verdict)
    if "install the core" in verdict or "stays as it is" in verdict:
        out.say(verdict)
    for line in after:
        out.say(line)
    return state


def load_state(ctx):
    with ctx.store.locked():
        state = ctx.store.load()
    if state.connections and not os.path.exists(ctx.paths.names):
        pipeline.write_names(ctx, state)     # /run is empty after a boot
    return state


# ---------- connections: order, numbers, lookups ----------

def groups(state):
    """Connections in the groups and order `list` shows and numbers: added by hand (links and
    core configs), each source, each subscription (empty ones too), then anything else."""
    conns = state.connections
    out = [("added", [c for c in conns if c.origin.kind in ("link", "config")])]
    for ref in dict.fromkeys(c.origin.ref for c in conns if c.origin.kind == "source"):
        out.append((f"source {ref}", state.from_origin("source", ref)))
    for name in state.subscriptions:
        out.append((f"subscription {name}", state.from_origin("sub", name)))
    listed = {id(c) for _, cs in out for c in cs}
    rest = [c for c in conns if id(c) not in listed]
    if rest:
        out.append(("other", rest))
    return out


def numbered(state):
    return [c for _, cs in groups(state) for c in cs]


def resolve(state, keys):
    """Connection names for names or the numbers `list` shows."""
    order = numbered(state)
    names = {c.name for c in order}
    out = []
    for k in keys:
        if k.isdigit() and 1 <= int(k) <= len(order):
            out.append(order[int(k) - 1].name)
        elif k in names:
            out.append(k)
        else:
            raise Fail(f"no such connection: {k} (see: proxyctl list)")
    return out


def kind(conn):
    """Protocol, transport and security in one short column, e.g. vless/ws/tls."""
    if conn.endpoint is None:
        extra = len(conn.raw) - 1
        return conn.protocol() + (f" +{extra}" if extra else "") + " (raw)"
    e = conn.endpoint
    parts = [{"shadowsocks": "ss"}.get(e.protocol, e.protocol)]
    net = e.params.get("type", "tcp")
    if net not in ("tcp", "raw") and e.protocol not in ("shadowsocks", "socks", "http"):
        parts.append(net)
    sec = e.params.get("security") or ("tls" if e.protocol == "trojan" else "none")
    if sec != "none":
        parts.append(sec)
    return "/".join(parts)


def test_text(t, pad=True):
    """A test result: latency and speed."""
    if not t:
        return ""
    if not t.ok:
        return f"FAIL {t.why or ''}".rstrip()
    out = f"{t.ms:>5} ms" if pad else f"{t.ms} ms"
    if t.mbs is not None or t.speed_failed:
        if t.mbs is None:
            text = "speed failed"
        else:
            text = f"{t.mbs:.2f} MB/s" if t.mbs < 1 else f"{t.mbs:.1f} MB/s"
        out += f" {text:>12}" if pad else f", {text}"
    return out


def in_use(ctx, state):
    """(name, how) of the connection traffic goes through now; name is None when unknown."""
    names = state.names()
    if state.active in names:
        return state.active, "chosen with proxyctl use"
    return auto_now(ctx, state)


def auto_now(ctx, state):
    """(name, how) of the connection `auto` means now; name is None when unknown."""
    names = state.names()
    if len(names) == 1:
        return names[0], "the only one"
    if not names:
        return None, "no connections"
    if not ctx.settings.managed or not ctx.core.installed() or not pipeline.core_running(ctx):
        return None, "the core picks the fastest once it runs"
    pick = ctx.core.auto_pick(ctx.settings)
    if pick in names:
        return pick, "the fastest right now"
    return None, "the core has not picked one yet; it probes them every " + \
        ctx.settings.core.probe_interval


def route_text(state, r):
    names = set(state.names())
    gone = r.via not in names and r.via not in ROUTE_TARGETS
    return (", ".join(r.match) + f" -> {r.via}" + (" (gone, so blocked)" if gone else "")
            + (" [always]" if r.always else ""))


def pin_text(state, port, name):
    return (f"pinned: 127.0.0.1:{port} -> {name}"
            + ("" if name in state.names() else " (gone, so the port blocks)"))


def warn_dangling(state, out):
    for i, r in state.dangling_routes():
        out.say(f"route {i} now blocks: its connection {r.via} is gone (add it again with the "
                f"same name, or: proxyctl route remove {i})")
