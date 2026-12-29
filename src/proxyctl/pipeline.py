"""The one apply path every change goes through.

    validate -> render -> the core tests the file -> keep the old config -> swap -> clear a
    start-limit state -> restart -> wait for the port and the unit -> on failure restore the
    old config and say whether the core runs again.

The state is saved only after success. `swap_files` does the same for core binaries and geo
files (put new files in place, restart, roll back). Nothing here prints the core's output.
"""
import contextlib
import grp
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass, field

from proxyctl.cores.base import CoreError
from proxyctl.files import write_atomic


class ApplyError(Exception):
    """The change was not applied. Safe to print."""


@dataclass
class Context:
    """What a command works with. Built once by the CLI; tests build their own."""
    paths: object
    settings: object
    platform: object
    core: object
    store: object
    say: object = print
    wait_seconds: float = 10.0
    settle_seconds: float = 1.0
    notes: list = field(default_factory=list)
    config_error: str | None = None   # set when a lenient command runs on default settings


def _group_id(name):
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def write_core_config(ctx, cfg, path):
    """Write a config next to `path` (same directory, so the swap is atomic): 0640, readable by
    the core's group when running as root. Returns the temporary file."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o750, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".config.", suffix=".json")  # Xray reads the suffix
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o640)
    if ctx.platform.is_root():
        gid = _group_id(ctx.settings.core.user)
        if gid is not None:
            os.chown(tmp, 0, gid)
            with contextlib.suppress(OSError):
                os.chown(d, 0, gid)
    return tmp


def backup(src, dst):
    """Copy a file with its mode, owner and group, so putting it back later just works."""
    shutil.copy2(src, dst)
    st = os.stat(src)
    with contextlib.suppress(PermissionError):
        os.chown(dst, st.st_uid, st.st_gid)


def _same_file(a, b):
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            return fa.read() == fb.read()
    except FileNotFoundError:
        return False


def restart_core(ctx):
    """Restart the core and wait until its unit is active and its port answers. Several changes
    in a row can trip systemd's start limit, so that is cleared first. Returns True/False."""
    svc = ctx.core.service
    ctx.platform.service("reset-failed", svc)
    ctx.platform.service("restart", svc)
    deadline = time.monotonic() + ctx.wait_seconds

    def up():
        return ctx.platform.is_active(svc) and ctx.platform.port_open(
            ctx.settings.proxy.port, ctx.settings.proxy.address)

    while True:
        if up():
            # A core that cannot bind one of its other ports can open the main one and exit
            # a moment later, so look once more after a short pause.
            if ctx.settle_seconds:
                time.sleep(ctx.settle_seconds)
            return up()
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def core_running(ctx):
    return ctx.platform.is_active(ctx.core.service)


def rollback_note(ctx, up):
    if up:
        return " and the core runs again"
    look = ctx.platform.how_to_look(ctx.core.service.removesuffix(".service"))
    return (f", but the core is still not running; see: {look} (its log can name proxy servers, "
            "so read it yourself)")


def ensure_unit(ctx):
    """Install or update the core's unit and enable it. True when the unit changed."""
    changed = ctx.platform.install_unit(ctx.core.service,
                                        ctx.platform.core_unit(ctx.core, ctx.settings))
    if not ctx.platform.is_enabled(ctx.core.service):
        ctx.platform.service("enable", ctx.core.service)
    return changed


def write_names(ctx, state):
    """Connection names for shell completion (names only, readable by everyone; turned off with
    completion.names = false)."""
    with contextlib.suppress(OSError):
        if not ctx.settings.completion.names:
            os.unlink(ctx.paths.names)
            return
        os.makedirs(ctx.paths.run, exist_ok=True)
        os.chmod(ctx.paths.run, 0o755)
        write_atomic(ctx.paths.names, "".join(n + "\n" for n in state.names()))


def save(ctx, state):
    ctx.store.save(state)
    write_names(ctx, state)


def apply(ctx, state, force_restart=False):
    """Make the running core match `state`, then save it. Raises ApplyError and leaves the
    old config (and the old saved state) in place when anything fails.

    In external mode, or before a core is installed, only the state is saved."""
    state = state.copy()  # validates the whole thing once more
    if not ctx.settings.managed:
        save(ctx, state)
        return "saved (external mode: no core to restart)"
    try:
        cfg = ctx.core.render(state, ctx.settings)
    except CoreError as e:
        if not state.connections:
            save(ctx, state)
            return "saved; the core stays as it is until a connection is added"
        raise ApplyError(str(e)) from None
    if not ctx.core.installed():
        save(ctx, state)
        return "saved; install the core to start it: proxyctl core install"
    for name in ctx.core.geo_files_needed(state):
        if not os.path.exists(os.path.join(ctx.paths.geo, name)):
            raise ApplyError(f"geo file {name} is missing; see: proxyctl geo list")

    path = ctx.paths.core_config
    tmp = write_core_config(ctx, cfg, path)
    if not ctx.core.check(tmp):
        os.unlink(tmp)
        raise ApplyError("the core rejects the new config; nothing changed")
    unit_changed = ensure_unit(ctx)
    if _same_file(tmp, path) and not unit_changed and not force_restart and core_running(ctx):
        os.unlink(tmp)
        save(ctx, state)
        return "saved; the core config did not change"
    prev = path + ".prev"
    had_old = os.path.exists(path)
    if had_old:
        backup(path, prev)
    os.replace(tmp, path)
    if restart_core(ctx):
        save(ctx, state)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(prev)
        return "core restarted"
    if had_old:
        os.replace(prev, path)
        up = restart_core(ctx)
    else:
        os.unlink(path)
        ctx.platform.service("stop", ctx.core.service)
        up = False
    raise ApplyError("the core did not start with the new config, so the old one is back"
                     + rollback_note(ctx, up))


def swap_files(ctx, files, restart=True):
    """Put new files in place ({dest: new_path}), restart the core when it runs, and put the
    old files back if it does not come up. Destinations that did not exist are removed again."""
    moved = []
    for dest, new in files.items():
        old = dest + ".old"
        existed = os.path.lexists(dest)
        if existed:
            if os.path.islink(dest):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(old)
                os.symlink(os.readlink(dest), old)
            else:
                backup(dest, old)
        os.replace(new, dest)
        moved.append((dest, old, existed))
    if not restart or not core_running(ctx) or restart_core(ctx):
        for _dest, old, existed in moved:
            if existed:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(old)
        return
    for dest, old, existed in moved:
        if existed:
            os.replace(old, dest)
        else:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(dest)
    raise ApplyError("the core did not start after the update, so the old files are back"
                     + rollback_note(ctx, restart_core(ctx)))
