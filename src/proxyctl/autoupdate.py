"""Automatic updates: the timer that runs `proxyctl update --scheduled` (systemd here; a launchd
job on macOS, see platform/macos.py).

What it updates and how often is in config.toml's [update]. `proxyctl update auto off` turns it
off without touching the config: a marker file, as proxyctl never writes config.toml. `sync()`
makes the timer match both; init, apply, config edit, a package upgrade and the scheduled run
itself call it, so an edit made by hand takes effect at the next run at the latest.
"""
import contextlib
import os

from proxyctl.files import write_atomic
from proxyctl.guard.apply import command

SERVICE = "proxyctl-update.service"
TIMER = "proxyctl-update.timer"
PARTS = ("geo", "subs", "core", "self")        # the order they run in: self replaces proxyctl
# So that not every machine asks at the same moment.
DELAY = {"hourly": "10min", "daily": "1h", "weekly": "6h"}


def service_unit(cmd):
    return f"""[Unit]
Description=proxyctl: automatic updates (config.toml, [update])
Documentation=man:proxyctl-update(8)
After=network-online.target proxyctl-core.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={cmd} update --scheduled
"""


def timer_unit(interval):
    return f"""[Unit]
Description=proxyctl: automatic updates, {interval}
Documentation=man:proxyctl-update(8)

[Timer]
OnCalendar={interval}
RandomizedDelaySec={DELAY[interval]}
# A run missed while the machine was off or asleep is made up for.
Persistent=true

[Install]
WantedBy=timers.target
"""


def parts(ctx):
    """The parts that update by themselves, in the order they run."""
    return [p for p in PARTS if getattr(ctx.settings.update, p)]


def why_off(ctx):
    """Why there are no automatic updates, or None when there are."""
    if not ctx.settings.update.auto:
        return "update.auto is false in config.toml"
    if os.path.exists(ctx.paths.update_off):
        return "turn on: proxyctl update auto on"
    if not parts(ctx):
        return "every part is false in config.toml, [update]"
    return None


def switch(ctx, on):
    if on:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(ctx.paths.update_off)
    else:
        write_atomic(ctx.paths.update_off, "proxyctl update auto off\n")


def sync(ctx):
    """Set up the timer, or take it away, as the settings say. Returns a line to print."""
    plat = ctx.platform
    why = why_off(ctx)
    if not plat.owns_units():
        return describe(ctx)
    if why:
        if plat.is_enabled(TIMER) or plat.is_active(TIMER):
            plat.service("stop", TIMER)
            plat.service("disable", TIMER)
        return describe(ctx)
    changed = False
    for name, text in plat.update_units(command(ctx.paths), ctx.settings.update.interval):
        changed = plat.install_unit(name, text)
    ok = plat.is_enabled(TIMER) or plat.service("enable", TIMER)
    if changed or not plat.is_active(TIMER):
        ok = plat.service("restart", TIMER) and ok
    return describe(ctx) if ok else f"automatic updates: {TIMER} could not be started"


def describe(ctx):
    why = why_off(ctx)
    if why:
        return f"automatic updates: off ({why})"
    return f"automatic updates: {ctx.settings.update.interval} ({', '.join(parts(ctx))})"
