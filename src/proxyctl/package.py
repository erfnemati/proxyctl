"""What the Debian package's maintainer scripts, and the install and uninstall scripts for macOS
and Windows, ask of proxyctl (`proxyctl package-hook`).

- `configure OLD_VERSION` (postinst): upgrade state.json's schema (the old file is kept as
  state.json.v<N>), rewrite the units proxyctl generated, restart the core only if it runs and
  refresh guard only if it is on. Guard is never turned off here. The timer for automatic
  updates is set up on a machine that was set up before (init), unless it is turned off.
- `remove` (prerm, on `apt remove`): turn the tools off and guard off and remove guard's system
  hooks, so apt, DNS and the network work without the proxy; stop the core and its units.

Every step runs even when another one failed, and problems are returned as lines: a maintainer
script must not leave the package half installed because, say, the core does not start. What
`apt purge` deletes is in packaging/debian/postrm (plain shell: proxyctl is gone by then).
"""
import contextlib
import glob
import os

from proxyctl import autoupdate, pipeline, tools
from proxyctl.guard import apply as gapply
from proxyctl.guard import units as gunits
from proxyctl.store import StoreError


def _step(problems, what, fn):
    try:
        return fn()
    except Exception as e:   # noqa: BLE001 - a maintainer script goes on whatever fails
        detail = str(e) if str(e) and len(str(e)) < 200 else type(e).__name__
        problems.append(f"{what}: {detail}")
        return None


def _load_state(ctx, problems):
    """The state, upgraded to this version's schema and saved when it was older."""
    if not ctx.store.exists():
        return None
    try:
        with ctx.store.locked():
            state = ctx.store.load()
            old = ctx.store.loaded_version
            if old is not None and old < state.version:
                ctx.store.save(state)
                problems.append(f"note: state.json upgraded from schema {old} (the old file is "
                                f"kept as state.json.v{old})")
        return state
    except StoreError as e:
        problems.append(f"state.json: {e}")
        return None


def configure(ctx, old_version=None):
    """postinst configure. Returns lines to print (notes and problems)."""
    lines = []
    if ctx.config_error:
        lines.append(f"config.toml cannot be read ({ctx.config_error}); the core and guard "
                     "stay as they are")
    plat, core = ctx.platform, ctx.core
    if plat.name == "windows":
        plat.ensure_system_user(ctx.settings.core.user)     # the folders and who may read them
    state = _load_state(ctx, lines)
    unit_known = os.path.exists(os.path.join(ctx.paths.units, core.service)) \
        or plat.is_enabled(core.service)
    if state is not None and not ctx.config_error and ctx.settings.managed \
            and core.installed() and unit_known:
        if pipeline.core_running(ctx) and state.connections:
            verdict = _step(lines, "core", lambda: pipeline.apply(ctx, state, force_restart=True))
            if verdict:
                lines.append(f"core: {verdict}")
        else:
            # Not running (stopped on purpose, or by apt remove): only the unit's text.
            _step(lines, "core unit", lambda: plat.install_unit(
                core.service, plat.core_unit(core, ctx.settings)))
    if gapply.applied(ctx.paths):
        def refresh():
            ctx.platform.guard().upgraded()
            got, warnings = gapply.refresh(ctx, state)
            return got + [f"note: {w}" for w in warnings]
        lines += [f"guard: {x}" for x in _step(lines, "guard (it stays on as it was)", refresh)
                  or []]
    k = gapply.kept(ctx.paths)
    if k is not None and gapply.boot_mode(ctx.paths) == "on":
        _step(lines, "guard boot units", lambda: gapply.install_boot_units(ctx, k))
    if state is not None and not ctx.config_error:
        had = plat.is_enabled(autoupdate.TIMER)
        line = _step(lines, "automatic updates", lambda: autoupdate.sync(ctx))
        if line and plat.is_enabled(autoupdate.TIMER) and not had:
            lines.append(line + "; turn off: proxyctl update auto off")
    if state is not None:
        _step(lines, "completion names", lambda: pipeline.write_names(ctx, state))
    return lines


def remove(ctx):
    """prerm remove. Returns lines to print."""
    lines = []
    for name in sorted(tools.base.records(ctx.paths)):
        def off(name=name):
            return f"tools {name}: {tools.get(ctx, name).off()}"
        got = _step(lines, f"tools {name}", off)
        if got:
            lines.append(got)
    if ctx.platform.has_guard:
        msg, problems = _step(lines, "guard off", lambda: gapply.turn_off(ctx)) or ("", [])
        if msg:
            lines.append("guard: " + msg.split(":")[0])
        lines += [f"guard off: {p}" for p in problems]
    if os.path.exists(gapply.Where(ctx.paths).setup):
        # NetworkManager told to leave resolv.conf alone would freeze DNS once proxyctl is gone.
        got = _step(lines, "guard teardown", lambda: ctx.platform.guard().teardown(ctx))
        lines += [f"guard: {x}" for x in got or []]
    plat = ctx.platform
    names = [autoupdate.TIMER, ctx.core.service]
    if plat.has_guard:
        names += [gunits.BOOT, gunits.REFRESH_PATH]
    names += sorted(os.path.basename(p) for p in
                    glob.glob(os.path.join(ctx.paths.units, "proxyctl-source-*.path")))
    for name in names:
        with contextlib.suppress(Exception):
            plat.service("stop", name)
            plat.service("disable", name)
    lines.append("the core and proxyctl's units are stopped" + (
        "; config and state stay until apt purge" if plat.name == "linux" else ""))
    return lines
