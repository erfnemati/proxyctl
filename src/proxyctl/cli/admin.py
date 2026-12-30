"""init, config show|check|edit|path and preset list|show|apply."""
import contextlib
import dataclasses
import json
import os
import shlex
import sys

from proxyctl import autoupdate, pipeline, presets, settings, updates
from proxyctl.cli import spec
from proxyctl.cli.common import (
    Fail,
    add_parser,
    fit,
    make_context,
    need_root,
    wrap,
)
from proxyctl.files import write_atomic
from proxyctl.guard import apply as gapply
from proxyctl.settings import BadConfig

EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data",
                       "config.example.toml")


# ---------- presets ----------

def apply_preset(ctx, out, preset, files=None):
    """Install the preset's geo files, then add its rules. The two are separate steps: a rule
    needs its files, and files without rules change nothing."""
    need_root(ctx)
    files = files or {}
    if not ctx.platform.has_guard and (preset.dns or preset.kill):
        out.say(f"preset {preset.name}: its DNS rules and kill list are left out; they need guard, "
                "which is not available on this system")
        preset = dataclasses.replace(preset, dns=[], kill=[])
    if preset.source:
        wanted = {"geosite": files.get("geosite") or preset.geosite,
                  "geoip": files.get("geoip") or preset.geoip}
        with ctx.store.locked():
            state = ctx.store.load()
            lines = updates.install_geo(ctx, state, preset.source, wanted,
                                        require=presets.needed(preset))
            pipeline.save(ctx, state)
        out.say(*lines)
    elif files:
        raise Fail(f"preset {preset.name} has no geo files")
    with ctx.store.locked():
        state = ctx.store.load()
        lines = presets.add_rules(state, preset)
        if lines:
            gapply.apply_rules(ctx, state, check_only=True)     # refuse before changing
            out.info(pipeline.apply(ctx, state))
            lines += gapply.apply_rules(ctx, state)
    out.say(*lines or [f"preset {preset.name}: its rules are there already"])
    out.say(f"applied preset {preset.name}")


def cmd_preset_list(ctx, args, out):
    rows = [presets.load(n) for n in presets.names()]
    if out.as_json:
        out.json([{"name": p.name, "description": p.description} for p in rows])
        return
    for p in rows:
        out.say(wrap(p.description, indent=f"{p.name:<13}", subsequent=" " * 13))
    out.say("apply one with: proxyctl preset apply NAME")


def cmd_preset_show(ctx, args, out):
    p = presets.load(args.name)
    if out.as_json:
        out.json(p.to_dict())
        return
    out.say(wrap(p.description))
    if p.source:
        out.say(f"geo source {p.source}:", f"  geosite {p.geosite}", f"  geoip   {p.geoip}")
    for r in p.routes:
        out.say(wrap(", ".join(r.match) + f" -> {r.via}" + (" [always]" if r.always else ""),
                     indent="route: ", subsequent=" " * 7))
    for r in p.dns:
        out.say(wrap(", ".join(r.match) + f" -> {r.via}", indent="dns:   ", subsequent=" " * 7))
    if p.kill:
        out.say(f"kill list ({len(p.kill)}):")
        out.say(*(fit(f"  {k}") for k in p.kill))


def cmd_preset_apply(ctx, args, out):
    files = {k: v for k, v in (("geosite", args.geosite), ("geoip", args.geoip)) if v}
    apply_preset(ctx, out, presets.load(args.name), files)


# ---------- init ----------

def _set_key(text, key, value):
    """Replace the line `key = ...` of the example config, keeping its comment."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(f"{key} ="):
            comment = line[line.index("#"):] if "#" in line else ""
            lines[i] = f"{f'{key} = {value}':<32}{comment}".rstrip()
            break
    return "\n".join(lines) + "\n"


def new_config(mode, port):
    """The text of a new config.toml: the example with the chosen mode and port."""
    with open(EXAMPLE, encoding="utf-8") as f:
        text = f.read()
    if mode:
        text = _set_key(text, "mode", json.dumps(mode))
    if port:
        text = _set_key(text, "port", port)
        if port == 10809:       # the API needs another one
            text = _set_key(text, "api_port", 10810)
    settings.loads(text)
    return text


def _write_config(path, text):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    write_atomic(path, text, 0o600)


def cmd_init(ctx, args, out):
    need_root(ctx)
    chosen = [presets.load(n) for n in args.preset or []]     # a typo fails before any change
    path = ctx.paths.config
    if os.path.exists(path):
        s = ctx.settings
        if (args.mode and args.mode != s.mode) or (args.port and args.port != s.proxy.port):
            raise Fail(f"{path} is there already and says otherwise; change it with: proxyctl "
                       "config edit")
        out.say(f"keeping {path}")
    else:
        try:
            text = new_config(args.mode, args.port)
        except BadConfig as e:
            raise Fail(str(e)) from None
        _write_config(path, text)
        out.say(f"wrote {path}")
        ctx = make_context(args, out)
    os.makedirs(ctx.paths.lib, mode=0o755, exist_ok=True)
    if ctx.settings.managed:
        ctx.platform.ensure_system_user(ctx.settings.core.user)
    with ctx.store.locked():
        pipeline.save(ctx, ctx.store.load())
    for p in chosen:
        try:
            apply_preset(ctx, out, p)
        except Exception:
            out.warn(f"preset {p.name} was not applied; try again with: proxyctl preset apply "
                     f"{p.name}")
            raise
    line = autoupdate.sync(ctx)
    out.say(line + ("" if autoupdate.why_off(ctx) else "; turn off: proxyctl update auto off"))
    if ctx.settings.managed:
        steps = [] if ctx.core.installed() else ["proxyctl core install"]
        steps += ["proxyctl add LINK", "proxyctl tools on", "proxyctl doctor"]
    else:
        steps = ["proxyctl tools on", "proxyctl doctor"]
    if ctx.platform.has_guard:
        steps.append("proxyctl guard try (optional: the kill switch)")
    out.say("next: " + "; ".join(steps))


# ---------- config ----------

def _toml(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml(v) for v in value) + "]"
    return "{ " + ", ".join(f"{k} = {_toml(v)}" for k, v in value.items()) + " }"


def render_settings(s):
    """The effective settings as TOML."""
    data = dataclasses.asdict(s)
    lines = [f"mode = {_toml(data.pop('mode'))}"]
    for section, table in data.items():
        lines += ["", f"[{section}]"]
        lines += [f"{k} = {_toml(v)}" for k, v in table.items()]
    return "\n".join(lines) + "\n"


def cmd_config_path(ctx, args, out):
    if out.as_json:
        out.json({"path": ctx.paths.config, "exists": os.path.exists(ctx.paths.config)})
        return
    print(ctx.paths.config)


def cmd_config_show(ctx, args, out):
    if out.as_json:
        out.json(dataclasses.asdict(ctx.settings))
        return
    where = ctx.paths.config if os.path.exists(ctx.paths.config) else "no config.toml"
    print(f"# effective settings ({where}, defaults for the rest)")
    print(render_settings(ctx.settings), end="")


def cmd_config_check(ctx, args, out):
    exists = os.path.exists(ctx.paths.config)
    if out.as_json:
        out.json({"path": ctx.paths.config, "exists": exists, "ok": ctx.config_error is None,
                  "error": ctx.config_error})
    if ctx.config_error:
        raise Fail(ctx.config_error)
    out.say(f"{ctx.paths.config} is fine" if exists else
            f"no {ctx.paths.config}: all defaults (proxyctl init writes one)")


def cmd_config_edit(ctx, args, out):
    need_root(ctx)
    path = ctx.paths.config
    try:
        with open(path, encoding="utf-8") as f:
            current = f.read()
    except FileNotFoundError:
        current = None
    editor = shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "",
                         posix=os.name != "nt")
    if not editor:
        found = next((e for e in ctx.platform.editors if ctx.platform.which(e)), None)
        if not found:
            raise Fail("no editor found; set EDITOR")
        editor = [found]
    tmp = path + ".edit"
    if current is None:
        with open(EXAMPLE, encoding="utf-8") as f:
            _write_config(tmp, f.read())
    else:
        _write_config(tmp, current)
    try:
        while True:
            if ctx.platform.interactive(editor + [tmp]) != 0:
                raise Fail("the editor failed; config.toml not changed")
            with open(tmp, encoding="utf-8", errors="replace") as f:
                text = f.read()
            try:
                settings.loads(text)
                break
            except BadConfig as e:
                out.warn(str(e))
                if not sys.stdin.isatty() or input("edit again? [Y/n] ").strip().lower() == "n":
                    raise Fail("config.toml not changed") from None
        if text == current:
            out.say("nothing changed")
            return
        _write_config(path, text)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    out.say(f"saved {path}; apply it with: proxyctl apply (the core), proxyctl guard try (guard)")
    out.info(autoupdate.sync(make_context(args, out)))


# ---------- parser ----------

def register(sp):
    p = add_parser(sp, "init", "set up this machine: config.toml, directories, the core's user",
                   description="Write /etc/proxyctl/config.toml (kept when it is there), make "
                   "the directories and, in managed mode, the core's user, and apply the presets "
                   "asked for. It sets up the timer for automatic updates (see: proxyctl "
                   "update). It never turns guard or any tool on.",
                   examples=["proxyctl init", "proxyctl init --preset generic --preset "
                             "ai-services", "proxyctl init --mode external --port 10808"])
    p.add_argument("--mode", choices=list(settings.MODES),
                   help="managed: proxyctl runs the core; external: another app does")
    p.add_argument("--port", type=int, metavar="N",
                   help="the proxy's port on 127.0.0.1 (default: 10808)")
    spec.completes(p.add_argument("--preset", action="append", metavar="NAME",
                                  help="a preset to apply (repeatable; see: proxyctl preset "
                                  "list)"), *presets.names())
    p.set_defaults(fn=cmd_init)

    c = add_parser(sp, "config", "config.toml: show, check, edit, path",
                   description="The settings a person writes; proxyctl only reads them (every "
                   "key is explained in docs/config.md).",
                   examples=["proxyctl config show", "proxyctl config edit"])
    csp = c.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(csp, "show", "the settings in effect, defaults included",
               examples=["proxyctl config show --json"]).set_defaults(fn=cmd_config_show)
    add_parser(csp, "check", "read config.toml and say what is wrong with it"
               ).set_defaults(fn=cmd_config_check, lenient=True)
    add_parser(csp, "edit", "edit a copy and install it only when it is valid"
               ).set_defaults(fn=cmd_config_edit, lenient=True)
    add_parser(csp, "path", "where config.toml is").set_defaults(fn=cmd_config_path,
                                                                lenient=True)

    r = add_parser(sp, "preset", "ready-made routes, DNS rules, geo sources and kill entries",
                   description="Presets are opt-in data: nothing tied to a region or a service "
                   "is on until one is applied. Applying only adds what is not there yet; "
                   "remove it again with route, dns, guard kill and geo.",
                   examples=["proxyctl preset list", "proxyctl preset show iran",
                             "proxyctl preset apply ai-services"])
    rsp = r.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(rsp, "list", "the presets").set_defaults(fn=cmd_preset_list)
    p = add_parser(rsp, "show", "what a preset adds", examples=["proxyctl preset show china"])
    spec.completes(p.add_argument("name", metavar="NAME"), *presets.names())
    p.set_defaults(fn=cmd_preset_show)
    p = add_parser(rsp, "apply", "add a preset's geo files and rules",
                   description="Download the preset's geo files (checked against their "
                   "published SHA-256) and add its rules. Without a way to the download "
                   "server, give the files with --geosite and --geoip.",
                   examples=["proxyctl preset apply iran",
                             "proxyctl preset apply iran --geosite geosite.dat --geoip "
                             "geoip.dat"])
    spec.completes(p.add_argument("name", metavar="NAME"), *presets.names())
    p.add_argument("--geosite", metavar="URL|FILE", help="use this instead of the preset's URL")
    p.add_argument("--geoip", metavar="URL|FILE", help="use this instead of the preset's URL")
    p.set_defaults(fn=cmd_preset_apply)
