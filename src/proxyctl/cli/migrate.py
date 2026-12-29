"""migrate plan|run|keep|rollback|finish|status: from the earlier private scripts."""
import argparse

from proxyctl import autoupdate
from proxyctl.cli.common import Fail, add_parser, need_root
from proxyctl.migrate import legacy
from proxyctl.migrate import run as mrun


def _call(fn, *args):
    try:
        return fn(*args)
    except (mrun.MigrateError, legacy.LegacyError) as e:
        raise Fail(str(e)) from None


def cmd_plan(ctx, args, out):
    need_root(ctx)
    p = _call(mrun.make_plan, ctx)
    if out.as_json:
        out.json(p.report())
        return
    out.say(f"staged in {mrun.plan_dir(ctx.paths)} (config.toml, state.json, the rendered "
            "files; mode 0700)", "")
    sections = (("what run does", p.actions), ("known differences", p.known),
                ("notes", p.notes), ("problems (run refuses)", p.problems),
                ("unknown differences (run refuses)", p.unknown))
    for title, items in sections:
        if items:
            out.say(f"{title}:", *[f"  {x}" for x in items], "")
    if p.blocked:
        out.say("migrate run is blocked until the problems above are solved")
        raise Fail("the plan has problems")
    out.say("nothing blocks the run: proxyctl migrate run")


def cmd_run(ctx, args, out):
    need_root(ctx)
    for line in _call(mrun.start, ctx, args.trial):
        out.say(line)


def cmd_keep(ctx, args, out):
    need_root(ctx)
    for line in _call(mrun.keep, ctx):
        out.say(line)


def cmd_rollback(ctx, args, out):
    need_root(ctx)
    for line in _call(mrun.rollback, ctx, args.timer):
        out.say(line)


def cmd_finish(ctx, args, out):
    need_root(ctx)
    for line in _call(mrun.finish, ctx):
        out.say(line)
    out.say(autoupdate.sync(ctx))


def cmd_status(ctx, args, out):
    st = mrun.status(ctx)
    if out.as_json:
        out.json(st)
        return
    phase = st["phase"]
    text = {"none": "no migration: run proxyctl migrate plan",
            "planned": "planned, not run: see proxyctl migrate plan",
            "running": "running (or stopped half way; proxyctl migrate rollback undoes it)",
            "trial": "a trial: proxyctl migrate keep, or it goes back by itself",
            "kept": "kept; proxyctl migrate finish deletes the old files",
            "rolled-back": "rolled back: the old setup runs",
            "finished": "finished",
            "failed": "failed and not fully rolled back: see the journal"}[phase]
    out.say(f"migration: {text}")
    for k in ("stamp", "dir", "changed", "seconds_left", "error"):
        if k in st:
            out.say(f"  {k.replace('_', ' ')}: {st[k]}")


def register(sp):
    m = add_parser(sp, "migrate", "move from the older scripts proxyctl replaces",
                   description="For machines set up with the older scripts (an Xray manager "
                   "under /usr/local, a guard script with /etc/netguard and a tools script). "
                   "`plan` changes nothing; `run` switches over as a trial that goes back by "
                   "itself unless kept; `rollback` goes back until `finish`. Until the old "
                   "script is moved aside, call this proxyctl as /usr/bin/proxyctl.",
                   examples=["sudo /usr/bin/proxyctl migrate plan",
                             "sudo /usr/bin/proxyctl migrate run",
                             "sudo proxyctl migrate keep", "sudo proxyctl migrate finish"])
    msp = m.add_subparsers(dest="action", metavar="ACTION", required=True)
    add_parser(msp, "plan", "read the old setup, stage the new files and compare; changes "
               "nothing").set_defaults(fn=cmd_plan)
    p = add_parser(msp, "run", "switch over, as a trial that goes back by itself unless kept")
    p.add_argument("--trial", type=int, default=mrun.TRIAL, metavar="SECONDS",
                   help=f"how long to wait for `migrate keep` (60 to 3600, default "
                   f"{mrun.TRIAL})")
    p.set_defaults(fn=cmd_run)
    add_parser(msp, "keep", "end the trial: stay on proxyctl").set_defaults(fn=cmd_keep)
    p = add_parser(msp, "rollback", "back to the old setup (until finish)")
    p.add_argument("--timer", metavar="STAMP", help=argparse.SUPPRESS)
    p.set_defaults(fn=cmd_rollback, lenient=True)
    add_parser(msp, "finish", "delete the old files and the backup's copies (no way back)"
               ).set_defaults(fn=cmd_finish)
    add_parser(msp, "status", "where a migration stands").set_defaults(fn=cmd_status,
                                                                         lenient=True)
