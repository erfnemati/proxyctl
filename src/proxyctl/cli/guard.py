"""guard ..., guard kill ..., dns ...: the kill switch and split DNS."""
import os

from proxyctl.cli.common import Fail, add_parser, load_state
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard import render_files


def current_plan(ctx, state=None):
    """(policy, plan) from config.toml, state.json and the machine as it is now."""
    state = state if state is not None else load_state(ctx)
    policy = gplan.inputs_from(ctx.settings, state)
    try:
        return policy, gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, state))
    except gplan.PlanError as e:
        raise Fail(str(e)) from None


def cmd_render(ctx, args, out):
    _, p = current_plan(ctx)
    files = render_files(p, ctx.paths.guard)
    if args.to:
        os.makedirs(args.to, exist_ok=True)
        for name, text in files.items():
            with open(os.path.join(args.to, name), "w", encoding="utf-8") as f:
                f.write(text)
        out.say(f"written to {args.to}: " + " ".join(files))
    else:
        for name, text in files.items():
            print(f"==> {name} <==")
            print(text)
    for n in p.notes:
        out.warn("note: " + n)


def register(sp):
    g = add_parser(sp, "guard", "the kill switch and split DNS",
                   description="Guard keeps traffic on the proxy: nftables closes the kill list "
                   "(kill_switch = domains) or everything but the proxy (all), and dnsmasq "
                   "splits DNS between the network's DNS, named resolvers and DoH through the "
                   "proxy.",
                   examples=["proxyctl guard render"])
    gsp = g.add_subparsers(dest="action", metavar="ACTION", required=True)
    p = add_parser(gsp, "render", "print the files guard would use, changing nothing",
                   examples=["proxyctl guard render", "proxyctl guard render --to /tmp/guard"])
    p.add_argument("--to", metavar="DIR", help="write them into DIR instead of printing")
    p.set_defaults(fn=cmd_render)
