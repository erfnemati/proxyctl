"""The argparse tree as plain data, for completion, docs/cli.md and the man pages.

Built from the parser itself (not from its help output, which differs between Python versions),
so the generated files are the same everywhere."""
import argparse
from dataclasses import dataclass, field

GLOBAL = ("help", "version", "root", "json", "quiet", "verbose", "no_color")
# Commands only the Debian package's maintainer scripts and launchd run: left out of docs and
# completion.
HIDDEN = ("package-hook", "serve-dns")
FILE_METAVARS = ("FILE", "PATH", "DIR", "PATH|-", "URL|FILE")

# What completes an argument, when its choices and metavar do not say: {(command, dest): words,
# "@connection" (a connection name) or "@file"}.
COMPLETES = {
    ("remove", "names"): ("@connection",),
    ("conn remove", "names"): ("@connection",),
    ("conn rename", "old"): ("@connection",),
    ("conn show", "name"): ("@connection",),
    ("conn export", "name"): ("@connection",),
    ("conn import-config", "file"): ("@file",),
    ("use", "name"): ("auto", "@connection"),
    ("route add", "via"): ("auto", "direct", "block", "@connection"),
    ("pin add", "name"): ("@connection",),
    ("test", "names"): ("@connection",),
    ("dns add", "via"): ("network", "proxy"),
}


@dataclass
class Arg:
    flags: list                    # [] for a positional
    metavar: str | None            # None: a switch without a value
    nargs: object
    required: bool
    help: str
    completes: tuple = ()          # words, "@connection" and "@file"


@dataclass
class Command:
    path: tuple                    # ("conn", "add")
    help: str
    description: str
    examples: list
    args: list = field(default_factory=list)
    subs: list = field(default_factory=list)

    @property
    def name(self):
        return " ".join(("proxyctl",) + self.path)

    def walk(self):
        yield self
        for s in self.subs:
            yield from s.walk()

    def usage(self):
        parts = [self.name]
        if self.subs:
            parts.append("ACTION ..." if self.path else "COMMAND ...")
        for a in self.args:
            if not a.flags:
                parts.append({"?": f"[{a.metavar}]", "*": f"[{a.metavar}...]",
                              "+": f"{a.metavar}..."}.get(a.nargs, a.metavar))
                continue
            text = option_text(a, a.flags[-1:])
            parts.append(text if a.required else f"[{text}]")
        return " ".join(parts)


def option_text(a, flags=None):
    """"--speed [MB]", "-q, --quiet" and the like."""
    head = ", ".join(flags or a.flags)
    if not a.flags:
        return a.metavar
    if a.metavar is None:
        return head
    value = {"?": f"[{a.metavar}]", "+": f"{a.metavar}..."}.get(a.nargs, a.metavar)
    return f"{head} {value}"


def _help(action):
    text = action.help or ""
    if "%(" in text:
        text = text % {"default": action.default, "prog": "proxyctl"}
    return text


def _arg(action, key):
    metavar = action.metavar
    if action.nargs == 0:
        metavar = None
    elif metavar is None:
        metavar = action.dest.upper()
        if action.choices:
            metavar = "|".join(map(str, action.choices))
    completes = COMPLETES.get((key, action.dest)) or tuple(getattr(action, "completes", ()))
    if not completes and action.choices:
        completes = tuple(map(str, action.choices))
    if not completes and metavar in FILE_METAVARS:
        completes = ("@file",)
    return Arg(list(action.option_strings), metavar, action.nargs, bool(action.required),
               _help(action), completes)


def _command(parser, path, help):
    description = parser.description or help
    examples = []
    if parser.epilog and parser.epilog.startswith("examples:\n"):
        for line in parser.epilog.split("\n")[1:]:
            if not line.startswith("  "):
                break
            examples.append(line.strip())
    cmd = Command(path, help, description, examples)
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {c.dest: c.help for c in action._choices_actions}
            cmd.subs = [_command(sub, path + (name,), helps.get(name, ""))
                        for name, sub in action.choices.items()
                        if name not in HIDDEN]
        elif action.help != argparse.SUPPRESS and not (path and action.dest in GLOBAL):
            cmd.args.append(_arg(action, " ".join(path)))
    return cmd


def tree(parser):
    return _command(parser, (), "run a local proxy core and keep this machine on it")


def completes(action, *what):
    """Say what completes an argument: words, "@connection" or "@file"."""
    action.completes = what
    return action
