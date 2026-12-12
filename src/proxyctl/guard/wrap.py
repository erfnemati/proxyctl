"""`guard wrap v2rayn --user NAME`: make v2rayN start under the group guard lets out.

Setup C (v2rayN stays in charge, `mode = "external"`): with kill_switch = "all" only the
allowed users and groups may reach the internet, so v2rayN has to run under guard.allow_groups'
first group. The user joins that group, and desktop-entry overrides in the user's own folders
(which package updates do not touch) start v2rayN through `sg GROUP -c ...`:

- ~/.local/share/applications/v2rayN.desktop   the menu entry, Exec wrapped
- ~/.config/autostart/proxyctl-v2rayn.desktop  start at login (its own name, because v2rayN
                                               rewrites its own autostart file)

Files are written and removed by a child process running as the user, never as root, so a
symlink in the user's folders cannot point root's writes elsewhere. `guard unwrap` removes only
files that carry the marker line, and takes the user out of the group again if wrap put them in.
"""
import json
import os
import pwd
import re
import shlex

from proxyctl.guard.apply import GuardError, Where

MARK = "X-proxyctl-wrap=true"
MENU_NAMES = ("v2rayN.desktop", "v2rayn.desktop")
SYSTEM_DIRS = ("usr/share/applications", "usr/local/share/applications")
MENU_DIR = ".local/share/applications"
AUTOSTART = ".config/autostart/proxyctl-v2rayn.desktop"
FIELD_CODES = re.compile(r"\s%[fFuUdDnNickvm]")


def record_path(paths):
    return os.path.join(Where(paths).dir, "wrap.json")


def find_entry(paths, home):
    """(name, text) of v2rayN's own desktop entry: the system's, or the user's own when it is
    not one of ours."""
    candidates = [os.path.join(home, MENU_DIR, n) for n in MENU_NAMES]
    candidates += [paths.under(d, n) for d in SYSTEM_DIRS for n in MENU_NAMES]
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue
        if MARK not in text:
            return os.path.basename(path), text
    return None, None


def entry_value(text, key):
    section = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s
        elif section == "[Desktop Entry]" and s.startswith(key + "="):
            return s[len(key) + 1:]
    return None


def command_of(exec_value):
    """argv of a desktop entry's Exec value, without field codes such as %U."""
    return shlex.split(FIELD_CODES.sub("", " " + exec_value).strip())


def desktop_quote(text):
    """One double-quoted argument of a desktop entry's Exec key."""
    return '"' + re.sub(r'([\\"`$])', r"\\\1", text) + '"'


def wrapped_exec(group, argv):
    return f"sg {group} -c {desktop_quote(shlex.join(argv))}"


def menu_entry(text, exec_line):
    """The system entry with Exec replaced (in [Desktop Entry] only) and the marker added."""
    out, section = [], None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("["):
            section = s
            out.append(line)
            if s == "[Desktop Entry]":
                out.append(MARK)
            continue
        if section == "[Desktop Entry]" and (s.startswith("Exec=") or s.startswith("TryExec=")):
            if s.startswith("Exec="):
                out.append("Exec=" + exec_line)
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def autostart_entry(exec_line, icon):
    lines = ["[Desktop Entry]", MARK, "Type=Application", "Name=v2rayN (proxyctl guard)",
             "Exec=" + exec_line]
    if icon:
        lines.append("Icon=" + icon)
    lines += ["X-GNOME-Autostart-enabled=true", ""]
    return "\n".join(lines)


def plan_files(paths, home, group, exe=None):
    """{path relative to home: text} for the wrap, and the command it runs."""
    name, text = find_entry(paths, home)
    if exe:
        argv = [exe]
    elif text is not None and entry_value(text, "Exec"):
        argv = command_of(entry_value(text, "Exec"))
    else:
        raise GuardError("no v2rayN desktop entry found; give the program with --exec PATH")
    if not argv:
        raise GuardError("v2rayN's desktop entry has an empty Exec line; use --exec PATH")
    line = wrapped_exec(group, argv)
    files = {AUTOSTART: autostart_entry(line, entry_value(text or "", "Icon"))}
    if text is not None:
        files[os.path.join(MENU_DIR, name)] = menu_entry(text, line)
    return files, argv


def as_user(uid, gid, fn):
    """Run fn() in a child process with the user's ids (in-process when we are that user).
    Returns its exit status: 0 ok."""
    if os.geteuid() == uid:
        try:
            fn()
            return 0
        except OSError:
            return 1
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            fn()
            code = 0
        except BaseException:   # noqa: BLE001 - the child must always exit here
            code = 1
        finally:
            os._exit(code)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


def _write_files(home, files):
    def fn():
        for rel, text in files.items():
            path = os.path.join(home, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".proxyctl.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, path)
    return fn


def _remove_files(home, rels):
    def fn():
        for rel in rels:
            path = os.path.join(home, rel)
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            except OSError:
                continue
            with os.fdopen(fd, encoding="utf-8", errors="replace") as f:
                ours = MARK in f.read()
            if ours:
                os.unlink(path)
    return fn


def wrap(ctx, user, exe=None):
    """Returns lines to print."""
    groups = ctx.settings.guard.allow_groups
    if not groups:
        raise GuardError('set guard.allow_groups in config.toml first (for example '
                         '["proxyctl-out"]); v2rayN will run under its first group')
    group = groups[0]
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise GuardError(f"no user named {user}") from None
    if pw.pw_uid == 0:
        raise GuardError("wrap is for the desktop user who runs v2rayN, not root")
    plat = ctx.platform
    lines = []
    if ctx.settings.managed:
        lines.append('note: mode is "managed"; setup C (v2rayN in charge) uses mode = "external"')
    if plat.group_id(group) is None:
        if plat.run(["groupadd", "--system", group])[0] != 0:
            raise GuardError(f"could not create the group {group}")
        lines.append(f"created the group {group}")
    rc, out = plat.run(["id", "-nG", user])
    added = False
    if group not in out.split():
        if plat.run(["usermod", "-aG", group, user])[0] != 0:
            raise GuardError(f"could not add {user} to the group {group}")
        added = True
        lines.append(f"added {user} to the group {group}")
    files, argv = plan_files(ctx.paths, pw.pw_dir, group, exe)
    if as_user(pw.pw_uid, pw.pw_gid, _write_files(pw.pw_dir, files)) != 0:
        raise GuardError(f"could not write the desktop entries in {user}'s folders")
    old = _read(record_path(ctx.paths)) or {}
    record = {"user": user, "group": group, "files": sorted(files),
              "added_to_group": added or (old.get("user") == user and old.get("added_to_group",
                                                                             False))}
    os.makedirs(os.path.dirname(record_path(ctx.paths)), exist_ok=True)
    with open(record_path(ctx.paths), "w") as f:
        json.dump(record, f, indent=2)
    for rel in sorted(files):
        lines.append(f"wrote ~{user}/{rel}")
    lines.append(f"v2rayN now starts as: sg {group} -c {shlex.join(argv)}")
    lines.append("Turn off v2rayN's own 'start on boot' setting (the proxyctl entry starts it "
                 "now), then quit v2rayN and start it again from the menu.")
    return lines


def unwrap(ctx, user=None):
    record = _read(record_path(ctx.paths))
    if not record:
        raise GuardError("nothing is wrapped")
    user = user or record["user"]
    if user != record["user"]:
        raise GuardError(f"the wrap is for {record['user']}, not {user}")
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        raise GuardError(f"no user named {user}") from None
    lines = []
    if as_user(pw.pw_uid, pw.pw_gid, _remove_files(pw.pw_dir, record["files"])) != 0:
        lines.append(f"warning: could not remove every file in {user}'s folders")
    if record.get("added_to_group"):
        if ctx.platform.run(["gpasswd", "-d", user, record["group"]])[0] == 0:
            lines.append(f"took {user} out of the group {record['group']}")
    os.unlink(record_path(ctx.paths))
    lines.append("v2rayN starts as before (quit and start it again)")
    return lines


def _read(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
