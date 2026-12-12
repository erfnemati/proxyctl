"""Turning guard on and off, safely.

A guard that locks the user out is the worst bug this tool can have, so:

- Nothing changes before every generated file passed its program's own check (nft -c,
  dnsmasq --test, dnscrypt-proxy -check).
- `try` arms a revert timer in the service manager *before* it changes anything; when the timer
  runs out without `keep`, guard goes back to how it was before the trial: the kept rules, or
  off. The timer does not depend on the shell that started it.
- `on` with guard settings that were never kept starts a trial instead (`--no-trial` skips it).
  A DNS rule or kill entry added or removed later applies directly.
- `off` and `disable` need no config and no state: they remove the table, put resolv.conf back
  and stop the DNS services, whatever the files say. Each step runs even when another failed.
- At boot the kept policy is rendered again for the network as it is; if that fails, the last
  kept files are used as they are; with neither, guard stays off and says so.
- A reboot during a trial ends like the trial running out: the timer is gone after a reboot, so
  `try` makes sure the boot unit is enabled before anything changes. When it was not (no
  `guard setup` yet, or after `teardown`), it is enabled for this trial only, marked by
  `trial-boot`: that boot turns guard off and disables the unit again, and so does the trial
  ending without `keep`.

Files: in paths.guard the live generated files, `mode` (on: kept, the boot unit turns guard on;
off), `kept.json` (the policy last kept), `last-good/` (the files last kept) and `trial-boot`
(the boot unit is enabled only for the trial that runs now). In paths.run
(gone after a reboot): `guard-applied.json` (the policy now applied) and `guard-trial.json`.
"""
import contextlib
import fcntl
import json
import os
import secrets
import shlex
import shutil
import sys
import time

from proxyctl import geo, guard
from proxyctl.files import write_atomic
from proxyctl.guard import dnsmasq, doh, units
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard.env import RESOLV_MARK
from proxyctl.store import StoreError

FILES = (guard.NFT_FILE, dnsmasq.MAIN, dnsmasq.LISTS, doh.FILE)
NM_RESOLV = "run/NetworkManager/resolv.conf"


class GuardError(Exception):
    """Guard was not changed, or not as asked. Safe to print."""


# ---------- where things are ----------

class Where:
    def __init__(self, paths):
        self.paths = paths
        self.dir = paths.guard
        self.mode = os.path.join(self.dir, "mode")
        self.kept = os.path.join(self.dir, "kept.json")
        self.last_good = os.path.join(self.dir, "last-good")
        self.resolv_orig = os.path.join(self.dir, "resolv.conf.orig")
        self.resolv_link = os.path.join(self.dir, "resolv.conf.link")
        self.setup = os.path.join(self.dir, "setup.json")
        self.trial_boot = os.path.join(self.dir, "trial-boot")
        self.applied = os.path.join(paths.run, "guard-applied.json")
        self.trial = os.path.join(paths.run, "guard-trial.json")
        self.lock = os.path.join(paths.run, "guard.lock")

    def file(self, name):
        return os.path.join(self.dir, name)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _write_json(path, data, mode=0o600):
    write_atomic(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode)


def _rm(path):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


@contextlib.contextmanager
def locked(paths):
    """One guard change at a time (a trial's timer and a `keep` must not cross)."""
    w = Where(paths)
    os.makedirs(os.path.dirname(w.lock), exist_ok=True)
    fd = os.open(w.lock, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield w
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def boot_mode(paths):
    try:
        with open(Where(paths).mode) as f:
            return "on" if f.read().strip() == "on" else "off"
    except OSError:
        return "off"


def applied(paths):
    return read_json(Where(paths).applied)


def trial(paths):
    return read_json(Where(paths).trial)


def kept(paths):
    return read_json(Where(paths).kept)


def settings_digest(policy):
    """Digest of a policy without its DNS rules and kill list (those apply directly)."""
    return gplan.digest({k: v for k, v in policy.items() if k not in ("rules", "kill")})


def command(paths):
    """argv that runs this proxyctl again (for units and the revert timer): the program
    running now when it is a proxyctl, since an older script of that name may come first in
    PATH (migrate)."""
    me = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.basename(me) == "proxyctl" and os.path.isfile(me) and os.access(me, os.X_OK):
        cmd = [me]
    else:
        cmd = [shutil.which("proxyctl") or "/usr/bin/proxyctl"]
    if paths.root != "/":
        cmd += ["--root", paths.root]
    return cmd


def _user_or(name, fallback):
    import pwd
    try:
        pwd.getpwnam(name)
        return name
    except KeyError:
        return fallback


# ---------- rendering and checking ----------

def prepare(ctx, policy, state):
    """(plan, {file: text}) for a policy and the machine as it is now."""
    try:
        p = gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, state))
    except gplan.PlanError as e:
        raise GuardError(str(e)) from None
    return p, guard.render_files(p, ctx.paths.guard)


def check_files(ctx, files):
    """Let nft, dnsmasq and dnscrypt-proxy check the files; raise GuardError if one refuses.
    Nothing outside paths.guard/.check is touched."""
    w = Where(ctx.paths)
    d = os.path.join(w.dir, ".check")
    os.makedirs(d, mode=0o700, exist_ok=True)
    for name, text in files.items():
        if name == dnsmasq.MAIN:
            text = text.replace(f"conf-file={w.file(dnsmasq.LISTS)}",
                                f"conf-file={os.path.join(d, dnsmasq.LISTS)}")
        write_atomic(os.path.join(d, name), text, 0o644)
    plat = ctx.platform
    try:
        if not plat.firewall_check(os.path.join(d, guard.NFT_FILE)):
            if plat.run(["nft", "--version"])[0] == 127:
                raise GuardError("nft is not installed (apt install nftables)")
            raise GuardError("nft refuses the generated rules; nothing changed")
        rc, _ = plat.run(["dnsmasq", "--test", f"--conf-file={os.path.join(d, dnsmasq.MAIN)}"])
        if rc == 127:
            raise GuardError("dnsmasq is not installed (apt install dnsmasq-base)")
        if rc != 0:
            raise GuardError("dnsmasq refuses the generated config; nothing changed")
        rc, _ = plat.run(["dnscrypt-proxy", "-config", os.path.join(d, doh.FILE), "-check"])
        if rc == 127:
            raise GuardError("dnscrypt-proxy is not installed (apt install dnscrypt-proxy)")
        if rc != 0:
            raise GuardError("dnscrypt-proxy refuses the generated config; nothing changed")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def read_last_good(paths):
    w = Where(paths)
    out = {}
    for name in FILES:
        try:
            with open(os.path.join(w.last_good, name), encoding="utf-8") as f:
                out[name] = f.read()
        except OSError:
            return None
    return out


# ---------- resolv.conf ----------

def record_resolv(paths):
    """Remember /etc/resolv.conf (a file, or a symlink and where it points) once, before guard
    writes its own; `off` puts it back."""
    w = Where(paths)
    if os.path.exists(w.resolv_orig) or os.path.exists(w.resolv_link):
        return
    rc = paths.resolv_conf
    text = genv.read(rc)
    if text is not None and RESOLV_MARK in text:
        return      # ours already (guard was on when the machine went down): nothing to keep
    os.makedirs(w.dir, exist_ok=True)
    if os.path.islink(rc):
        write_atomic(w.resolv_link, os.readlink(rc), 0o644)
    write_atomic(w.resolv_orig, text or "", 0o644)


def _put_file(path, text):
    """Replace a file's content; in place when it cannot be renamed over (a bind mount)."""
    tmp = path + ".proxyctl.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        _rm(tmp)
        if os.path.islink(path):
            os.unlink(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def write_resolv(paths, p):
    w = Where(paths)
    orig = genv.read(w.resolv_orig) or ""
    nm = genv.read(paths.under(NM_RESOLV)) or ""
    search = []
    for text in (nm, orig):
        for line in text.splitlines():
            parts = line.split()
            if parts and parts[0] == "search":
                search = parts[1:]
        if search:
            break
    lines = [f"{RESOLV_MARK} (proxyctl guard off gives DNS back to the network).",
             "nameserver 127.0.0.1"]
    if p.listen6:
        lines.append("nameserver ::1")
    if search:
        lines.append("search " + " ".join(search))
    lines.append("options edns0 trust-ad")
    _put_file(paths.resolv_conf, "\n".join(lines) + "\n")


def restore_resolv(paths):
    """Put the recorded resolv.conf back exactly. Returns a problem text or None."""
    w = Where(paths)
    rc = paths.resolv_conf
    link = genv.read(w.resolv_link)
    orig = genv.read(w.resolv_orig)
    if link:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(rc)
        os.symlink(link, rc)
    elif orig is not None:
        nm = genv.read(paths.under(NM_RESOLV)) if (read_json(w.setup) or {}).get("nm") else None
        _put_file(rc, nm or orig)
    else:
        text = genv.read(rc) or ""
        if RESOLV_MARK in text:
            return ("resolv.conf still points at guard's DNS and nothing was recorded to put "
                    f"back; write the network's DNS into {rc} by hand")
        return None
    _rm(w.resolv_link)
    _rm(w.resolv_orig)
    return None


# ---------- on and off ----------

def ensure_units(ctx, p):
    """Install the DNS and DoH units; True when one of them changed."""
    w = Where(ctx.paths)
    plat = ctx.platform
    a = plat.install_unit(units.DNS, units.dns(w.file(dnsmasq.MAIN), p.dns_user or "nobody"))
    b = plat.install_unit(units.DOH, units.doh(w.file(doh.FILE),
                                               _user_or("_dnscrypt-proxy", "nobody")))
    return a or b


def activate(ctx, policy, files, plan, boot=False):
    """Load the rules, swap the DNS files, restart a DNS service only when its file changed
    (or it is down), point resolv.conf at it and mark guard as on. Returns warnings. The
    caller has checked the files."""
    w = Where(ctx.paths)
    plat = ctx.platform
    os.makedirs(w.dir, mode=0o755, exist_ok=True)
    record_resolv(ctx.paths)
    nft_new = w.file(guard.NFT_FILE) + ".new"
    write_atomic(nft_new, files[guard.NFT_FILE], 0o600)
    if not plat.firewall_apply(nft_new):
        _rm(nft_new)
        raise GuardError("nft did not load the rules")
    os.replace(nft_new, w.file(guard.NFT_FILE))
    changed = set()
    for name in (dnsmasq.MAIN, dnsmasq.LISTS, doh.FILE):
        path = w.file(name)
        if genv.read(path) != files[name]:
            write_atomic(path, files[name], 0o644)
            changed.add(name)
    unit_changed = ensure_units(ctx, plan)
    if unit_changed or doh.FILE in changed or not plat.is_active(units.DOH):
        plat.service("reset-failed", units.DOH)
        plat.service("restart", units.DOH, no_block=boot)
    if unit_changed or changed & {dnsmasq.MAIN, dnsmasq.LISTS} or not plat.is_active(units.DNS):
        plat.service("reset-failed", units.DNS)
        plat.service("restart", units.DNS, no_block=boot)
    write_resolv(ctx.paths, plan)
    os.makedirs(os.path.dirname(w.applied), exist_ok=True)
    _write_json(w.applied, {"policy": policy, "digest": gplan.digest(policy) if policy else None,
                            "at": int(time.time())})
    warnings = []
    if not boot:
        for _ in range(int(getattr(ctx, "wait_seconds", 10) * 4) or 1):
            if plat.is_active(units.DNS):
                break
            time.sleep(0.25)
        else:
            warnings.append("guard's DNS did not start (journalctl -u proxyctl-dns)")
    return warnings


def deactivate(ctx):
    """Guard off, whatever state the files are in. Every step runs; returns problems."""
    w = Where(ctx.paths)
    plat = ctx.platform
    problems = []

    def step(what, fn):
        try:
            r = fn()
            if isinstance(r, str):
                problems.append(r)
            elif r is False:
                problems.append(what)
        except Exception as e:   # noqa: BLE001 - off must go on whatever fails
            problems.append(f"{what} ({type(e).__name__})")

    step("could not stop the trial's timer", lambda: plat.timer_stop(units.REVERT))
    step("could not remove the trial marker", lambda: _rm(w.trial))
    step("could not remove the firewall table (nft delete table inet proxyctl)",
         lambda: plat.firewall_remove(gplan.TABLE))
    step("could not put resolv.conf back", lambda: restore_resolv(ctx.paths))
    step("could not stop proxyctl-dns", lambda: plat.service("stop", units.DNS) or None)
    step("could not stop proxyctl-doh", lambda: plat.service("stop", units.DOH) or None)
    step("could not remove the on marker", lambda: _rm(w.applied))
    return problems


def save_kept(ctx, policy, files):
    """Make what is applied now the kept rules: kept.json, last-good/, boot mode on."""
    w = Where(ctx.paths)
    _write_json(w.kept, policy)
    for name in FILES:
        write_atomic(os.path.join(w.last_good, name), files[name],
                     0o600 if name == guard.NFT_FILE else 0o644)
    write_atomic(w.mode, "on\n")
    install_boot_units(ctx, policy)


def _boot_cmd(paths):
    return " ".join(shlex.quote(a) for a in command(paths))


def install_boot_units(ctx, policy):
    plat = ctx.platform
    cmd = _boot_cmd(ctx.paths)
    plat.install_unit(units.BOOT, units.boot(cmd))
    if not plat.is_enabled(units.BOOT):
        plat.service("enable", units.BOOT)
    _rm(Where(ctx.paths).trial_boot)     # the boot unit is here to stay now
    watch = list(policy.get("external_configs") or [])
    if ctx.settings.managed:
        watch.append(ctx.paths.core_config)
    for source, _cat in gplan.geosite_needed(policy):
        watch.append(os.path.join(ctx.paths.geo, geo.file_name("geosite", source)))
    watch = list(dict.fromkeys(watch))
    plat.install_unit(units.REFRESH, units.refresh(cmd))
    plat.install_unit(units.REFRESH_PATH, units.refresh_path(watch))
    if watch:
        plat.service("enable", units.REFRESH_PATH)
        plat.service("restart", units.REFRESH_PATH)


def _end_trial(ctx, w):
    ctx.platform.timer_stop(units.REVERT)
    _rm(w.trial)


def _boot_unit_for_trial(ctx, w):
    """Before a trial changes anything: the boot unit must run at the next boot, or a reboot
    during the trial leaves resolv.conf pointing at a DNS service that no longer runs. When it
    is not enabled, enable it for this trial only (marked by trial-boot). Raises GuardError."""
    plat = ctx.platform
    if plat.is_enabled(units.BOOT) and not os.path.exists(w.trial_boot):
        return
    os.makedirs(w.dir, mode=0o755, exist_ok=True)
    write_atomic(w.trial_boot, "the boot unit is enabled only for a trial; at boot guard turns "
                 "off and the unit is disabled again\n")
    try:
        plat.install_unit(units.BOOT, units.boot(_boot_cmd(ctx.paths)))
        ok = plat.service("enable", units.BOOT)
    except Exception:   # noqa: BLE001 - reported below
        ok = False
    if not ok:
        _drop_trial_boot(ctx, w)
        raise GuardError("could not enable the boot unit (proxyctl-guard.service), so a reboot "
                         "during the trial could leave DNS broken; guard was not changed")


def _drop_trial_boot(ctx, w):
    """Undo _boot_unit_for_trial: the trial is over without keep. Returns a problem or None."""
    if not os.path.exists(w.trial_boot):
        return None
    ok = True
    with contextlib.suppress(Exception):
        ok = ctx.platform.service("disable", units.BOOT)
    _rm(w.trial_boot)
    return None if ok else "could not disable the boot unit (systemctl disable proxyctl-guard)"


def turn_on(ctx, policy, state, no_trial=False, seconds=None):
    """`guard on`: directly when these guard settings were kept before (or --no-trial),
    otherwise as a trial. Returns (lines, warnings)."""
    p, files = prepare(ctx, policy, state)
    k = kept(ctx.paths)
    if not no_trial and (k is None or settings_digest(k) != settings_digest(policy)):
        seconds = seconds or ctx.settings.guard.trial_seconds
        lines, warnings = start_trial(ctx, policy, state, seconds, prepared=(p, files))
        why = "these guard settings were never kept" if k else "guard was never kept"
        return [f"{why}, so this is a trial."] + lines, warnings
    check_files(ctx, files)
    with locked(ctx.paths) as w:
        warnings = activate(ctx, policy, files, p)
        save_kept(ctx, policy, files)
        _end_trial(ctx, w)
    return ["guard is on (and stays on after a reboot)"], p.notes + warnings


def start_trial(ctx, policy, state, seconds, prepared=None):
    """`guard try`: arm the revert timer, then turn the rules on. Returns (lines, warnings)."""
    if not 10 <= int(seconds) <= 86400:
        raise GuardError("a trial lasts 10 to 86400 seconds")
    p, files = prepared or prepare(ctx, policy, state)
    check_files(ctx, files)
    with locked(ctx.paths) as w:
        _boot_unit_for_trial(ctx, w)
        old = trial(ctx.paths)
        before = old["before"] if old else ("on" if applied(ctx.paths) else "off")
        token = secrets.token_hex(8)
        _write_json(w.trial, {"before": before, "until": int(time.time()) + int(seconds),
                              "token": token})
        argv = command(ctx.paths) + ["guard", "revert", "--timer", token]
        if not ctx.platform.timer_start(units.REVERT, int(seconds), argv):
            if old:
                _write_json(w.trial, old)
            else:
                _rm(w.trial)
                _drop_trial_boot(ctx, w)
            raise GuardError("could not start the revert timer (systemd-run), so guard was not "
                             "changed")
        try:
            warnings = activate(ctx, policy, files, p)
        except Exception as e:
            back = _revert_locked(ctx, w, {"before": before})
            raise GuardError(f"the rules could not be turned on ({e}); {back}") from None
    return [f"guard is on for a trial: it goes back by itself in {int(seconds)} s unless you "
            "run: proxyctl guard keep"], p.notes + warnings


def keep(ctx):
    with locked(ctx.paths) as w:
        a = applied(ctx.paths)
        if not a:
            raise GuardError("guard is not on (proxyctl guard try)")
        files = {}
        for name in FILES:
            files[name] = genv.read(w.file(name))
            if files[name] is None:
                raise GuardError(f"{name} is missing; run proxyctl guard try again")
        was_trial = trial(ctx.paths) is not None
        _end_trial(ctx, w)
        save_kept(ctx, a["policy"], files)
    if was_trial:
        return "kept: guard stays on (and after a reboot)"
    return "guard was on already; kept (it stays on after a reboot)"


def _restore_kept(ctx, boot=False):
    """Apply the kept rules (rendered again; else the last kept files as they are); off when
    neither works. Returns what happened, for the log."""
    k = kept(ctx.paths)
    if k is not None:
        try:
            gplan.check_policy(k)
            try:
                state = ctx.store.load()
            except (StoreError, OSError):
                state = None
            p, files = prepare(ctx, k, state)
            check_files(ctx, files)
            activate(ctx, k, files, p, boot=boot)
            return "the kept rules are on"
        except Exception as e:   # noqa: BLE001 - fall back to the files
            why = str(e) if isinstance(e, (GuardError, gplan.PlanError)) else type(e).__name__
            ctx.say(f"proxyctl guard: the kept rules could not be rendered ({why}); trying the "
                    "last kept files")
    files = read_last_good(ctx.paths)
    if files is not None:
        try:
            check_files(ctx, files)
            p = gplan.GuardPlan(kill_switch="?", dns_user=_user_or("dnsmasq", "nobody"),
                                listen6="listen-address=::1" in files[dnsmasq.MAIN])
            activate(ctx, k, files, p, boot=boot)
            return "the last kept files are on"
        except Exception as e:   # noqa: BLE001
            why = str(e) if isinstance(e, GuardError) else type(e).__name__
            ctx.say(f"proxyctl guard: the last kept files could not be used ({why})")
    problems = deactivate(ctx)
    return "guard is off: there are no kept rules that work" + (
        " (" + "; ".join(problems) + ")" if problems else "")


def _revert_locked(ctx, w, t):
    _end_trial(ctx, w)
    problem = _drop_trial_boot(ctx, w)
    if t.get("before") == "on":
        back = "back to " + _restore_kept(ctx).replace("the ", "", 1)
        return back + (f" ({problem})" if problem else "")
    problems = deactivate(ctx) + ([problem] if problem else [])
    return "guard is off again" + (" (" + "; ".join(problems) + ")" if problems else "")


def revert(ctx, token=None):
    """End a trial now: back to the kept rules if guard was on before it, else off."""
    with locked(ctx.paths) as w:
        t = trial(ctx.paths)
        if t is None:
            return "no trial is running"
        if token and t.get("token") != token:
            return "that trial is over already"
        return _revert_locked(ctx, w, t)


def turn_off(ctx, disable=False):
    """Off now (until the next boot, or for good with disable). Needs no config. Returns
    (message, problems)."""
    with locked(ctx.paths) as w:
        problems = deactivate(ctx)
        problem = _drop_trial_boot(ctx, w)
        if problem:
            problems.append(problem)
        if disable:
            os.makedirs(w.dir, exist_ok=True)
            write_atomic(w.mode, "off\n")
    if disable:
        return "guard is off, also after reboots (proxyctl guard on to undo)", problems
    if boot_mode(ctx.paths) == "on":
        return ("guard is off until the next reboot: normal network and DNS (proxyctl guard on "
                "to undo now, proxyctl guard disable to keep it off)"), problems
    return "guard is off: normal network and DNS", problems


def boot(ctx):
    with locked(ctx.paths) as w:
        if os.path.exists(w.trial_boot):
            # The machine went down during a trial while the boot unit was there only for it:
            # the kept state is "nothing at boot", so guard off and the unit away again.
            problems = deactivate(ctx)
            problem = _drop_trial_boot(ctx, w)
            problems += [problem] if problem else []
            return ("guard is off at boot: a trial was running when the machine went down" +
                    (" (" + "; ".join(problems) + ")" if problems else ""))
        if boot_mode(ctx.paths) == "on":
            return _restore_kept(ctx, boot=True)
        problems = deactivate(ctx)
        return "guard is off at boot" + (" (" + "; ".join(problems) + ")" if problems else "")


def refresh(ctx, state):
    """Render the applied policy again for the network as it is now (a network change, a new
    proxy server name, a new geo file). Returns (lines, warnings)."""
    with locked(ctx.paths) as w:
        a = applied(ctx.paths)
        if not a:
            pass_through_resolv(ctx.paths)
            return ["guard is off; nothing to refresh"], []
        policy = a.get("policy")
        if policy is None:
            return ["guard runs the last kept files as they are; nothing to refresh"], []
        p, files = prepare(ctx, policy, state)
        check_files(ctx, files)
        warnings = activate(ctx, policy, files, p)
        if trial(ctx.paths) is None and kept(ctx.paths) is not None:
            for name in FILES:
                write_atomic(os.path.join(w.last_good, name), files[name],
                             0o600 if name == guard.NFT_FILE else 0o644)
    return ["guard refreshed"], p.notes + warnings


def apply_rules(ctx, state, check_only=False):
    """After a DNS rule or kill entry changed: when guard is on, apply the new lists at once
    (they are kept unless a trial runs). Raises GuardError and changes nothing on failure.
    Returns lines to print. With check_only, only raise if the new lists would be refused."""
    a = applied(ctx.paths)
    if not a or a.get("policy") is None:
        return []
    policy = dict(a["policy"])
    policy["rules"] = [r.to_dict() for r in state.dns]
    policy["kill"] = list(state.kill)
    p, files = prepare(ctx, policy, state)
    check_files(ctx, files)
    if check_only:
        return []
    with locked(ctx.paths):
        warnings = activate(ctx, policy, files, p)
        if trial(ctx.paths) is None:
            save_kept(ctx, policy, files)
    return ["guard: applied"] + [f"note: {n}" for n in p.notes + warnings]


def pass_through_resolv(paths):
    """While guard is off and NetworkManager was told to leave resolv.conf alone (guard setup),
    hand NetworkManager's current DNS on, as it would itself."""
    if not (read_json(Where(paths).setup) or {}).get("nm"):
        return
    nm = genv.read(paths.under(NM_RESOLV))
    if nm and genv.read(paths.resolv_conf) != nm and not os.path.islink(paths.resolv_conf):
        _put_file(paths.resolv_conf, nm)


# ---------- status ----------

def kill_set_size(platform):
    n = 0
    for s in ("kill4", "kill6"):
        rc, out = platform.run(["nft", "-j", "list", "set", "inet", gplan.TABLE, s])
        if rc != 0:
            return None
        try:
            for item in json.loads(out).get("nftables", []):
                n += len((item.get("set") or {}).get("elem") or [])
        except ValueError:
            return None
    return n


def status(ctx, current_policy=None):
    a = applied(ctx.paths)
    t = trial(ctx.paths)
    k = kept(ctx.paths)
    plat = ctx.platform
    info = {
        "on": bool(a),
        "trial": None,
        "boot": boot_mode(ctx.paths),
        "kept": k is not None,
        "kill_switch": ((a or {}).get("policy") or k or current_policy or {}).get("kill_switch"),
        "dns": plat.is_active(units.DNS) if a else None,
        "doh": plat.is_active(units.DOH) if a else None,
        "kill_set": kill_set_size(plat) if a else None,
        "settings_changed": False,
    }
    if t:
        info["trial"] = {"seconds_left": max(0, t.get("until", 0) - int(time.time())),
                         "before": t.get("before"),
                         "timer": plat.timer_active(units.REVERT)}
    if a and current_policy is not None and a.get("policy") is not None:
        info["settings_changed"] = settings_digest(a["policy"]) != settings_digest(current_policy)
    return info
