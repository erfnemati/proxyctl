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
import json
import os
import secrets
import shlex
import shutil
import sys
import time

from proxyctl import geo
from proxyctl.files import lock_file, replace, unlock_file, write_atomic
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard import units
from proxyctl.guard.system import GuardError, Where, read_json
from proxyctl.store import StoreError

# ---------- where things are ----------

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
        lock_file(fd)
        yield w
    finally:
        unlock_file(fd)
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
    if paths.program:
        return list(paths.program)
    me = os.path.abspath(sys.argv[0]) if sys.argv and sys.argv[0] else ""
    if os.path.basename(me) == "proxyctl" and os.path.isfile(me) and os.access(me, os.X_OK):
        cmd = [me]
    else:
        cmd = [shutil.which("proxyctl") or "/usr/bin/proxyctl"]
    if paths.root != "/":
        cmd += ["--root", paths.root]
    return cmd


# ---------- rendering and checking ----------

def prepare(ctx, policy, state):
    """(plan, {file: text}) for a policy and the machine as it is now."""
    try:
        p = gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, state))
    except gplan.PlanError as e:
        raise GuardError(str(e)) from None
    return p, ctx.platform.guard().render(p, ctx.paths.guard)


def check_files(ctx, files):
    """Let the programs that will read the files check them; raise GuardError if one refuses.
    Nothing outside paths.guard/.check is touched."""
    w = Where(ctx.paths)
    d = os.path.join(w.dir, ".check")
    os.makedirs(d, mode=0o700, exist_ok=True)
    for name, text in files.items():
        write_atomic(os.path.join(d, name), text, 0o644)
    try:
        ctx.platform.guard().check(w, files, d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def read_last_good(ctx):
    w = Where(ctx.paths)
    out = {}
    for name in ctx.platform.guard().files:
        try:
            with open(os.path.join(w.last_good, name), encoding="utf-8") as f:
                out[name] = f.read()
        except OSError:
            return None
    return out


# ---------- on and off ----------

def activate(ctx, policy, files, plan, boot=False):
    """Load the rules, swap the DNS files, start the DNS service (or give it the changed files),
    point the system at it and mark guard as on. Returns warnings. The caller has checked the
    files."""
    w = Where(ctx.paths)
    system = ctx.platform.guard()
    os.makedirs(w.dir, mode=0o755, exist_ok=True)
    system.remember(w)
    rules, *others = system.files
    new = w.file(rules) + ".new"
    write_atomic(new, files[rules], 0o600)
    try:
        system.load_rules(new, boot)
    except Exception:
        _rm(new)
        raise
    replace(new, w.file(rules))
    changed = set()
    for name in others:
        path = w.file(name)
        if genv.read(path) != files[name]:
            write_atomic(path, files[name], _mode_of(system, name))
            changed.add(name)
    system.start_dns(w, plan, changed, boot)
    system.watch(_boot_cmd(ctx.paths), watched(ctx, policy))
    os.makedirs(os.path.dirname(w.applied), exist_ok=True)
    _write_json(w.applied, {"policy": policy, "digest": gplan.digest(policy) if policy else None,
                            "at": int(time.time())})
    warnings = []
    if not boot:
        for _ in range(int(getattr(ctx, "wait_seconds", 10) * 4) or 1):
            if system.dns_ready(w):
                break
            time.sleep(0.25)
        else:
            warnings.append(f"guard's DNS did not start ({system.dns_hint})")
    return warnings

def deactivate(ctx):
    """Guard off, whatever state the files are in. Every step runs; returns problems."""
    w = Where(ctx.paths)
    plat = ctx.platform
    system = ctx.platform.guard()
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
    step(f"could not remove the firewall rules ({system.rules_hint})", system.remove_rules)
    step("could not put the network's DNS back", lambda: system.give_back(w))
    for what, fn in system.stop_dns(w):
        step(what, fn)
    step("could not remove the on marker", lambda: _rm(w.applied))
    return problems


def save_kept(ctx, policy, files):
    """Make what is applied now the kept rules: kept.json, last-good/, boot mode on."""
    w = Where(ctx.paths)
    _write_json(w.kept, policy)
    _save_last_good(ctx, w, files)
    write_atomic(w.mode, "on\n")
    install_boot_units(ctx, policy)


def _mode_of(system, name):
    return 0o600 if name in system.private else 0o644


def _save_last_good(ctx, w, files):
    system = ctx.platform.guard()
    for name in system.files:
        write_atomic(os.path.join(w.last_good, name), files[name], _mode_of(system, name))


def _boot_cmd(paths):
    return " ".join(shlex.quote(a) for a in command(paths))


def install_boot_units(ctx, policy):
    plat, system = ctx.platform, ctx.platform.guard()
    cmd = _boot_cmd(ctx.paths)
    plat.install_unit(units.BOOT, system.boot_unit(cmd))
    if not plat.is_enabled(units.BOOT):
        plat.service("enable", units.BOOT)
    _rm(Where(ctx.paths).trial_boot)     # the boot unit is here to stay now
    system.keep_at_boot(cmd, watched(ctx, policy))


def watched(ctx, policy):
    """The files that change what the rules must say."""
    try:
        gplan.check_policy(policy)
    except gplan.PlanError:
        return []        # the last kept files run as they are; nothing would render them again
    watch = list(policy.get("external_configs") or [])
    if ctx.settings.managed:
        watch.append(ctx.paths.core_config)
    for source, _cat in gplan.geosite_needed(policy):
        watch.append(os.path.join(ctx.paths.geo, geo.file_name("geosite", source)))
    return list(dict.fromkeys(watch))


def _end_trial(ctx, w):
    ctx.platform.timer_stop(units.REVERT)
    _rm(w.trial)


def _boot_unit_for_trial(ctx, w):
    """Before a trial changes anything: the boot unit must run at the next boot, or a reboot
    during the trial leaves resolv.conf pointing at a DNS service that no longer runs. When it
    is not enabled, enable it for this trial only (marked by trial-boot). Raises GuardError."""
    plat, system = ctx.platform, ctx.platform.guard()
    if system.boot_undoes or \
            (plat.is_enabled(units.BOOT) and not os.path.exists(w.trial_boot)):
        return
    os.makedirs(w.dir, mode=0o755, exist_ok=True)
    write_atomic(w.trial_boot, "the boot unit is enabled only for a trial; at boot guard turns "
                 "off and the unit is disabled again\n")
    try:
        plat.install_unit(units.BOOT, system.boot_unit(_boot_cmd(ctx.paths)))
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
    ctx.platform.guard().create_users()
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
    if not prepared:
        ctx.platform.guard().create_users()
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
            raise GuardError("could not start the revert timer ("
                             f"{ctx.platform.guard().revert_timer}), so guard was not changed")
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
        for name in ctx.platform.guard().files:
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
    files = read_last_good(ctx)
    if files is not None:
        try:
            check_files(ctx, files)
            p = ctx.platform.guard().plan_of(files)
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
            ctx.platform.guard().while_off(w)
            return ["guard is off; nothing to refresh"], []
        policy = a.get("policy")
        if policy is None:
            return ["guard runs the last kept files as they are; nothing to refresh"], []
        p, files = prepare(ctx, policy, state)
        check_files(ctx, files)
        warnings = activate(ctx, policy, files, p)
        if trial(ctx.paths) is None and kept(ctx.paths) is not None:
            _save_last_good(ctx, w, files)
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


# ---------- status ----------

def status(ctx, current_policy=None):
    a = applied(ctx.paths)
    t = trial(ctx.paths)
    k = kept(ctx.paths)
    plat, system = ctx.platform, ctx.platform.guard()
    dns, doh = system.dns_state() if a else (None, None)
    info = {
        "on": bool(a),
        "trial": None,
        "boot": boot_mode(ctx.paths),
        "kept": k is not None,
        "kill_switch": ((a or {}).get("policy") or k or current_policy or {}).get("kill_switch"),
        "dns": dns,
        "doh": doh,
        "rules_loaded": system.rules_loaded() if a else None,
        "kill_set": system.kill_set_size() if a else None,
        "settings_changed": False,
    }
    if t:
        info["trial"] = {"seconds_left": max(0, t.get("until", 0) - int(time.time())),
                         "before": t.get("before"),
                         "timer": plat.timer_active(units.REVERT)}
    if a and current_policy is not None and a.get("policy") is not None:
        info["settings_changed"] = settings_digest(a["policy"]) != settings_digest(current_policy)
    return info
