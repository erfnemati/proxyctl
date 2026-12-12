"""`migrate plan|run|keep|rollback|finish|status`.

plan   reads the old files, writes the new config.toml, state.json and every rendered file into
       /var/lib/proxyctl/migrate/plan/ (0700) and compares them with what the old scripts
       write. It changes nothing else.
run    needs a plan that still matches the old files and has no unknown difference. It arms a
       revert timer first, then switches with a journal: every file it is about to change or
       create is noted (and copied, when it was there) in /var/lib/proxyctl/migrate/<stamp>/
       before the change. Any failure rolls everything back at once.
keep   ends the trial. Until `finish`, `rollback` still undoes everything.
finish deletes the old files, the shims and the copies in the backup (they hold keys).

The old setup keeps working at every step: the old core is stopped only right before the new
one starts on its port (and started again if the new one does not come up); the new guard
table is loaded while the old one is still there, and the old one goes only after the new DNS
runs; the old guard table lets the new core's user out from the start.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import time
from dataclasses import dataclass, field

from proxyctl import cores, guard, pipeline, settings
from proxyctl import tools as tools_mod
from proxyctl.guard import apply as gapply
from proxyctl.guard import dnsmasq, doh, units
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard import setup as gsetup
from proxyctl.migrate import compare, convert, legacy
from proxyctl.model import State
from proxyctl.tools import base as tbase
from proxyctl.tools import docker as tdocker

TIMER = "proxyctl-migrate-revert"
TRIAL = 300
ACTIVE = ("running", "trial", "kept", "failed")


class MigrateError(Exception):
    """Safe to print."""


# ---------- where ----------

def mdir(paths):
    return os.path.join(paths.lib, "migrate")


def plan_dir(paths):
    return os.path.join(mdir(paths), "plan")


def _write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def _rm(path):
    if os.path.islink(path) or os.path.isfile(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)


@contextlib.contextmanager
def locked(paths):
    os.makedirs(mdir(paths), mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(mdir(paths), "lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def uid_of(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


# ---------- plan ----------

@dataclass
class Plan:
    legacy: object
    result: object
    known: list = field(default_factory=list)
    unknown: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    digest: str = ""
    files: dict = field(default_factory=dict)       # guard files rendered
    policy: dict | None = None

    @property
    def problems(self):
        return self.result.problems

    @property
    def blocked(self):
        return bool(self.problems or self.unknown)

    def report(self):
        return {"digest": self.digest, "blocked": self.blocked, "problems": self.problems,
                "unknown": self.unknown, "known": self.known, "notes": self.notes,
                "actions": self.actions, "at": int(time.time())}


def _digest(lg, res):
    h = hashlib.sha256()
    for part in (lg.proxy_state, lg.env, lg.config, lg.guard, lg.units, lg.scripts,
                 [t.path for t in lg.tools], lg.git, lg.guard_applied, lg.guard_mode,
                 res.config, res.state.to_dict()):
        h.update(json.dumps(part, sort_keys=True, default=str).encode())
    return h.hexdigest()[:16]


def _secret_names(state):
    names = set(genv.state_server_names(state))
    return names


def _stage(ctx, lg, res, root):
    """A Paths under `root` that sees the old geo files, resolv.conf record and
    NetworkManager's connections, for rendering."""
    sp = type(ctx.paths)(root)
    os.makedirs(sp.geo, exist_ok=True)
    for name, path in lg.geo.items():
        os.symlink(path, os.path.join(sp.geo, name))
    os.makedirs(sp.guard, exist_ok=True)
    orig = lg.path(legacy.NG_RESOLV)
    text = _read(orig) if os.path.isfile(orig) else _read(ctx.paths.resolv_conf)
    _write(os.path.join(sp.guard, "resolv.conf.orig"), text or "")
    nm = ctx.paths.under("etc/NetworkManager")
    if os.path.isdir(nm):
        os.makedirs(sp.under("etc"), exist_ok=True)
        os.symlink(nm, sp.under("etc/NetworkManager"))
    return sp


def _legacy_guard_files(ctx, lg, where):
    """What the old guard script writes now: run its `render` into `where` (it changes
    nothing else); else the files it wrote last."""
    os.makedirs(where, exist_ok=True)
    orig = lg.path(legacy.NG_RESOLV)
    if os.path.isfile(orig):
        shutil.copy2(orig, os.path.join(where, "resolv.conf.orig"))
    names = ("ruleset.nft", "dnsmasq.conf", "dnsmasq-geosite.conf", "dnscrypt-proxy.toml")
    script = lg.scripts.get("netguard")
    note = None
    if script:     # an old script without `render` prints its usage and fails
        rc, _ = ctx.platform.run(["env", f"NETGUARD_LIB={where}",
                                  f"NETGUARD_RUN={os.path.join(where, 'run')}",
                                  f"NETGUARD_CONF={lg.path(legacy.NG_CONF)}", script, "render"],
                                 timeout=120)
        if rc == 0 and all(os.path.isfile(os.path.join(where, n)) for n in names):
            return {n: _read(os.path.join(where, n)) for n in names}, None
        note = "the old guard script could not render its files now; compared with the ones it " \
               "wrote last"
    lib = lg.path(legacy.NG_LIB)
    files = {n: _read(os.path.join(lib, n)) for n in names}
    if files["ruleset.nft"] is None or files["dnsmasq.conf"] is None:
        return None, "the old guard's files are not there; the guard part was not compared"
    return files, note or "compared with the files the old guard script wrote last"


def make_plan(ctx):
    """Read, convert, render, compare. Writes only under migrate/plan/."""
    lg = legacy.find(ctx.paths)
    if not lg.found:
        raise MigrateError("no earlier install found (/usr/local/etc/xray, /etc/netguard, "
                           "/usr/local/sbin)")
    res = convert.convert(lg, convert.hashes(lg))
    p = Plan(lg, res)
    p.notes += res.notes
    d = plan_dir(ctx.paths)
    with contextlib.suppress(FileNotFoundError):
        shutil.rmtree(d)
    os.makedirs(d, mode=0o700)
    os.chmod(d, 0o700)
    _write(os.path.join(d, "config.toml"), res.config_text(), 0o600)
    _write(os.path.join(d, "state.json"), json.dumps(res.state.to_dict(), indent=2,
                                                     ensure_ascii=False) + "\n", 0o600)
    _existing(ctx, p)
    if res.problems:
        p.digest = _digest(lg, res)
        _write(os.path.join(d, "report.json"), json.dumps(p.report(), indent=2) + "\n", 0o600)
        return p
    s = res.settings()
    sp = _stage(ctx, lg, res, os.path.join(d, "root"))
    core = cores.get(s.core.kind, ctx.paths)
    # the core config
    if lg.managed:
        try:
            cfg = core.render(res.state, s)
        except Exception as e:   # noqa: BLE001 - reported, the plan goes on
            res.problems.append(f"the new core config cannot be rendered: {e}")
            cfg = None
        if cfg is not None:
            _write(os.path.join(d, "core-config.json"), json.dumps(cfg, indent=2) + "\n", 0o600)
            k, u = compare.core_config(lg.config, cfg)
            p.known += k
            p.unknown += u
            if lg.xray:
                if not core.check(os.path.join(d, "core-config.json"), binary=lg.xray,
                                  assets=lg.path(legacy.ASSETS)):
                    res.problems.append("the old Xray rejects the new core config")
            else:
                res.problems.append("the old Xray binary is missing; there is no core to move")
    # guard
    if lg.guard is not None:
        policy = gplan.inputs_from(s, res.state)
        p.policy = policy
        try:
            env = genv.gather(sp, ctx.platform, policy, res.state)
            gp = gplan.build(policy, env)
            files = guard.render_files(gp, ctx.paths.guard)
            p.files = files
            for name, text in files.items():
                _write(os.path.join(d, "guard", name), text, 0o600)
            p.notes += [f"guard: {n}" for n in gp.notes]
        except gplan.PlanError as e:
            res.problems.append(f"guard: {e}")
            files = None
        old, note = _legacy_guard_files(ctx, lg, os.path.join(d, "legacy-guard"))
        if note:
            p.notes.append(note)
        if old and files:
            uid_map = {}
            if lg.managed:
                a, b = uid_of(lg.core_user), uid_of(s.core.user)
                if b is None:
                    res.problems.append(f"the user {s.core.user} does not exist (the package "
                                        "creates it)")
                elif a is not None:
                    uid_map[str(a)] = str(b)
            k, u = compare.ruleset(old["ruleset.nft"], files[guard.NFT_FILE], legacy.NG_TABLE,
                                   legacy.NG_LOG_PREFIX, gplan.TABLE, "proxyctl-block: ",
                                   uid_map, s.guard.direct_allow)
            p.known += k
            p.unknown += u
            active = set(env.active_connections)
            down = [m.split(":", 1)[1] for rule in res.state.dns for m in rule.match
                    for rv in s.dns.resolver
                    if rule.via == rv.name and rv.when_connection
                    and not active & set(rv.when_connection)]
            k, u = compare.dnsmasq((old["dnsmasq.conf"], old["dnsmasq-geosite.conf"]),
                                   (files[dnsmasq.MAIN], files[dnsmasq.LISTS]),
                                   legacy.NG_TABLE, gplan.TABLE, _secret_names(res.state),
                                   down, gp.network)
            p.known += k
            p.unknown += u
            k, u = compare.dnscrypt(old["dnscrypt-proxy.toml"], files[doh.FILE])
            p.known += k
            p.unknown += u
    _actions(ctx, p)
    p.digest = _digest(lg, res)
    _write(os.path.join(d, "report.json"), json.dumps(p.report(), indent=2) + "\n", 0o600)
    return p


def _existing(ctx, p):
    """What is already there on the new side."""
    st = ctx.store
    if os.path.exists(ctx.paths.state):
        try:
            cur = st.load()
        except Exception:   # noqa: BLE001
            p.result.problems.append("state.json is there and cannot be read")
            return
        if cur.connections:
            p.result.problems.append("proxyctl already has connections; migrate only fills an "
                                     "empty proxyctl")
    if os.path.exists(ctx.paths.config) and _read(ctx.paths.config) != p.result.config_text():
        p.notes.append("config.toml is there and differs; run replaces it (the backup keeps "
                       "yours, and rollback puts it back)")
    if gapply.applied(ctx.paths):
        p.result.problems.append("proxyctl's guard is on; turn it off first")
    if os.path.exists(ctx.core.binary()) and p.legacy.managed:
        p.notes.append("a core is already installed; run puts the old one next to it")


def _actions(ctx, p):
    lg, a = p.legacy, p.actions
    if lg.managed:
        a.append(f"core: stop {legacy.CORE_UNIT}, start proxyctl-core on port {lg.port} "
                 f"with {len(p.result.state.connections)} connections and the old Xray binary")
    else:
        a.append("external mode: another app runs the proxy; only guard and tools move")
    if lg.guard is not None:
        if lg.guard_applied:
            a.append("guard: load table inet proxyctl next to inet netguard, swap the DNS "
                     "services, then delete inet netguard"
                     + (" (kept on, also after reboots)" if lg.guard_mode == "on" else ""))
        elif lg.guard_mode == "on":
            a.append("guard: off now, as before; the kept rules turn it on at the next boot")
        else:
            a.append("guard: off, as before")
    if lg.hooks:
        a.append("guard hooks: the old NetworkManager/DHCP hooks are swapped for proxyctl's")
    for t in sorted({t.tool for t in lg.tools} | ({"git"} if lg.git else set())):
        a.append(f"tools: {t} gets proxyctl's file instead of the old one")
    for t in lg.tools:
        if t.tool == "docker":
            same = t.env == _docker_env(ctx, p)
            a.append("tools: docker " + ("keeps running (same settings)" if same else
                                         "restarts (the no-proxy list differs)"))
    if lg.scripts:
        a.append("scripts: " + ", ".join(sorted(lg.scripts)) + " become *.legacy; netguard, "
                 "use-proxy and check-proxy are shims until migrate finish")
    if lg.units:
        a.append("units: " + ", ".join(lg.units) + " are stopped and disabled (files kept)")


def _docker_env(ctx, p):
    s = p.result.settings()
    url = tbase.proxy_url(s)
    return {"HTTP_PROXY": url, "HTTPS_PROXY": url, "NO_PROXY": tbase.no_proxy(s)}


# ---------- the run record and its journal ----------

class Run:
    def __init__(self, paths, stamp, data=None):
        self.paths = paths
        self.stamp = stamp
        self.dir = os.path.join(mdir(paths), stamp)
        self.data = data or {"stamp": stamp, "phase": "running", "started": int(time.time()),
                             "journal": [], "units": {}, "legacy_guard": {}, "notes": []}

    @property
    def phase(self):
        return self.data["phase"]

    def save(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        _write(os.path.join(self.dir, "run.json"), json.dumps(self.data, indent=2) + "\n",
               0o600)
        _write(os.path.join(mdir(self.paths), "current"), self.stamp + "\n", 0o600)

    @classmethod
    def current(cls, paths):
        stamp = (_read(os.path.join(mdir(paths), "current")) or "").strip()
        if not stamp:
            return None
        text = _read(os.path.join(mdir(paths), stamp, "run.json"))
        if text is None:
            return None
        return cls(paths, stamp, json.loads(text))

    # ----- journal -----

    def note(self, path):
        """Before changing or creating `path`: remember it, and copy it when it is there."""
        path = os.path.abspath(path)
        if any(e["path"] == path for e in self.data["journal"]):
            return
        e = {"path": path}
        if os.path.islink(path):
            e["link"] = os.readlink(path)
        elif os.path.isdir(path):
            e["dir"] = True
        elif os.path.exists(path):
            files = os.path.join(self.dir, "files")
            os.makedirs(files, mode=0o700, exist_ok=True)
            e["copy"] = str(len(self.data["journal"]))
            dest = os.path.join(files, e["copy"])
            shutil.copy2(path, dest)
            st = os.stat(path)
            e["owner"] = [st.st_uid, st.st_gid]
        else:
            e["created"] = True
        self.data["journal"].append(e)
        self.save()

    def move_away(self, path):
        """Note a file, then remove it (it comes back with rollback)."""
        self.note(path)
        _rm(path)

    def restore(self):
        """Every noted path back as it was, newest first. Returns problems."""
        problems = []
        for e in reversed(self.data["journal"]):
            path = e["path"]
            try:
                if e.get("created"):
                    if os.path.lexists(path):
                        _rm(path)
                elif "link" in e:
                    if os.path.lexists(path):
                        _rm(path)
                    os.symlink(e["link"], path)
                elif "copy" in e:
                    src = os.path.join(self.dir, "files", e["copy"])
                    if os.path.lexists(path) and not os.path.isfile(path):
                        _rm(path)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    tmp = path + ".proxyctl-restore"
                    shutil.copy2(src, tmp)
                    with contextlib.suppress(OSError):
                        os.chown(tmp, *e["owner"])
                    try:
                        os.replace(tmp, path)
                    except OSError:
                        # a bind mount (resolv.conf in a container) cannot be renamed over
                        os.unlink(tmp)
                        with open(src, "rb") as fi, open(path, "wb") as fo:
                            fo.write(fi.read())
            except OSError as err:
                problems.append(f"could not put {path} back ({err.strerror})")
        return problems


# ---------- run ----------

def _new_context(ctx, s):
    c = pipeline.Context(ctx.paths, s, ctx.platform, cores.get(s.core.kind, ctx.paths),
                         ctx.store, say=ctx.say)
    c.wait_seconds, c.settle_seconds = ctx.wait_seconds, ctx.settle_seconds
    return c


def _unit_path(paths, name):
    return os.path.join(paths.units, name)


NEW_UNITS = ("proxyctl-core.service", units.DNS, units.DOH, units.BOOT, units.REFRESH,
             units.REFRESH_PATH)


def start(ctx, trial=TRIAL):
    """`migrate run`. Returns lines; raises MigrateError after rolling back on failure."""
    if not 60 <= int(trial) <= 3600:
        raise MigrateError("the trial lasts 60 to 3600 seconds")
    with locked(ctx.paths):
        cur = Run.current(ctx.paths)
        if cur and cur.phase in ACTIVE:
            raise MigrateError(f"a migration ({cur.stamp}) is {cur.phase}; keep, finish or "
                               "roll it back first")
        stored = _read(os.path.join(plan_dir(ctx.paths), "report.json"))
        if stored is None:
            raise MigrateError("run proxyctl migrate plan first, and read what it says")
        p = make_plan(ctx)
        if p.digest != json.loads(stored).get("digest"):
            raise MigrateError("something changed since migrate plan; read the new plan "
                               "(it is written now) and run again")
        if p.blocked:
            raise MigrateError("the plan has problems or unknown differences; see proxyctl "
                               "migrate plan")
        stamp = time.strftime("%Y%m%d-%H%M%S")
        r = Run(ctx.paths, stamp)
        r.data["trial_seconds"] = int(trial)
        r.save()
        argv = gapply.command(ctx.paths) + ["migrate", "rollback", "--timer", stamp]
        if not ctx.platform.timer_start(TIMER, int(trial), argv):
            r.data["phase"] = "rolled-back"
            r.save()
            raise MigrateError("the revert timer could not be armed; nothing changed")
        step = "starting"
        try:
            lines = []
            for step, fn in (("recording the old units", _record_units),
                             ("moving the old proxyctl script aside", _old_proxyctl),
                             ("writing config.toml", _write_config),
                             ("moving the core", _move_core),
                             ("moving guard", _move_guard),
                             ("moving the tools", _move_tools),
                             ("disabling the old units", _disable_units),
                             ("replacing the old scripts", _scripts)):
                lines += fn(ctx, r, p) or []
            r.data["phase"] = "trial"
            r.save()
        except Exception as e:   # noqa: BLE001 - every failure rolls back
            why = str(e) if isinstance(e, (MigrateError, pipeline.ApplyError, gapply.GuardError,
                                           tbase.ToolError)) else type(e).__name__
            back = _rollback(ctx, r)
            if not back:
                shutil.rmtree(os.path.join(r.dir, "files"), ignore_errors=True)
            r.data["phase"] = "failed" if back else "rolled-back"
            r.data["error"] = f"{step}: {why}"
            r.save()
            ctx.platform.timer_stop(TIMER)
            msg = f"{step} failed ({why}); everything was put back as it was"
            if back:
                msg = (f"{step} failed ({why}); rolling back had problems: " + "; ".join(back)
                       + ". The backup is in " + r.dir)
            raise MigrateError(msg) from None
    return lines + [f"migrated; this is a trial: run proxyctl migrate keep within {trial} s, "
                    "or everything goes back to the old setup by itself",
                    f"backup and journal: {r.dir}"]


def _record_units(ctx, r, p):
    plat = ctx.platform
    for u in p.legacy.units:
        r.data["units"][u] = {"enabled": bool(plat.is_enabled(u)),
                              "active": bool(plat.is_active(u))}
    r.data["legacy_guard"] = {"applied": p.legacy.guard_applied, "mode": p.legacy.guard_mode}
    r.save()


def _old_proxyctl(ctx, r, p):
    """The old proxyctl would come first in root's PATH; it goes aside first of all."""
    path = p.legacy.scripts.get("proxyctl")
    if path:
        r.note(path + ".legacy")
        r.note(path)
        os.rename(path, path + ".legacy")


def _write_config(ctx, r, p):
    r.note(ctx.paths.config)
    os.makedirs(ctx.paths.etc, exist_ok=True)
    _write(ctx.paths.config, p.result.config_text(), 0o600)
    for path in (ctx.paths.state, os.path.join(ctx.paths.lib, "tools.json"), ctx.paths.names,
                 gapply.Where(ctx.paths).applied, gapply.Where(ctx.paths).trial):
        r.note(path)
    w = gapply.Where(ctx.paths)
    _note_dir(r, ctx.paths.core_dir, ["config.json", "config.json.prev"])
    _note_dir(r, ctx.paths.geo, ["geoip.dat", "geosite.dat"])
    _note_dir(r, w.dir, list(gapply.FILES) + ["kept.json", "mode", "last-good",
                                             "resolv.conf.orig", "resolv.conf.link",
                                             "setup.json", ".check"])
    home = ctx.core.home
    if os.path.isdir(home):
        version = ctx.core.version(p.legacy.xray) if p.legacy.xray else None
        if version:
            r.note(ctx.core.version_dir(version))
        r.note(ctx.core.link("current"))
        r.note(ctx.core.link("previous"))
    elif os.path.isdir(os.path.dirname(home)):
        r.note(home)
    else:
        r.note(os.path.dirname(home))
    for name in NEW_UNITS:
        r.note(_unit_path(ctx.paths, name))


def _note_dir(r, path, names):
    """Note a directory that may be there already: then only the files named in it."""
    if os.path.isdir(path):
        for n in names:
            r.note(os.path.join(path, n))
    else:
        r.note(path)


def _move_core(ctx, r, p):
    lg, s = p.legacy, p.result.settings()
    c = _new_context(ctx, s)
    state = p.result.state.copy()
    if not lg.managed:
        pipeline.apply(c, state)
        return ["state saved (external mode)"]
    plat = ctx.platform
    plat.ensure_system_user(s.core.user)
    version = c.core.version(lg.xray)
    if not version:
        raise MigrateError("the old Xray binary does not run")
    dest = c.core.version_dir(version)
    os.makedirs(dest, mode=0o755, exist_ok=True)
    shutil.copy2(lg.xray, os.path.join(dest, c.core.binary_name))
    os.chmod(os.path.join(dest, c.core.binary_name), 0o755)
    c.core.point("current", version)
    os.makedirs(c.paths.geo, mode=0o755, exist_ok=True)
    for name, path in lg.geo.items():
        shutil.copy2(path, os.path.join(c.paths.geo, name))
        os.chmod(os.path.join(c.paths.geo, name), 0o644)
    if lg.guard_applied:
        uid = uid_of(s.core.user)
        rc, _ = plat.run(["nft", "insert", "rule", "inet", legacy.NG_TABLE, "output",
                          "meta", "skuid", str(uid), "accept"])
        if rc != 0:
            raise MigrateError("the old guard table did not take the new core's user")
    plat.service("stop", legacy.CORE_UNIT)
    verdict = pipeline.apply(c, state, force_restart=True)
    return [f"core: {legacy.CORE_UNIT} stopped; proxyctl-core with xray {version}: {verdict}"]


def _move_guard(ctx, r, p):
    lg = p.legacy
    if lg.guard is None:
        return []
    s = p.result.settings()
    c = _new_context(ctx, s)
    state = c.store.load()
    plat = ctx.platform
    w = gapply.Where(ctx.paths)
    lines = []
    policy = gplan.inputs_from(s, state)
    if lg.guard_applied:
        # The network's own resolv.conf, as the old guard recorded it: what proxyctl reads the
        # network's DNS from, and what `guard off` puts back.
        r.note(ctx.paths.resolv_conf)
        os.makedirs(w.dir, mode=0o755, exist_ok=True)
        orig = lg.path(legacy.NG_RESOLV)
        if os.path.isfile(orig) and not os.path.exists(w.resolv_orig):
            shutil.copy2(orig, w.resolv_orig)
    if lg.guard_applied or lg.guard_mode == "on":
        prepared, files = gapply.prepare(c, policy, state)
        gapply.check_files(c, files)
    if lg.guard_applied:
        for u in ("netguard-refresh.path", "netguard-dns.service", "netguard-doh.service"):
            plat.service("stop", u)
        warnings = gapply.activate(c, policy, files, prepared)
        if lg.guard_mode == "on":
            gapply.save_kept(c, policy, files)
        # The addresses the old DNS has handed out for kill names stay closed: programs may
        # still have them cached.
        copy_kill_sets(plat, read_kill_sets(plat, legacy.NG_TABLE), gplan.TABLE)
        if not plat.firewall_remove(legacy.NG_TABLE):
            raise MigrateError("the old guard table could not be removed")
        lines.append("guard: on with proxyctl's rules" + (" (kept)" if lg.guard_mode == "on"
                                                         else ""))
        lines += [f"guard: note: {x}" for x in warnings]
    elif lg.guard_mode == "on":
        gapply.save_kept(c, policy, files)
        lines.append("guard: off now; on at the next boot, as before")
    if lg.hooks:
        for h in lg.hooks:
            r.move_away(h)
        for rel in (gsetup.NM_CONF, gsetup.NM_DISPATCHER, gsetup.DHCLIENT_HOOK,
                    gsetup.DHCPCD_CONF):
            r.note(ctx.paths.under(rel))
        r.note(w.setup)
        lines += [f"guard: {x}" for x in gsetup.setup(c, policy)]
    return lines


def _move_tools(ctx, r, p):
    lg = p.legacy
    s = p.result.settings()
    c = _new_context(ctx, s)
    lines = []
    r.note(tbase.record_path(ctx.paths))
    wanted = []
    for t in lg.tools:
        if t.tool not in wanted:
            wanted.append(t.tool)
    if lg.git:
        wanted.append("git")
    new_files = {"apt": ["etc/apt/apt.conf.d/95proxyctl"],
                 "shell": ["etc/environment", "etc/profile.d/proxyctl.sh",
                           "etc/sudoers.d/proxyctl"],
                 "ssh": ["etc/ssh/ssh_config.d/proxyctl.conf"],
                 "git": ["etc/gitconfig"]}
    for name in wanted:
        tool = tools_mod.get(c, name)
        for rel in new_files.get(name, []):
            r.note(ctx.paths.under(rel))
        if name == "docker":
            r.note(tool.dropin)
        for t in [t for t in lg.tools if t.tool == name]:
            if t.kind == "block":
                r.note(t.path)
                text = _read(t.path) or ""
                kept, skip = [], False
                for line in text.splitlines():
                    if line == f"# BEGIN {t.mark}":
                        skip = True
                    elif skip and line == f"# END {t.mark}":
                        skip = False
                    elif not skip:
                        kept.append(line)
                _write(t.path, "\n".join(kept) + ("\n" if kept else ""), 0o644)
            else:
                r.move_away(t.path)
        if name == "docker":
            old = next(t.env for t in lg.tools if t.tool == "docker")
            tool.keep_running = old == _docker_env(ctx, p)
            r.data["docker_restarted"] = not tool.keep_running
        if not tool.installed():
            lines.append(f"tools: {name}: the old file is gone and {tool.missing()}")
            continue
        tool.on()
        lines.append(f"tools: {name} on")
    r.save()
    return lines


def _disable_units(ctx, r, p):
    plat = ctx.platform
    for u in p.legacy.units:
        plat.service("stop", u)
        plat.service("disable", u)
    return ["units: " + ", ".join(p.legacy.units) + " stopped and disabled"] \
        if p.legacy.units else []


SHIMS = {
    "netguard": """#!/bin/sh
# proxyctl migrate: netguard is now "proxyctl guard".
# This shim goes with: proxyctl migrate finish
echo "netguard is now: proxyctl guard" >&2
case ${1:-status} in
  on|off|disable|keep|status|check|refresh|boot) exec @PROXYCTL@ guard "${1:-status}" ;;
  try) exec @PROXYCTL@ guard try ${2:+"$2"} ;;
  *) exec @PROXYCTL@ guard --help ;;
esac
""",
    "use-proxy": """#!/bin/sh
# proxyctl migrate: use-proxy is now "proxyctl tools".
# This shim goes with: proxyctl migrate finish
echo "use-proxy is now: proxyctl tools" >&2
mode=on
case ${1:-} in on|off|status) mode=$1; shift ;; esac
set -- $(echo "$*" | sed 's/\\bclaude\\b/claude-code/g')
exec @PROXYCTL@ tools "$mode" "$@"
""",
    "check-proxy": """#!/bin/sh
# proxyctl migrate: check-proxy is now "proxyctl doctor".
# This shim goes with: proxyctl migrate finish
echo "check-proxy is now: proxyctl doctor" >&2
exec @PROXYCTL@ doctor
""",
}


def _scripts(ctx, r, p):
    prog = " ".join(gapply.command(ctx.paths))
    done = []
    for name, path in sorted(p.legacy.scripts.items()):
        if name == "proxyctl":
            continue
        r.note(path + ".legacy")
        r.note(path)
        os.rename(path, path + ".legacy")
        _write(path, SHIMS[name].replace("@PROXYCTL@", prog), 0o755)
        done.append(name)
    r.data["shims"] = [p.legacy.scripts[n] for n in done]
    r.save()
    return ["scripts: " + ", ".join(done) + " are shims now (the old ones: *.legacy)"] \
        if done else []


# ---------- the kill sets ----------

def read_kill_sets(plat, table):
    """{set: "a, b, c"} of a guard table's kill4/kill6 (the addresses handed out for kill
    names), for carrying them over to the other table."""
    out = {}
    for name in ("kill4", "kill6"):
        rc, text = plat.run(["nft", "list", "set", "inet", table, name])
        m = re.search(r"elements = \{([^}]*)\}", text or "", re.S) if rc == 0 else None
        if m:
            items = [x.strip() for x in m.group(1).replace("\n", " ").split(",") if x.strip()]
            if items:
                out[name] = ", ".join(items)
    return out


def copy_kill_sets(plat, sets, table):
    for name, items in sets.items():
        plat.run(["nft", "add", "element", "inet", table, name, "{ " + items + " }"])


# ---------- rollback, keep, finish ----------

def _rollback(ctx, r):
    """Undo a run, whatever state it is in. Returns problems."""
    plat = ctx.platform
    problems = []

    def step(what, fn):
        try:
            fn()
        except Exception as e:   # noqa: BLE001 - rollback goes on whatever fails
            problems.append(f"{what} ({type(e).__name__})")

    kill = {}
    step("reading proxyctl's kill sets",
         lambda: kill.update(read_kill_sets(plat, gplan.TABLE)))
    for u in NEW_UNITS:
        step(f"stopping {u}", lambda u=u: plat.service("stop", u))
        step(f"disabling {u}", lambda u=u: plat.service("disable", u))
    step("removing proxyctl's table", lambda: plat.firewall_remove(gplan.TABLE))
    problems += r.restore()
    step("reloading systemd", plat.daemon_reload)
    units_ = r.data.get("units", {})
    for u, st in units_.items():
        if st.get("enabled"):
            step(f"enabling {u}", lambda u=u: plat.service("enable", u))
    if units_.get(legacy.CORE_UNIT, {}).get("active"):
        plat.service("reset-failed", legacy.CORE_UNIT)
        if not plat.service("start", legacy.CORE_UNIT):
            problems.append(f"{legacy.CORE_UNIT} did not start")
    lgd = r.data.get("legacy_guard", {})
    script = ctx.paths.under(legacy.SCRIPTS["netguard"])
    if lgd.get("applied"):
        rc, _ = plat.run([script, "refresh"], timeout=120)
        if rc != 0:
            problems.append("the old guard did not come back (netguard refresh)")
        else:
            step("copying the kill sets back", lambda: copy_kill_sets(plat, kill,
                                                                      legacy.NG_TABLE))
    if units_.get("netguard-refresh.path", {}).get("active"):
        step("starting netguard-refresh.path",
             lambda: plat.service("start", "netguard-refresh.path"))
    if any(e["path"].endswith(("90-netguard.conf", "90-proxyctl.conf"))
           for e in r.data["journal"]):
        step("reloading NetworkManager", lambda: plat.run(["nmcli", "general", "reload"]))
    if r.data.get("docker_restarted") and plat.is_active(tdocker.DAEMON):
        step("restarting docker", lambda: plat.service("restart", tdocker.DAEMON))
    return problems


def rollback(ctx, token=None):
    with locked(ctx.paths):
        r = Run.current(ctx.paths)
        if r is None:
            raise MigrateError("no migration to roll back")
        if token is not None and (token != r.stamp or r.phase not in ("running", "trial")):
            return [f"the revert timer of {token} has nothing to do"]
        if r.phase not in ACTIVE:
            raise MigrateError(f"the last migration ({r.stamp}) is {r.phase}; nothing to roll "
                               "back")
        ctx.platform.timer_stop(TIMER)
        problems = _rollback(ctx, r)
        if not problems:     # everything is back; the copies are not needed any more
            shutil.rmtree(os.path.join(r.dir, "files"), ignore_errors=True)
        r.data["phase"] = "failed" if problems else "rolled-back"
        r.data["rolled_back"] = {"at": int(time.time()), "by": "timer" if token else "hand",
                                 "problems": problems}
        r.save()
    if problems:
        raise MigrateError("rolled back with problems: " + "; ".join(problems)
                           + f". The backup is in {r.dir}")
    return ["rolled back: the old setup runs as before"
            + (" (the trial ran out)" if token else "")]


def keep(ctx):
    with locked(ctx.paths):
        r = Run.current(ctx.paths)
        if r is None or r.phase != "trial":
            raise MigrateError("no migration trial is running")
        ctx.platform.timer_stop(TIMER)
        r.data["phase"] = "kept"
        r.data["kept"] = int(time.time())
        r.save()
    return ["kept. The old files stay until proxyctl migrate finish (proxyctl migrate "
            "rollback still goes back until then)"]


def finish(ctx):
    """Delete the old setup's files and the backup's copies; keep the journal."""
    with locked(ctx.paths):
        r = Run.current(ctx.paths)
        if r is None or r.phase != "kept":
            raise MigrateError("finish comes after migrate keep")
        u = ctx.paths.under
        gone = []
        for path in r.data.get("shims", []):
            for x in (path, path + ".legacy"):
                if os.path.lexists(x):
                    _rm(x)
                    gone.append(x)
        for rel in list(legacy.SCRIPTS.values()):
            x = u(rel) + ".legacy"
            if os.path.lexists(x):
                _rm(x)
                gone.append(x)
        for rel in (legacy.ETC, legacy.XRAY, legacy.ASSETS, "etc/netguard", legacy.NG_LIB,
                    legacy.NG_RUN):
            if os.path.lexists(u(rel)):
                _rm(u(rel))
                gone.append(u(rel))
        for unit in legacy.UNITS:
            x = os.path.join(ctx.paths.units, unit)
            if os.path.lexists(x):
                _rm(x)
                gone.append(x)
        ctx.platform.daemon_reload()
        for d in os.listdir(mdir(ctx.paths)):     # this run's copies and older runs' ones
            with contextlib.suppress(FileNotFoundError, NotADirectoryError):
                shutil.rmtree(os.path.join(mdir(ctx.paths), d, "files"))
        with contextlib.suppress(FileNotFoundError):
            shutil.rmtree(plan_dir(ctx.paths))
        r.data["phase"] = "finished"
        r.data["finished"] = {"at": int(time.time()), "removed": gone}
        r.save()
    return [f"removed {len(gone)} old files and directories, and the backup's copies",
            f"left: the user {legacy.CORE_USER} (userdel {legacy.CORE_USER} if nothing else "
            "uses it) and the journal in " + r.dir]


def status(ctx):
    r = Run.current(ctx.paths)
    if r is None:
        planned = _read(os.path.join(plan_dir(ctx.paths), "report.json"))
        return {"phase": "planned" if planned else "none"}
    out = {"phase": r.phase, "stamp": r.stamp, "dir": r.dir,
           "changed": len(r.data.get("journal", []))}
    if r.phase == "trial":
        left = r.data["started"] + r.data.get("trial_seconds", TRIAL) - int(time.time())
        out["seconds_left"] = max(0, left)
        out["timer"] = bool(ctx.platform.timer_active(TIMER))
    if r.data.get("error"):
        out["error"] = r.data["error"]
    return out


def staged_state(paths):
    text = _read(os.path.join(plan_dir(paths), "state.json"))
    return State.from_dict(json.loads(text)) if text else None


def staged_settings(paths):
    text = _read(os.path.join(plan_dir(paths), "config.toml"))
    return settings.loads(text) if text else None
