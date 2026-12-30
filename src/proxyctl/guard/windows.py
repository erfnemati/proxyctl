"""Guard on Windows: filters in the Windows Filtering Platform, the DNS service of resolver.py, and
one name resolution rule that sends every name to it.

What makes it safe here:

- Nothing guard changes outlives a restart of Windows: the filters are not persistent and the DNS
  rule is in a registry key that Windows drops. Only the boot service, installed by `keep`, turns
  guard on again. A shutdown with Fast Startup is not a restart: filters, DNS rule and the trial's
  timer all go on after it.
- The network adapters' DNS settings, Windows Firewall and other programs' filters and rules are
  never written.
- packaging/windows/guard-off.ps1 undoes it all without proxyctl and without Python.

The DNS service is two processes: this one as LocalSystem, which has the DNS rule and closes
addresses in the firewall, and one as LocalService, which reads what comes from the network.
"""
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import select
import shlex
import socket
import sys
import threading
import time

from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard import resolver, units, wfp
from proxyctl.guard.system import GuardError, GuardSystem, Where, read_json
from proxyctl.platform import win_api as api
from proxyctl.platform import win_services as ws
from proxyctl.platform import win_wfp
from proxyctl.platform.base import PlatformError
from proxyctl.platform.windows import WindowsPlatform, WinPaths

DNS = "proxyctl-dns.service"
CORE_USER = "_proxyctl"          # what config.toml calls the core's user when nobody changed it
RECORD, WATCH, MADE = "guard-dns.json", "watch.json", "dns-key-made"
HERE = "127.0.0.1"
MACHINES = ("vethernet", "vmware", "virtualbox")
IN_USE = ("another program answers DNS on 127.0.0.1 port 53, which guard needs (look for it with: "
          "Get-NetUDPEndpoint -LocalPort 53)")
POLICY = ("this PC gets name resolution rules (NRPT) from its organization's group policy, and "
          "then Windows does not use guard's")


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def programs(entries):
    """(program files, notes) of guard.allow_programs: a file, or a folder and all in it."""
    found, notes = [], []
    for entry in entries:
        path = os.path.expandvars(entry)
        if os.path.isdir(path):
            here = [os.path.join(d, f) for d, _dirs, files in os.walk(path) for f in sorted(files)
                    if f.lower().endswith(".exe")]
        else:
            here = [path] if os.path.isfile(path) else []
        if not here:
            notes.append(f"allowed program {entry} is not there")
        found += here
    return list(dict.fromkeys(found)), notes


class WinGuard(GuardSystem):
    files = (wfp.FILE, resolver.FILE)
    private = files                  # dns.json names the proxy servers
    revert_timer = "the service proxyctl-guard-revert"
    boot_undoes = True

    @property
    def dns_hint(self):
        return "see " + os.path.join(self.platform.paths.logs, "dns.log")

    rules_hint = "restart Windows, or run guard-off.ps1 in proxyctl's program folder"

    # ----- before anything changes -----

    def user_id(self, name):
        if name == CORE_USER:
            return api.service_sid("proxyctl-core")
        return api.sid_of(name)

    def group_id(self, name):
        return api.sid_of(name)

    def machine(self, env, paths, policy):
        found = api.adapters()
        if policy["dns"]["network_servers"] == "auto":
            env.network_servers = api.network_dns(found)
        env.active_connections = [a["name"] for a in found]
        env.dns_user, env.dns_uid = "LocalService", api.LOCAL_SERVICE_SID
        env.ntp_uids = [wfp.TIME_SERVICE]
        env.ipv6_lo = False          # the system asks 127.0.0.1 only
        env.programs, notes = programs(policy.get("allow_programs") or [])
        env.notes += notes
        if any(a["name"].lower().startswith(MACHINES) for a in found):
            env.notes.append("virtual machines, WSL and containers are not held by guard on "
                             "Windows")
        if policy["wireguard"]["connections"]:
            env.notes.append("guard.wireguard does nothing on Windows; put the VPN server's "
                             "address into guard.direct_allow")

    def render(self, plan, guard_dir):
        return {wfp.FILE: wfp.render(plan), resolver.FILE: resolver.render(plan)}

    def _dns_runs(self):
        return self.platform.is_active(DNS)

    def _problem(self):
        """Why guard cannot work on this PC now, or None."""
        if api.policy_rules():
            return POLICY
        if not self._dns_runs():
            try:
                for s in resolver.bind():
                    s.close()
            except OSError:
                return IN_USE
        return None

    def check(self, w, files, directory):
        try:
            self.platform.firewall_check(os.path.join(directory, wfp.FILE))
        except PlatformError as e:
            raise GuardError(f"Windows refuses the generated filters: {e}; nothing "
                             "changed") from None
        try:
            config = resolver.Config(files[resolver.FILE])
        except (ValueError, KeyError):
            raise GuardError("the generated DNS config is broken; nothing changed") from None
        problem = self._problem()
        if problem:
            raise GuardError(problem + "; nothing changed")
        if not self._dns_runs():
            self._learn_roots(config)

    def _learn_roots(self, config):
        host, port = config.proxy
        if not self.platform.port_open(port, host):
            return
        proxy = f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"
        threads = [threading.Thread(target=self.platform.learn_roots,
                                    args=(f"https://{name}/", proxy)) for _ip, name in config.doh]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def plan_of(self, files):
        return gplan.GuardPlan(kill_switch="?")

    # ----- on -----

    def remember(self, w):
        """Nothing: guard changes no setting that was there before."""

    def load_rules(self, path, boot):
        try:
            self.platform.firewall_apply(path)
        except (PlatformError, OSError, ValueError) as e:
            raise GuardError(f"Windows did not load the filters: {e}") from None

    def start_dns(self, w, plan, changed, boot):
        plat = self.platform
        plat.install_unit(DNS, plat._text(DNS, "call", start="demand",
                                          call="proxyctl.guard.windows:serve"))
        if self._dns_runs():
            if changed:
                plat.reload(DNS)
        elif not plat.service("start", DNS):
            raise GuardError("Windows did not start guard's DNS service")

    def dns_ready(self, w):
        """It runs the config that was written last, and Windows asks it."""
        text = genv.read(w.file(resolver.FILE)) or ""
        record = read_json(os.path.join(w.paths.run, RECORD)) or {}
        return self._dns_runs() and record.get("loaded") == _digest(text) \
            and api.resolver_set() == HERE

    def watch(self, cmd, files):
        """The DNS service looks at the files; it is there whenever guard is on."""
        from proxyctl.guard.apply import _write_json
        _write_json(Where(self.platform.paths).file(WATCH), {
            "files": files, "argv": [*shlex.split(cmd), "guard", "refresh", "-q"]})

    # ----- off -----

    def remove_rules(self):
        return self.platform.firewall_remove()

    def give_back(self, w):
        """The DNS service removes the rule when it ends; what it could not do is done here."""
        stopped = self.platform.service("stop", DNS)
        rule_back(w)
        return None if stopped else "guard's DNS service does not stop (Stop-Service proxyctl-dns)"

    def stop_dns(self, w):
        def files():
            for path in (w.file(WATCH), os.path.join(w.paths.run, RECORD)):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
        return [("could not remove guard's DNS service",
                 lambda: self.platform.service("disable", DNS)),
                ("could not remove the DNS service's files", files)]

    # ----- at boot -----

    def boot_unit(self, cmd):
        return self.platform._text(units.BOOT, "once", depends=["BFE", "Dnscache"],
                                   argv=[*shlex.split(cmd), "guard", "boot"])

    def keep_at_boot(self, cmd, files):
        """The DNS service looks at the files; see watch()."""

    # ----- looking -----

    def kill_set_size(self):
        return self.platform.firewall_closed()

    def rules_loaded(self):
        return self.platform.firewall_loaded()

    def dns_state(self):
        return self.dns_ready(Where(self.platform.paths)), None

    def direct_works(self, host, port):
        """The administrator who runs this is not let out either."""
        try:
            socket.create_connection((host, port), timeout=5).close()
        except OSError:
            return False
        return True

    # ----- setup and teardown -----

    def setup(self, ctx, policy):
        from proxyctl.guard import apply
        problem = self._problem()
        apply.install_boot_units(ctx, policy)
        apply._write_json(Where(ctx.paths).setup, {"files": []})
        return ([f"warning: {problem}"] if problem else []) + [
            "boot service installed (it turns guard on at boot only after proxyctl guard keep)"]

    def teardown(self, ctx):
        from proxyctl.guard import apply
        if apply.applied(ctx.paths):
            raise GuardError("guard is on; turn it off first: proxyctl guard off")
        for unit in (units.BOOT, units.REVERT + ".service", DNS):
            self.platform.service("stop", unit)
            self.platform.service("disable", unit)
        lines = ["guard's services are removed"]
        if apply.boot_mode(ctx.paths) == "on":
            lines.insert(0, "note: guard was kept on; the boot service is gone now, so it stays "
                            "off")
        apply._rm(Where(ctx.paths).setup)
        return lines

    def upgraded(self):
        self.platform.service("stop", DNS)


def rule_back(w):
    """Remove the DNS rule, and the key above it when guard had to make it."""
    made = w.file(MADE)
    api.resolver_back(os.path.exists(made))
    with contextlib.suppress(FileNotFoundError):
        os.unlink(made)


def emergency_off():
    """The network as it was, without reading any setting: for a trial whose revert failed.
    Every step runs; returns what happened."""
    out, w = [], Where(WinPaths())

    def step(what, fn_):
        try:
            fn_()
            out.append(what)
        except Exception as e:   # noqa: BLE001 - the next step matters more
            out.append(f"FAILED: {what} ({type(e).__name__}: {e})")
    step("the filters are removed", win_wfp.remove)
    step("guard's DNS service is stopped", lambda: ws.Services().stop("proxyctl-dns"))
    step("the DNS rule is removed", lambda: rule_back(w))
    for path in (w.trial, w.applied):
        with contextlib.suppress(OSError):
            os.unlink(path)
    return out


# ---------- the DNS service ----------

class DnsJob:
    """The part with rights. `pipe` is the socket to the other part, `host` the service."""

    CHECK = 60               # how often to look whether Windows still has the rules

    def __init__(self, plat, host, pipe):
        self.plat, self.host, self.pipe = plat, host, pipe
        self.w = Where(plat.paths)
        self.loaded = None
        self.seen = self.marks = self.refresh = None
        self.checked = time.monotonic()

    def send(self, value):
        self.pipe.sendall(json.dumps(value).encode() + b"\n")

    def load(self):
        self.seen = None
        text = genv.read(self.w.file(resolver.FILE))
        if text is not None:
            self.send({"config": text, "id": _digest(text)})

    def message(self, line):
        """One line from the part without rights, which is not to be trusted."""
        m = json.loads(line)
        if "close" in m:
            found = [str(ipaddress.ip_address(a)) for a in m["close"][:500]]
            found = [a for a in found if resolver.worth_closing(a)]
            self.send({"closed": not found or self.plat.firewall_close(found), "id": m["id"]})
        elif m.get("loaded"):
            self.loaded = str(m["loaded"])[:16]
            self.take()
        else:
            self.host.log.say("proxyctl dns: the config was refused; the one before stays")

    def take(self):
        """Send every name of this PC here."""
        from proxyctl.guard.apply import _write_json
        if api.resolver_set() != HERE:
            api.resolver_take(HERE, lambda: _write_json(self.w.file(MADE), True))
        else:
            api.flush_dns()
        _write_json(os.path.join(self.plat.paths.run, RECORD), {"loaded": self.loaded})

    def network(self):
        """What the rules were made for; when it changes they must be made again."""
        found = api.adapters()
        return api.network_dns(found), [a["name"] for a in found]

    def look(self):
        """Refresh guard when the network or a watched file changed, or when the rules are
        gone."""
        if self.loaded is None or (self.refresh and self.refresh.poll() is None):
            return
        watch = read_json(self.w.file(WATCH))
        if not watch:
            return                  # guard is just being turned on, or off
        now = self.network()
        marks = watch["files"], self.host.marks(watch["files"])
        if self.seen is None:
            config = read_json(self.w.file(resolver.FILE)) or {}
            self.seen = config.get("network"), now[1]
        if self.marks is None or self.marks[0] != marks[0]:
            self.marks = marks
        gone = False
        if time.monotonic() - self.checked >= self.CHECK:
            self.checked = time.monotonic()
            gone = not self.plat.firewall_loaded() or api.resolver_set() != HERE
        if now != self.seen or marks != self.marks or gone:
            self.seen, self.marks = now, marks
            if api.resolver_set() != HERE:
                self.take()
            self.refresh = self.host.spawn(watch["argv"])


def serve(host):
    """The service proxyctl-dns; see win_services.Host. Returns its exit code."""
    plat = WindowsPlatform()
    try:
        udp, tcp = resolver.bind()
    except OSError:
        host.log.say("proxyctl dns: " + IN_USE)
        return 1
    mine, theirs = socket.socketpair()
    child = api.start_as_local_service(
        [sys.executable, "-X", "utf8", "-m", "proxyctl.guard.windows"], host.log)
    child.tell(json.dumps([base64.b64encode(s.share(child.pid)).decode()
                           for s in (udp, tcp, theirs)]).encode() + b"\n")
    theirs.close()
    job = DnsJob(plat, host, mine)
    host.report(ws.RUNNING)
    try:
        job.load()
        rest, looked = b"", 0
        while not host.stopping.is_set():
            if host.reload.is_set():
                host.reload.clear()
                job.load()
            ready, _, _ = select.select([mine], [], [], 0.3)
            if ready:
                data = mine.recv(65536)
                if not data:
                    raise OSError("the DNS service ended")
                *lines, rest = (rest + data).split(b"\n")
                for line in lines:
                    job.message(line)
            if not child.running():
                raise OSError("the DNS service ended")
            if time.monotonic() - looked >= 2:
                looked = time.monotonic()
                job.look()
        return 0
    finally:
        rule_back(job.w)            # names never depend on a service that is not there
        child.end()


def answer():
    """The part without rights: `python -m proxyctl.guard.windows`, with its sockets on stdin."""
    udp, tcp, pipe = (socket.fromshare(base64.b64decode(x)) for x in json.loads(
        sys.stdin.buffer.readline()))
    for s in (udp, tcp, pipe):
        s.setblocking(True)
    with contextlib.suppress(OSError):
        resolver.run(udp, tcp, pipe)
    os._exit(1)


if __name__ == "__main__":
    answer()

