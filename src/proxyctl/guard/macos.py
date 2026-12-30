"""Guard on macOS: pf rules in an anchor of their own, the DNS service of resolver.py as a launchd
job, and the system's DNS setting in the dynamic store.

What makes it safe here:

- Nothing guard changes outlives a restart of the Mac: pf's rules, the DNS setting and the jobs
  are all in memory. Only the boot job, installed by `keep`, turns guard on again.
- The DNS setting belongs to the DNS job. When that ends, killed or not, macOS takes the setting
  back (macos_dns.py), so names never depend on a service that is not there.
- The main pf rules, /etc/pf.conf, the preferences and other programs' anchors are never written.

The DNS job is two processes: this one with root, which holds the DNS setting and closes
addresses in pf, and one without rights, which reads what comes from the network.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
import plistlib
import select
import shlex
import signal
import socket
import sys
import time

from proxyctl.guard import env as genv
from proxyctl.guard import pf, resolver, units
from proxyctl.guard import plan as gplan
from proxyctl.guard.system import GuardError, GuardSystem, Where, read_json
from proxyctl.platform import macos_dns, macos_prefs
from proxyctl.platform.base import PlatformError

DNS_USER = "_proxyctl_dns"
NTP_USER = "_timed"
DNS_JOB = "proxyctl.dns"
REFRESH_JOB = "proxyctl.guard-refresh"
RECORD = "guard-dns.json"
BOOT_WAIT = 30           # seconds for macOS to load its own pf rules at boot
NOT_REACHED = ('pf\'s main rules have no line anchor "com.apple/*", so guard\'s rules would do '
               "nothing. macOS has it in /etc/pf.conf; if that file is unchanged, load it with: "
               "sudo pfctl -f /etc/pf.conf")


def record_path(paths):
    return os.path.join(paths.run, RECORD)


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class MacGuard(GuardSystem):
    files = (pf.FILE, resolver.FILE)
    private = files                  # dns.json names the proxy servers
    revert_timer = "launchd"
    boot_undoes = True
    dns_hint = "see /var/log/proxyctl/dns.log"
    rules_hint = f"pfctl -a {pf.ANCHOR} -F rules"

    # ----- before anything changes -----

    def create_users(self):
        try:
            self.platform.ensure_system_user(DNS_USER)
        except PlatformError as e:
            raise GuardError(f"{e}; guard was not changed") from None

    def machine(self, env, paths, policy):
        plat = self.platform
        if policy["dns"]["network_servers"] == "auto":
            env.network_servers = plat.network_dns()
        env.active_connections = plat.vpn_connections()
        env.dns_user, env.dns_uid = DNS_USER, genv.uid_of(DNS_USER)
        uid = genv.uid_of(NTP_USER)
        env.ntp_uids = [uid] if uid is not None else []
        env.ipv6_lo = False          # the system asks 127.0.0.1 only
        if not policy["block_forward"] or policy.get("forward_allow_from"):
            env.notes.append("guard.block_forward and guard.forward_allow_from do nothing on "
                             "macOS: traffic this Mac forwards is always held")
        if policy["wireguard"]["connections"]:
            env.notes.append("guard.wireguard does nothing on macOS; put the VPN server's address "
                             "into guard.direct_allow")

    def render(self, plan, guard_dir):
        return {pf.FILE: pf.render(plan), resolver.FILE: resolver.render(plan)}

    def check(self, w, files, directory):
        plat = self.platform
        if not plat.firewall_check(os.path.join(directory, pf.FILE)):
            raise GuardError("pf refuses the generated rules; nothing changed")
        try:
            resolver.Config(files[resolver.FILE])
        except (ValueError, KeyError):
            raise GuardError("the generated DNS config is broken; nothing changed") from None
        if not plat.job_running(DNS_JOB) and not plat.dns_port_free():
            raise GuardError("another program answers DNS on 127.0.0.1 port 53, which guard needs "
                             "(look for it with: sudo lsof -nP -i :53); nothing changed")

    def plan_of(self, files):
        return gplan.GuardPlan(kill_switch="?")

    # ----- on -----

    def remember(self, w):
        """Nothing: the DNS job records what it replaces, and `-E` counts who wants pf on."""

    def load_rules(self, path, boot):
        plat = self.platform
        end = time.monotonic() + (BOOT_WAIT if boot else 0)
        while not plat.firewall_reached():
            if time.monotonic() >= end:
                raise GuardError(NOT_REACHED)
            time.sleep(1)
        if not plat.firewall_apply(path):
            raise GuardError("pf did not load the rules")

    def start_dns(self, w, plan, changed, boot):
        plat = self.platform
        log = os.path.join(plat.paths.logs, "dns.log")
        text = plistlib.dumps({
            "Label": DNS_JOB,
            "ProgramArguments": [*_command(plat.paths), "guard", "serve-dns"],
            "RunAtLoad": True, "KeepAlive": True, "ThrottleInterval": 2, "ExitTimeOut": 5,
            "ProcessType": "Interactive",
            "SoftResourceLimits": {"NumberOfFiles": 4096},
            "StandardOutPath": log, "StandardErrorPath": log,
        }).decode()
        started = plat.start_job(DNS_JOB, text, w.dir)
        if started is False:
            raise GuardError("launchd did not start guard's DNS")
        if started is None and changed:
            plat.tell_job(DNS_JOB, "SIGHUP")

    def dns_ready(self, w):
        """It runs the config that was written last, and the system asks it."""
        text = genv.read(w.file(resolver.FILE)) or ""
        record = read_json(record_path(w.paths)) or {}
        return self.platform.job_running(DNS_JOB) and record.get("loaded") == _digest(text)

    def watch(self, cmd, files):
        plat = self.platform
        log = os.path.join(plat.paths.logs, "guard.log")
        plat.start_job(REFRESH_JOB, plistlib.dumps({
            "Label": REFRESH_JOB,
            "ProgramArguments": [*shlex.split(cmd), "guard", "refresh", "-q"],
            "EnvironmentVariables": {"PROXYCTL_JOB": REFRESH_JOB},
            "WatchPaths": files, "ThrottleInterval": 1,
            "StandardOutPath": log, "StandardErrorPath": log,
        }).decode(), Where(plat.paths).dir)

    # ----- off -----

    def remove_rules(self):
        return self.platform.firewall_remove()

    def give_back(self, w):
        """The DNS job puts the setting back when it ends, so end it first; what it could not do
        is done here."""
        stopped = self.platform.stop_job(DNS_JOB)
        problem = self.platform.dns_back(record_path(w.paths))
        return problem or (None if stopped else "guard's DNS job does not stop "
                           f"(sudo launchctl bootout system/{DNS_JOB})")

    def stop_dns(self, w):
        def files():
            for name in (DNS_JOB, REFRESH_JOB):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(w.file(name + ".plist"))
        return [("could not stop guard's refresh job",
                 lambda: self.platform.stop_job(REFRESH_JOB)),
                ("could not remove the jobs' files", files)]

    # ----- at boot -----

    def boot_unit(self, cmd):
        log = os.path.join(self.platform.paths.logs, "guard.log")
        return plistlib.dumps({
            "Label": "proxyctl.guard", "ProgramArguments": [*shlex.split(cmd), "guard", "boot"],
            "EnvironmentVariables": {"PROXYCTL_JOB": "proxyctl.guard"},
            "RunAtLoad": True, "ProcessType": "Interactive",
            "StandardOutPath": log, "StandardErrorPath": log,
        }).decode()

    def keep_at_boot(self, cmd, files):
        """The refresh job is there whenever guard is on; see watch()."""

    # ----- looking -----

    def kill_set_size(self):
        return self.platform.firewall_closed()

    def rules_loaded(self):
        return self.platform.firewall_loaded()

    def dns_state(self):
        return self.dns_ready(Where(self.platform.paths)), None

    def direct_works(self, host, port):
        rc, _ = self.platform.run(["sudo", "-n", "-u", "nobody", "/usr/bin/nc", "-z", "-G", "5",
                                   "-w", "5", host, str(port)], timeout=15)
        return rc == 0

    # ----- setup and teardown -----

    def setup(self, ctx, policy):
        from proxyctl.guard import apply
        plat = self.platform
        lines = []
        if not plat.firewall_reached():
            lines.append("warning: " + NOT_REACHED)
        if not plat.job_running(DNS_JOB) and not plat.dns_port_free():
            lines.append("warning: another program answers DNS on 127.0.0.1 port 53, which guard "
                         "needs (look for it with: sudo lsof -nP -i :53)")
        self.create_users()
        apply.install_boot_units(ctx, policy)
        apply._write_json(Where(ctx.paths).setup, {"files": []})
        lines.append("boot job installed (it turns guard on at boot only after proxyctl guard "
                     "keep)")
        return lines

    def teardown(self, ctx):
        from proxyctl.guard import apply
        if apply.applied(ctx.paths):
            raise GuardError("guard is on; turn it off first: proxyctl guard off")
        lines = []
        self.platform.service("disable", units.BOOT)
        self.platform.stop_job("proxyctl.guard")
        self.platform.delete_system_user(DNS_USER)
        if apply.boot_mode(ctx.paths) == "on":
            lines.append("note: guard was kept on; the boot job is gone now, so it stays off")
        apply._rm(Where(ctx.paths).setup)
        return [*lines, "guard's boot job is removed"]

    def upgraded(self):
        self.platform.stop_job(DNS_JOB)

    def serve_dns(self):
        return serve(self.platform)


def _command(paths):
    from proxyctl.guard.apply import command
    return command(paths)


# ---------- the DNS job ----------

class DnsJob:
    """The part with root. `store` is the dynamic store; `pipe` the socket to the other part."""

    CHECK = 60               # how often to look whether pf still has the rules

    def __init__(self, plat, store, pipe):
        self.plat, self.store, self.pipe = plat, store, pipe
        self.w = Where(plat.paths)
        self.path = record_path(plat.paths)
        # A record is here only when an earlier job was killed; its keys may still be set.
        self.record = (read_json(self.path) or {}).get("keys") or {}
        self.loaded = None
        self.written = None      # the config that ran when the record was written last
        self.seen = None
        self.again = 0           # when to look at the network without being told
        self.checked = time.monotonic()

    def settings(self):
        return macos_dns.by_key(macos_prefs.dns_settings(
            self.plat.paths.under(macos_prefs.FILE)))

    def send(self, value):
        self.pipe.sendall(json.dumps(value).encode() + b"\n")

    def load(self):
        text = genv.read(self.w.file(resolver.FILE))
        if text is not None:
            self.send({"config": text, "id": _digest(text)})

    def message(self, line):
        """One line from the part without root, which is not to be trusted."""
        m = json.loads(line)
        if "close" in m:
            found = [str(ipaddress.ip_address(a)) for a in m["close"][:500]]
            found = [a for a in found if resolver.worth_closing(a)]
            self.send({"closed": not found or self.plat.firewall_close(found), "id": m["id"]})
        elif m.get("loaded"):
            self.loaded = str(m["loaded"])[:16]
            self.take()
        else:
            print("proxyctl dns: the config was refused; the one before stays", file=sys.stderr)

    def take(self):
        """Point the system at this service (again: a network that comes up brings its own)."""
        if self.loaded is None:
            return
        # In the record first: a job killed in between then still knows what to put back.
        new = {}
        for i in macos_dns.in_use(self.store):
            key = macos_dns.SETUP.format(i)
            now = self.store.get(key)
            if not macos_dns.is_ours(now):
                new[key] = now
        if not new and self.written == self.loaded:
            return
        self.record.update(new)
        self.written = self.loaded
        macos_dns.write_record(self.path, self.record, None)
        if not macos_dns.take(self.store, self.record, self.settings()):
            print("proxyctl dns: macOS did not take the DNS setting", file=sys.stderr)
        macos_dns.write_record(self.path, self.record, self.loaded)
        self.plat.flush_dns()

    def network(self):
        """What the rules were made for; when it changes they must be made again."""
        servers = macos_dns.network_servers(self.store, {**self.settings(), **self.record})
        return servers, self.plat.vpn_connections()

    def look(self):
        """Ask for a refresh when the network is not the one of the config, or when the rules
        are gone from pf."""
        if self.loaded is None:
            return
        now = self.network()
        if self.seen is None:
            try:
                config = json.loads(genv.read(self.w.file(resolver.FILE)) or "{}")
            except ValueError:
                config = {}
            self.seen = config.get("network"), now[1]
        gone = False
        if time.monotonic() - self.checked >= self.CHECK:
            self.checked = time.monotonic()
            gone = not self.plat.firewall_loaded()
        self.again = time.monotonic() + self.CHECK
        if now != self.seen or gone:
            if self.plat.kick_job(REFRESH_JOB):
                self.seen = now
            else:                # not loaded yet: guard is just being turned on
                self.again = time.monotonic() + 2

    def end(self):
        failed = macos_dns.give_back(self.store, self.record, self.settings())
        if failed:
            print("proxyctl dns: could not put the DNS setting back", file=sys.stderr)
        else:
            macos_dns.drop_record(self.path)
        self.store.close()
        self.plat.flush_dns()


def serve(plat):
    """`proxyctl guard serve-dns`, run by launchd. Returns the exit status."""
    ids = plat.user_ids(DNS_USER)
    if not ids or not plat.is_root():
        raise GuardError("this is run by launchd while guard is on")
    try:
        udp, tcp = resolver.bind()
    except OSError:
        raise GuardError("another program answers DNS on 127.0.0.1 port 53") from None
    mine, theirs = socket.socketpair()
    child = os.fork()           # before anything loads macOS's frameworks, which do not survive it
    if child == 0:
        try:
            mine.close()
            os.setgroups([])
            os.setgid(ids[1])
            os.setuid(ids[0])
            resolver.run(udp, tcp, theirs)
        finally:
            os._exit(1)
    for s in (theirs, udp, tcp):
        s.close()

    asked = set()
    wake, waker = socket.socketpair()
    for s in (wake, waker):
        s.setblocking(False)
    signal.set_wakeup_fd(waker.fileno())
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, lambda n, _frame: asked.add(n))

    job = DnsJob(plat, macos_dns.Store(), mine)
    status = 1
    try:
        told = job.store.watch(macos_dns.WATCH)
        job.load()
        rest = b""
        while not asked & {signal.SIGTERM, signal.SIGINT}:
            if signal.SIGHUP in asked:
                asked.discard(signal.SIGHUP)
                job.seen = None
                job.load()
            wait = max(0.1, job.again - time.monotonic())
            ready, _, _ = select.select([mine, told, wake], [], [], min(wait, job.CHECK))
            if wake in ready:
                wake.recv(100)
            if mine in ready:
                data = mine.recv(65536)
                if not data:
                    print("proxyctl dns: the DNS service ended", file=sys.stderr)
                    return 1
                *lines, rest = (rest + data).split(b"\n")
                for line in lines:
                    job.message(line)
            if told in ready:
                os.read(told, 4096)
                time.sleep(0.3)             # the other keys of the same change
                job.store.changed()
                job.take()
            if told in ready or time.monotonic() >= job.again:
                job.look()
        status = 0
    finally:
        job.end()
        with contextlib.suppress(ProcessLookupError):
            os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
    return status
