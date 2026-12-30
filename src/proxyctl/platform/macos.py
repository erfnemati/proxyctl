"""The macOS backend: launchd for services and timers, dscl for system users,
SystemConfiguration for the system proxy, pf for guard's rules.

The code around it names units as systemd does (proxyctl-core.service, proxyctl-update.timer).
Here each is one launchd job, proxyctl.core or proxyctl.update, with its plist in
/Library/LaunchDaemons. Differences from systemd that matter:

- launchd reads a plist only when the job is loaded, so a restart is unload and load.
- "Enabled at boot" means that the plist is there, so `disable` deletes it.
- A timer missed while the Mac sleeps runs on waking up, one missed while it is off does not. So
  the update job runs every hour and update_due() says whether it is time.
- There is no journal: the core logs to a file, which one more small job keeps short.
"""
import contextlib
import grp
import os
import plistlib
import pwd
import re
import ssl
import time
from dataclasses import dataclass

from proxyctl.files import write_atomic
from proxyctl.guard import pf
from proxyctl.platform.base import Paths, PlatformError
from proxyctl.platform.posix import PosixPlatform

LOGS = "proxyctl.logs"
UPDATE = "proxyctl-update.timer"
SYSTEM_CERTS = "/etc/ssl/cert.pem"
NOT_HERE = {
    "migrate": "migrate moves an older Linux setup to proxyctl; there is nothing for it on macOS",
    "bundle": "bundles are made on and for Debian machines, not macOS",
}
# How long after a good run the next one is due; a bit less than the interval, so that the hourly
# job does not slip by an hour each time.
DUE = {"hourly": 1800, "daily": 23 * 3600, "weekly": 7 * 24 * 3600 - 3600}
# argv: the longest a log may get, how much of it to keep, and the logs. launchd opened them for
# appending, so cutting the file in place is enough.
TRIM = """max=$1 keep=$2; shift 2
for f in "$@"; do
    [ -f "$f" ] && [ "$(stat -f %z "$f")" -gt "$max" ] || continue
    ( umask 077; tail -c "$keep" "$f" > "$f.old" ) && : > "$f"
done"""
# argv: seconds, the time it ends, guard-off.sh, and what to run then.
# guard-off.sh takes over when that fails or hangs. The job unloads itself last: that kills it.
REVERT = '''left=$1 end=$2 off=$3; shift 3
while [ "$left" -gt 0 ] && [ "$(date +%s)" -lt "$end" ]; do sleep 1; left=$((left - 1)); done
"$@" & pid=$! left=${REVERT_LIMIT:-90}
while [ "$left" -gt 0 ] && kill -0 $pid 2>/dev/null; do sleep 1; left=$((left - 1)); done
[ "$left" -gt 0 ] || kill -9 $pid 2>/dev/null
wait $pid || "$off"
launchctl bootout "system/$PROXYCTL_JOB" 2>/dev/null
exit 0'''
GUARD_OFF = "/usr/local/lib/proxyctl/guard-off.sh"
_STAMP = re.compile(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(\.\d+)? ")


@dataclass(frozen=True)
class MacPaths(Paths):
    """macOS has no /run and its root folder cannot be written; /var/run is emptied at boot."""

    @property
    def run(self):
        return self._p("var/run/proxyctl")

    @property
    def lock(self):
        return self._p("var/run/proxyctl/lock")

    @property
    def names(self):
        return self._p("var/run/proxyctl/names")

    @property
    def units(self):
        return self._p("Library/LaunchDaemons")

    @property
    def logs(self):
        return self._p("var/log/proxyctl")


def label(unit):
    """proxyctl-core.service -> proxyctl.core"""
    return unit.rsplit(".", 1)[0].replace("-", ".", 1)


def system_certs():
    """Python from python.org knows no certificate authorities until its own install script ran;
    macOS keeps a list that works. Sets SSL_CERT_FILE when nothing else is there."""
    known = ssl.get_default_verify_paths()
    if "SSL_CERT_FILE" not in os.environ and known.cafile is None \
            and not (known.capath and os.listdir(known.capath)) and os.path.exists(SYSTEM_CERTS):
        os.environ["SSL_CERT_FILE"] = SYSTEM_CERTS


class MacPlatform(PosixPlatform):
    name = "macos"
    can_mirror = False
    netcat = "/usr/bin/nc"
    listen_tool = "netstat"
    temp_dir = "/private/tmp"      # sudo may keep TMPDIR, a folder only its user can enter

    def __init__(self, paths=None):
        super().__init__(MacPaths((paths or Paths()).root))
        system_certs()

    def unavailable(self, command):
        return NOT_HERE.get(command)

    # ----- the core's user -----

    def ensure_system_user(self, name):
        ids = self.user_ids(name)
        if ids:
            return ids
        if not self.owns_units():
            return os.geteuid(), os.getegid()     # under --root this machine gets no user
        taken = {p.pw_uid for p in pwd.getpwall()} | {g.gr_gid for g in grp.getgrall()}
        # 450-499 is where macOS puts role accounts made by an administrator.
        number = next((n for n in range(499, 449, -1) if n not in taken), None)
        if number is None:
            raise PlatformError(f"no free number for the system user {name}")
        user, group = f"/Users/{name}", f"/Groups/{name}"
        steps = [(group,), (group, "PrimaryGroupID", str(number)), (group, "RealName", "proxyctl"),
                 (group, "Password", "*"),
                 (user,), (user, "UniqueID", str(number)), (user, "PrimaryGroupID", str(number)),
                 (user, "RealName", "proxyctl"), (user, "Password", "*"),
                 (user, "UserShell", "/usr/bin/false"), (user, "NFSHomeDirectory", "/var/empty"),
                 (user, "IsHidden", "1")]
        if all(self.run(["dscl", ".", "-create", *s])[0] == 0 for s in steps):
            for _ in range(20):         # the lookup can lag behind for a moment
                ids = self.user_ids(name)
                if ids and self.group_id(name) is not None:
                    return ids
                self.run(["dscacheutil", "-flushcache"])
                time.sleep(0.25)
        for record in (user, group):
            self.run(["dscl", ".", "-delete", record])
        raise PlatformError(f"could not create the system user {name}")

    def delete_system_user(self, name):
        if self.owns_units() and self.user_ids(name):
            for record in (f"/Users/{name}", f"/Groups/{name}"):
                self.run(["dscl", ".", "-delete", record])

    # ----- launchd -----

    def _plist(self, unit):
        return os.path.join(self.paths.units, label(unit) + ".plist")

    def _launchctl(self, *args):
        return self.run(["launchctl", *args], timeout=60)

    def _print(self, name):
        """launchd's description of a loaded job, or None."""
        rc, out = self._launchctl("print", f"system/{name}")
        return out if rc == 0 else None

    @staticmethod
    def _is_me(name):
        """True inside the job itself, which must not unload itself half way."""
        return os.environ.get("PROXYCTL_JOB") == name

    def _load(self, name, path=None):
        path = path or os.path.join(self.paths.units, name + ".plist")
        for _ in range(10):      # right after an unload launchd can still refuse for a moment
            if self._launchctl("bootstrap", "system", path)[0] == 0 or self._print(name):
                return True
            time.sleep(0.5)
        return False

    def _unload(self, name):
        self._launchctl("bootout", f"system/{name}")
        deadline = time.monotonic() + 30
        while self._print(name) is not None:
            if time.monotonic() > deadline:
                return False
            time.sleep(0.2)
        return True

    def install_unit(self, name, text):
        path = self._plist(name)
        try:
            with open(path, encoding="utf-8") as f:
                if f.read() == text:
                    return False
        except FileNotFoundError:
            pass
        job = plistlib.loads(text.encode())
        if self.owns_units():
            self._log_file(job["StandardOutPath"], job.get("UserName"))
        write_atomic(path, text)
        return True

    def _log_file(self, path, user):
        """An empty log only its writer (and root) can read: the core's can name servers."""
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640))
        ids = self.user_ids(user) if user else None
        if ids:
            os.chown(path, *ids)

    def service(self, action, name, no_block=False):
        if action not in ("start", "stop", "restart", "enable", "disable", "reset-failed"):
            raise ValueError(action)
        job, path = label(name), self._plist(name)
        if action == "reset-failed" or not self.owns_units():
            return True
        if action == "enable":
            if not os.path.exists(path):
                return False
            if self._switched_off(job):
                self._launchctl("enable", f"system/{job}")
            return True
        if action == "disable":
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            if job == "proxyctl.core":
                self._trim_job(False)
            return True
        if self._is_me(job):
            return True
        if action == "stop":
            return self._unload(job)
        if job == "proxyctl.core":
            self._trim_job(True)
        if action == "restart":
            return self._unload(job) and self._load(job)
        return self._print(job) is not None or self._load(job)

    def _switched_off(self, job):
        """True when somebody turned the job off with `launchctl disable`."""
        out = self._launchctl("print-disabled", "system")[1]
        return re.search(rf'"{re.escape(job)}" => (disabled|true)', out) is not None

    def _trim_job(self, on):
        """The hourly job that keeps the log files short."""
        path = os.path.join(self.paths.units, LOGS + ".plist")
        if not on:
            self._unload(LOGS)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
            return
        logs = [os.path.join(self.paths.logs, n) for n in (
            "core.log", "update.log", "dns.log", "guard.log")]
        text = plistlib.dumps({
            "Label": LOGS, "StartInterval": 3600, "ProcessType": "Background",
            "ProgramArguments": ["/bin/sh", "-c", TRIM, "sh", "10000000", "1000000", *logs],
        }).decode()
        changed = True
        with contextlib.suppress(FileNotFoundError), open(path, encoding="utf-8") as f:
            changed = f.read() != text
        if changed:
            write_atomic(path, text)
        if changed or self._print(LOGS) is None:
            self._unload(LOGS)
            self._load(LOGS)

    def is_active(self, name):
        """A timer is active when it is loaded, a service when it has a process."""
        out = self._print(label(name)) if self.owns_units() else None
        return out is not None and (name.endswith(".timer")
                                    or re.search(r"^\s*pid = \d+", out, re.M) is not None)

    def is_enabled(self, name):
        return os.path.exists(self._plist(name)) and not self._switched_off(label(name))

    def is_failed(self, name):
        out = self._print(label(name)) or ""
        return not self.is_active(name) and \
            re.search(r"^\s*last exit code = [1-9]", out, re.M) is not None

    def daemon_reload(self):
        """Nothing to do: a restart reads the plist again."""

    def comes_back(self, unit):
        try:
            with open(self._plist(unit), "rb") as f:
                job = plistlib.load(f)
        except (OSError, plistlib.InvalidFileException):
            return False
        return job.get("KeepAlive") is True and job.get("RunAtLoad") is True

    def how_to_look(self, unit):
        name = label(unit + ("" if "." in unit else ".service"))
        return f"sudo launchctl print system/{name}"

    # ----- what the jobs run -----

    def core_unit(self, core, settings):
        log = os.path.join(self.paths.logs, "core.log")
        return plistlib.dumps({
            "Label": label(core.service),
            "ProgramArguments": core.run_command(self.paths.core_config),
            "EnvironmentVariables": {"XRAY_LOCATION_ASSET": self.paths.geo},
            "UserName": settings.core.user,
            "GroupName": settings.core.user,
            "RunAtLoad": True,
            "KeepAlive": True,
            "ThrottleInterval": 5,
            "ExitTimeOut": 5,
            "ProcessType": "Interactive",       # no background throttling: apps wait for it
            "SoftResourceLimits": {"NumberOfFiles": 32768},
            "StandardOutPath": log,
            "StandardErrorPath": log,
        }).decode()

    def update_units(self, argv, interval):
        log = os.path.join(self.paths.logs, "update.log")
        return [(UPDATE, plistlib.dumps({
            "Label": label(UPDATE),
            "ProgramArguments": [*argv, "update", "--scheduled"],
            "EnvironmentVariables": {"PROXYCTL_JOB": label(UPDATE)},
            "StartInterval": 3600,
            "ProcessType": "Background",
            "StandardOutPath": log,
            "StandardErrorPath": log,
        }).decode())]

    @property
    def _stamp(self):
        return os.path.join(self.paths.lib, "update-last")

    def update_due(self, interval):
        try:
            age = time.time() - os.stat(self._stamp).st_mtime
        except OSError:
            return True
        return not 0 <= age < DUE[interval]

    def update_done(self):
        write_atomic(self._stamp, "the last automatic update that went well\n")

    # ----- logs and sockets -----

    def unit_log(self, unit, since):
        path = os.path.join(self.paths.logs, label(unit).rsplit(".", 1)[-1] + ".log")
        try:
            with open(path, "rb") as f:
                f.seek(max(0, os.fstat(f.fileno()).st_size - 4_000_000))
                text = f.read().decode("utf-8", "replace")
        except OSError:
            return None
        lines, keep = [], False
        for line in text.splitlines():
            m = _STAMP.match(line)
            if m:      # local time; a line without a time belongs to the one before it
                t = time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"))
                keep = t + float(m.group(2) or 0) >= since
            if keep:
                lines.append(line)
        return "\n".join(lines)

    def listening(self):
        rc, out = self.run(["netstat", "-anW", "-p", "tcp"])
        if rc != 0:
            return None
        found = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 5 and parts[5] == "LISTEN":
                addr, _, port = parts[3].rpartition(".")
                if port.isdigit():
                    found.append((addr.split("%")[0], int(port)))
        return found

    # ----- tools -----

    def python_env(self):
        found = os.environ.get("SSL_CERT_FILE")
        return {"SSL_CERT_FILE": found} if found else {}

    def git_configs(self):
        """Each git has its own system-wide file: Apple's and Homebrew's (Apple silicon, Intel).
        Without the command line tools /usr/bin/git only opens a dialog, so it does not count."""
        found = []
        if self.run(["xcode-select", "-p"])[0] == 0:
            found.append("etc/gitconfig")
        for prefix in ("opt/homebrew", "usr/local"):
            if os.access(self.paths.under(prefix, "bin/git"), os.X_OK):
                found.append(f"{prefix}/etc/gitconfig")
        return found

    def proxy_services(self):
        """{id: (name, proxy settings, in the current location)} of the network services."""
        from proxyctl.platform import macos_prefs
        return macos_prefs.services(self.paths.under(macos_prefs.FILE))

    def change_proxies(self, changes):
        """Change keys in the proxy settings of network services: {id: {key: value}}, where None
        removes the key. All of them or none."""
        from proxyctl.platform import macos_prefs
        macos_prefs.change(changes)

    # ----- guard: pf -----

    def guard(self):
        from proxyctl.guard.macos import MacGuard
        return MacGuard(self)

    def _pf(self, *args):
        """pfctl on guard's own anchor. Nothing here touches other rules."""
        return self.run(["pfctl", "-q", "-a", pf.ANCHOR, *args])

    def firewall_check(self, ruleset_path):
        return self._pf("-n", "-f", ruleset_path)[0] == 0

    def firewall_reached(self):
        """True when the main rules use the anchors under com.apple/, as those of macOS do."""
        return 'anchor "com.apple/*" all' in self.run(["pfctl", "-q", "-s", "rules"])[1]

    def firewall_apply(self, ruleset_path):
        return self._pf("-f", ruleset_path)[0] == 0 and self._pf_enable()

    @property
    def _pf_token(self):
        return os.path.join(self.paths.run, "guard-pf-token")

    def _pf_enable(self):
        """pf counts who wants it on: `-E` gives a token, `-X TOKEN` hands it back, and pf goes
        off with the last one. So pf ends up as it was, on or off."""
        try:
            with open(self._pf_token) as f:
                token = f.read().strip()
        except OSError:
            token = None
        if token and re.search(rf"\b{token}\b", self.run(["pfctl", "-q", "-s", "References"])[1]):
            return True
        # The token is printed on stderr.
        rc, out = self.run(["/bin/sh", "-c", "pfctl -E 2>&1"])
        m = re.search(r"Token : (\d+)", out)
        if rc != 0 or not m:
            return False
        write_atomic(self._pf_token, m.group(1) + "\n", 0o600)
        return True

    def firewall_loaded(self):
        """True when pf is on and has guard's rules."""
        return "Status: Enabled" in self.run(["pfctl", "-q", "-s", "info"])[1] \
            and bool(self._pf("-s", "rules")[1].strip())

    def firewall_close(self, addresses):
        """Add addresses to the table of closed ones."""
        return self._pf("-t", pf.KILL, "-T", "add", *addresses)[0] == 0

    def firewall_closed(self):
        """How many addresses that table has, or None."""
        rc, out = self._pf("-t", pf.KILL, "-T", "show")
        return len(out.split()) if rc == 0 else None

    def firewall_remove(self, table=None):
        # Not `-F all`: that is more than the anchor's own rules and tables. pf forgets an anchor
        # when rules are flushed and no table is left, hence the second time.
        for what in ("rules", "Tables", "rules"):
            self._pf("-F", what)
        gone = not self._pf("-s", "rules")[1].strip()
        try:
            with open(self._pf_token) as f:
                token = f.read().strip()
        except OSError:
            return gone
        if token.isdigit():
            self.run(["pfctl", "-q", "-X", token])
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._pf_token)
        return gone

    # ----- guard: DNS -----

    def _dns_record(self):
        from proxyctl.guard.macos import record_path
        return record_path(self.paths)

    def _dns_before(self, path):
        """What guard replaced, by key: from its record, else from the preferences."""
        from proxyctl.platform import macos_dns, macos_prefs
        found = macos_dns.by_key(macos_prefs.dns_settings(self.paths.under(macos_prefs.FILE)))
        return {**found, **(macos_dns.read_record(path).get("keys") or {})}

    def network_dns(self):
        """The network's own DNS servers, also while guard's are set."""
        from proxyctl.platform import macos_dns
        try:
            store = macos_dns.Store()
        except OSError:
            return []
        try:
            return macos_dns.network_servers(store, self._dns_before(self._dns_record()))
        finally:
            store.close()

    def dns_back(self, path):
        """Put back what an ended DNS job left in place. Returns a problem or None."""
        from proxyctl.platform import macos_dns
        try:
            store = macos_dns.Store()
        except OSError as e:
            return str(e)
        try:
            failed = macos_dns.give_back(store, {}, self._dns_before(path))
        finally:
            store.close()
        if failed:
            return "the DNS setting could not be put back; restart the Mac to get it back"
        macos_dns.drop_record(path)
        self.flush_dns()
        return None

    def flush_dns(self):
        self.run(["dscacheutil", "-flushcache"])
        self.run(["killall", "-HUP", "mDNSResponder"])

    def dns_port_free(self):
        from proxyctl.guard import resolver
        try:
            for s in resolver.bind():
                s.close()
        except OSError:
            return False
        return True

    def vpn_connections(self):
        """Names of the connected VPNs among those in System Settings."""
        out = self.run(["scutil", "--nc", "list"])[1]
        return re.findall(r'^\* \(Connected\).*?"(.*)"\s*(?:\[|$)', out, re.M)

    # ----- guard: jobs that exist only while it is on -----

    def start_job(self, name, text, directory, restart=False):
        """Write a job's plist into a folder launchd does not read at boot, and load it; again
        only when the text changed. True when it was loaded now, False when not at all."""
        path = os.path.join(directory, name + ".plist")
        same = False
        with contextlib.suppress(FileNotFoundError), open(path, encoding="utf-8") as f:
            same = f.read() == text
        if same and not restart and self._print(name) is not None:
            return None
        job = plistlib.loads(text.encode())
        if "StandardOutPath" in job and self.owns_units():
            self._log_file(job["StandardOutPath"], None)
        write_atomic(path, text)
        if self._is_me(name) or not self.owns_units():
            return True
        return self._unload(name) and self._load(name, path)

    def stop_job(self, name):
        return True if self._is_me(name) or not self.owns_units() else self._unload(name)

    def job_running(self, name):
        return self.is_active(name.replace(".", "-", 1) + ".service")

    def tell_job(self, name, signal):
        return self._launchctl("kill", signal, f"system/{name}")[0] == 0

    def kick_job(self, name):
        return self._launchctl("kickstart", f"system/{name}")[0] == 0

    # ----- timers -----

    def timer_start(self, unit, seconds, argv):
        """A job of launchd that waits and then runs argv. `sleep` stands still while the Mac
        sleeps, so it looks at the clock too."""
        name = label(unit + ".timer")
        end = int(time.time()) + int(seconds)
        text = plistlib.dumps({
            "Label": name, "RunAtLoad": True, "EnvironmentVariables": {"PROXYCTL_JOB": name},
            "ProgramArguments": ["/bin/sh", "-c", REVERT, "sh", str(int(seconds)), str(end),
                                 GUARD_OFF, *argv],
            "StandardOutPath": os.path.join(self.paths.logs, "guard.log"),
            "StandardErrorPath": os.path.join(self.paths.logs, "guard.log"),
        }).decode()
        return self.start_job(name, text, self.paths.run, restart=True) is True

    def timer_stop(self, unit):
        name = label(unit + ".timer")
        self.stop_job(name)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(self.paths.run, name + ".plist"))

    def timer_active(self, unit):
        return self.job_running(label(unit + ".timer"))
