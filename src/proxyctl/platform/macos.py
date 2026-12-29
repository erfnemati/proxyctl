"""The macOS backend: launchd for services and timers, dscl for the core's user,
SystemConfiguration for the system proxy. There is no guard here yet.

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
from proxyctl.platform.base import Paths, PlatformError
from proxyctl.platform.posix import PosixPlatform

LOGS = "proxyctl.logs"
UPDATE = "proxyctl-update.timer"
SYSTEM_CERTS = "/etc/ssl/cert.pem"
NO_GUARD = ("the kill switch and split DNS (guard, dns) are not available on macOS yet; "
            "nothing was changed")
NOT_HERE = {
    "guard": NO_GUARD,
    "dns": NO_GUARD,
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
    has_guard = False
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
        return os.environ.get("XPC_SERVICE_NAME") == name

    def _load(self, name):
        path = os.path.join(self.paths.units, name + ".plist")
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
            if job == "proxyctl.core":
                self._trim_job(True)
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
        logs = [os.path.join(self.paths.logs, n) for n in ("core.log", "update.log")]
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

    # ----- guard: not yet -----

    def firewall_check(self, ruleset_path):
        raise PlatformError(NO_GUARD)

    def firewall_apply(self, ruleset_path):
        raise PlatformError(NO_GUARD)

    def firewall_remove(self, table):
        raise PlatformError(NO_GUARD)

    def timer_start(self, unit, seconds, argv):
        raise PlatformError(NO_GUARD)

    def timer_stop(self, unit):
        raise PlatformError(NO_GUARD)

    def timer_active(self, unit):
        return False
