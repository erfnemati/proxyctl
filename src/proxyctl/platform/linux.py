"""The Linux backend: systemd for services and timers, useradd for the core's user, nft for
the firewall."""
import os
import pwd
import shutil
import subprocess

from proxyctl.platform.base import Platform, PlatformError


def _quiet(cmd):
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    except FileNotFoundError:
        return 127


class LinuxPlatform(Platform):
    systemctl = "systemctl"

    def is_root(self):
        return os.geteuid() == 0

    def user_ids(self, name):
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            return None
        return pw.pw_uid, pw.pw_gid

    def ensure_system_user(self, name):
        ids = self.user_ids(name)
        if ids:
            return ids
        nologin = shutil.which("nologin") or "/usr/sbin/nologin"
        r = subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                            "--home-dir", "/nonexistent", "--shell", nologin, name],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise PlatformError(f"could not create the system user {name}")
        return self.user_ids(name)

    def install_unit(self, name, text):
        path = os.path.join(self.paths.units, name)
        try:
            with open(path) as f:
                if f.read() == text:
                    return False
        except FileNotFoundError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".new"
        with open(tmp, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        _quiet([self.systemctl, "daemon-reload"])
        return True

    def service(self, action, name, no_block=False):
        if action not in ("start", "stop", "restart", "enable", "disable", "reset-failed"):
            raise ValueError(action)
        cmd = [self.systemctl, action, name]
        if action in ("enable", "disable"):
            cmd.insert(2, "--quiet")
        if no_block:
            cmd.insert(2, "--no-block")
        return _quiet(cmd) == 0

    def is_active(self, name):
        return _quiet([self.systemctl, "is-active", "--quiet", name]) == 0

    def is_enabled(self, name):
        return _quiet([self.systemctl, "is-enabled", "--quiet", name]) == 0

    # ----- commands -----

    def run(self, cmd, input=None, timeout=30):
        try:
            r = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            return 127, ""
        except subprocess.TimeoutExpired:
            return 124, ""
        return r.returncode, r.stdout

    # ----- firewall -----

    def firewall_check(self, ruleset_path):
        return self.run(["nft", "-c", "-f", ruleset_path])[0] == 0

    def firewall_apply(self, ruleset_path):
        return self.run(["nft", "-f", ruleset_path])[0] == 0

    def firewall_remove(self, table):
        if self.run(["nft", "list", "table", "inet", table])[0] != 0:
            return True
        return self.run(["nft", "delete", "table", "inet", table])[0] == 0

    # ----- timers (systemd-run) -----

    def timer_start(self, unit, seconds, argv):
        self.timer_stop(unit)
        _quiet([self.systemctl, "reset-failed", unit + ".timer", unit + ".service"])
        rc = _quiet(["systemd-run", "--quiet", "--unit", unit, f"--on-active={int(seconds)}s",
                     "--timer-property=AccuracySec=1s", *argv])
        return rc == 0

    def timer_stop(self, unit):
        # Only the timer: the job it started may be the caller itself.
        _quiet([self.systemctl, "stop", unit + ".timer"])

    def timer_active(self, unit):
        return _quiet([self.systemctl, "is-active", "--quiet", unit + ".timer"]) == 0
