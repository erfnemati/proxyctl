"""The Linux backend: systemd for services, useradd for the core's user."""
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
        os.makedirs(self.paths.units, exist_ok=True)
        tmp = path + ".new"
        with open(tmp, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        _quiet([self.systemctl, "daemon-reload"])
        return True

    def service(self, action, name):
        if action not in ("start", "stop", "restart", "enable", "disable", "reset-failed"):
            raise ValueError(action)
        cmd = [self.systemctl, action, name]
        if action in ("enable", "disable"):
            cmd.insert(2, "--quiet")
        return _quiet(cmd) == 0

    def is_active(self, name):
        return _quiet([self.systemctl, "is-active", "--quiet", name]) == 0

    def is_enabled(self, name):
        return _quiet([self.systemctl, "is-enabled", "--quiet", name]) == 0
