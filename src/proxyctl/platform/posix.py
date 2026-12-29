"""What the Linux and macOS backends share: users, root and running commands."""
import os
import pwd
import subprocess

from proxyctl.platform.base import Platform


class PosixPlatform(Platform):
    def is_root(self):
        return os.geteuid() == 0

    def user_ids(self, name):
        try:
            pw = pwd.getpwnam(name)
        except KeyError:
            return None
        return pw.pw_uid, pw.pw_gid

    def run(self, cmd, input=None, timeout=30):
        try:
            r = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            return 127, ""
        except subprocess.TimeoutExpired:
            return 124, ""
        return r.returncode, r.stdout
