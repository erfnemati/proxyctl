"""What proxyctl needs from the operating system, behind one interface.

`Paths` maps every file proxyctl uses under an optional root prefix (`--root DIR`, used by tests
and offline bundles). `Platform` is the only way pure code reaches services, users, ports and
(later) the firewall and resolver. The defaults here are Linux's (systemd); linux.py and macos.py
are the real backends, tests use a fake.
"""
import os
import shlex
import socket
import stat
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class Paths:
    root: str = "/"
    exe: ClassVar[str] = ""        # what the name of a program ends with
    program: ClassVar[tuple] = ()  # argv that runs proxyctl again, where the system fixes it

    def _p(self, *parts):
        return os.path.join(self.root, *[p.lstrip("/") for p in parts])

    def under(self, *parts):
        """Any system path under the root prefix (for example /etc/resolv.conf)."""
        return self._p(*parts)

    # settings and state
    @property
    def etc(self):
        return self._p("etc/proxyctl")

    @property
    def config(self):
        return self._p("etc/proxyctl/config.toml")

    @property
    def lib(self):
        return self._p("var/lib/proxyctl")

    @property
    def state(self):
        return self._p("var/lib/proxyctl/state.json")

    @property
    def update_off(self):
        """Exists while automatic updates are turned off with `update auto off`."""
        return self._p("var/lib/proxyctl/update-off")

    # core
    def cores(self, kind):
        """Versions side by side: cores/<kind>/<version>/, and `current` -> the one in use."""
        return self._p("var/lib/proxyctl/cores", kind)

    @property
    def geo(self):
        return self._p("var/lib/proxyctl/geo")

    @property
    def core_dir(self):
        return self._p("var/lib/proxyctl/core")

    @property
    def core_config(self):
        return self._p("var/lib/proxyctl/core/config.json")

    # guard
    @property
    def guard(self):
        """Generated guard files, the kept rules (kept.json, last-good/) and the boot mode."""
        return self._p("var/lib/proxyctl/guard")

    @property
    def resolv_conf(self):
        return self._p("etc/resolv.conf")

    # runtime
    @property
    def run(self):
        return self._p("run/proxyctl")

    @property
    def lock(self):
        return self._p("run/proxyctl/lock")

    @property
    def names(self):
        """Connection names for shell completion (names only, no secrets)."""
        return self._p("run/proxyctl/names")

    @property
    def units(self):
        """Where proxyctl writes the systemd units it generates."""
        return self._p("etc/systemd/system")


class PlatformError(Exception):
    """A system call failed. The message is safe to print."""


class Platform(ABC):
    """Services, users and ports. Guard steps add firewall and resolver hooks here."""

    name = "linux"
    has_guard = True           # the kill switch and split DNS work here
    can_mirror = True          # `source add --sync`: a unit that watches v2rayN's database
    netcat = "/bin/nc.openbsd"     # a netcat with -X 5 and -x, for ssh
    listen_tool = "ss"         # what listening() runs
    temp_dir = None            # where the core's user can read a temporary file (None: default)
    root_hint = "run as root (sudo proxyctl ...)"
    editors = ("sensible-editor", "nano", "vi")      # `config edit` without EDITOR

    def __init__(self, paths=None):
        self.paths = paths or Paths()

    def unavailable(self, command):
        """Why a command does not work on this system, or None."""
        return None

    # ----- privileges and users -----

    @abstractmethod
    def is_root(self):
        ...

    @abstractmethod
    def user_ids(self, name):
        """(uid, gid) of a user, or None when it does not exist."""

    @abstractmethod
    def ensure_system_user(self, name):
        """Create a system user (no home, no login) unless it exists; return (uid, gid)."""

    # ----- services -----

    @abstractmethod
    def install_unit(self, name, text):
        """Write a service unit if it differs; reload the service manager. True if changed."""

    @abstractmethod
    def service(self, action, name, no_block=False):
        """Run start, stop, restart, enable, disable or reset-failed; True on success.
        `no_block` does not wait for the job (at boot, before the network targets)."""

    def owns_units(self):
        """False under --root: units written there are not this machine's."""
        return self.paths.root == "/"

    @abstractmethod
    def is_active(self, name):
        ...

    @abstractmethod
    def is_enabled(self, name):
        ...

    # ----- network -----

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0

    def free_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    # ----- commands (guard, setup, wrap) -----

    @abstractmethod
    def run(self, cmd, input=None, timeout=30):
        """Run a command; (exit status, stdout as text). 127 when it is not installed. Its
        output is for parsing, never printed as is."""

    def which(self, name):
        import shutil
        return shutil.which(name)

    def group_id(self, name):
        """gid of a group, or None."""
        import grp
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            return None

    # ----- users and services, for tools and doctor -----

    def account(self, user):
        """(uid, gid, home) of a user, or None."""
        import pwd
        try:
            pw = pwd.getpwnam(user)
        except KeyError:
            return None
        return pw.pw_uid, pw.pw_gid, pw.pw_dir

    def interactive(self, cmd):
        """Run a program on the user's terminal (an editor); its exit status."""
        try:
            return subprocess.call(cmd)
        except OSError:
            return 127

    def current_user(self):
        """The user who asked: the one behind sudo, else the one running this."""
        import pwd
        user = os.environ.get("SUDO_USER")
        if user and user != "root":
            return user
        return pwd.getpwuid(os.geteuid()).pw_name

    def daemon_reload(self):
        """Make the service manager read changed unit files and drop-ins."""
        self.run(["systemctl", "daemon-reload"])

    def test_core(self, cmd, cwd, env, ids):
        """Start the temporary core of `proxyctl test`, as the core's user when `ids` says so.
        Returns the process."""
        kw = {"user": ids[0], "group": ids[1], "extra_groups": []} if ids else {}
        return subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, **kw)

    def test_core_ended(self, cmd):  # noqa: B027 - optional
        """Undo what test_core() needed."""

    def open_folder(self, path):
        """Let the core's user read a folder made for it."""
        os.chmod(path, 0o755)

    def open_files(self, paths):
        """What is wrong with who may read the files with server keys, as texts."""
        wrong = []
        for path, mask in paths:
            try:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            except OSError:
                continue
            if mode & mask:
                wrong.append(f"{path} is {mode:o}")
        return wrong

    def mirror_units(self, cmd, name, db):
        """[(name, text)] of what syncs a source when v2rayN's database changes; the last one is
        to be enabled."""
        from proxyctl.sources import v2rayn
        return list(zip(v2rayn.unit_names(name), v2rayn.units(shlex.join(cmd), name, db),
                        strict=True))

    def v2rayn_db(self):
        """v2rayN's database, or None to look in the users' home folders."""
        return None

    def core_unit(self, core, settings):
        """The text install_unit() takes for the core."""
        return core.unit(settings)

    def update_units(self, argv, interval):
        """[(name, text)] of what runs argv every interval; the last one is the timer."""
        from proxyctl import autoupdate
        return [(autoupdate.SERVICE, autoupdate.service_unit(shlex.join(argv))),
                (autoupdate.TIMER, autoupdate.timer_unit(interval))]

    def update_due(self, interval):
        """False when the timer fires more often than the interval and it is too early."""
        return True

    def update_done(self):
        """Note that a scheduled update went well, if update_due() needs to know."""
        return None

    def comes_back(self, unit):
        """True if the installed unit restarts by itself."""
        try:
            with open(os.path.join(self.paths.units, unit)) as f:
                return "\nRestart=always\n" in f.read()
        except OSError:
            return False

    def how_to_look(self, unit):
        """The command that shows a person why a unit does not run."""
        return f"systemctl status {unit}"

    def is_failed(self, name):
        return self.run(["systemctl", "is-failed", "--quiet", name])[0] == 0

    def unit_log(self, unit, since):
        """The log lines of a unit since a time (seconds since the epoch), or None when the log
        cannot be read. Lines can name servers, so callers never print them."""
        rc, out = self.run(["journalctl", "-u", unit, "--since", f"@{int(since)}", "-o", "cat",
                            "--no-pager"])
        return out if rc == 0 else None

    def listening(self):
        """[(address, port)] of the listening TCP sockets, or None when that is unknown."""
        rc, out = self.run(["ss", "-Hltn"])
        if rc != 0:
            return None
        found = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 3:
                addr, _, port = parts[3].rpartition(":")
                if port.isdigit():
                    found.append((addr.strip("[]").split("%")[0], int(port)))
        return found

    # ----- tools -----

    def learn_roots(self, url, proxy):
        """Let the system fetch the certificate authority of a site it does not know yet. True
        when it is worth trying again."""
        return False

    def python_env(self):
        """Variables a Python started with an empty environment needs."""
        return {}

    def git_configs(self):
        """git's system-wide config files on this machine."""
        return ["etc/gitconfig"]

    # ----- guard hooks -----

    def guard(self):
        """The GuardSystem for this system: the firewall, the DNS service and the system's DNS
        settings."""
        from proxyctl.guard.linux import LinuxGuard
        return LinuxGuard(self)

    @abstractmethod
    def firewall_check(self, ruleset_path):
        """True if the firewall accepts the ruleset file (nothing is changed)."""

    @abstractmethod
    def firewall_apply(self, ruleset_path):
        """Load a ruleset file; True on success."""

    @abstractmethod
    def firewall_remove(self, table):
        """Remove guard's table; True if it is gone (also when it was not there)."""

    @abstractmethod
    def timer_start(self, unit, seconds, argv):
        """Run argv once after `seconds`, from the service manager (independent of this
        process and its shell). True on success."""

    @abstractmethod
    def timer_stop(self, unit):
        """Stop a timer started with timer_start (never the job it runs)."""

    @abstractmethod
    def timer_active(self, unit):
        ...
