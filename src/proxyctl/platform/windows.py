"""The Windows backend: services of our own (win_services.py), access lists on the folders, the
Windows Filtering Platform and the name resolution policy for guard.

The code around it names units as systemd does. Here `proxyctl-core.service` and
`proxyctl-update.timer` are the services proxyctl-core and proxyctl-update, and the unit is a JSON
file in the `services` folder that win_services.py reads. Differences that matter:

- The core runs as the service's own account, NT SERVICE\\proxyctl-core. No account is made, and
  `core.user` in config.toml has no meaning.
- Files have no modes. The data folder is closed to everybody but administrators and Windows
  itself, and the core's account may read what it needs.
- There is no folder that a restart empties, so the first proxyctl after one empties `run`.
- `disable` deletes the service.
"""
import contextlib
import json
import os
import shutil
import subprocess
import sys
import time
from typing import ClassVar

from proxyctl.files import lock_file, unlock_file, write_atomic
from proxyctl.platform import win_api as api
from proxyctl.platform import win_services as ws
from proxyctl.platform import win_wfp
from proxyctl.platform.base import Paths, Platform, PlatformError
from proxyctl.platform.no_systemd import HourlyUpdates, log_since

CORE = "proxyctl-core"
SYSTEM = "LocalSystem"
UPDATE = "proxyctl-update.timer"
V2RAYN = os.path.join("guiConfigs", "guiNDB.db")
NOT_HERE = {
    "migrate": "migrate moves an older Linux setup to proxyctl; there is nothing for it on Windows",
    "bundle": "bundles are made on and for Debian machines, not Windows",
}
TITLES = {CORE: "proxyctl core", "proxyctl-update": "proxyctl automatic updates",
          "proxyctl-guard": "proxyctl guard at boot", "proxyctl-dns": "proxyctl guard DNS",
          "proxyctl-guard-revert": "proxyctl guard trial"}


class WinPaths(Paths):
    """Everything is in one folder, C:\\ProgramData\\proxyctl. `root` stays "/" for this machine,
    as everywhere in the code."""
    exe: ClassVar[str] = ".exe"
    HERE: ClassVar[tuple] = (("etc/proxyctl", ""), ("var/lib/proxyctl", "lib"),
                             ("run/proxyctl", "run"), ("etc/systemd/system", "services"))

    @property
    def program(self):
        """argv that runs proxyctl again, with the Python that runs it now."""
        cmd = (sys.executable, "-X", "utf8", "-m", "proxyctl")
        return cmd if self.root == "/" else (*cmd, "--root", self.root)

    @property
    def data(self):
        if self.root == "/":
            return os.path.join(api.program_data(), "proxyctl")
        return os.path.join(self.root, "ProgramData", "proxyctl")

    def _p(self, *parts):
        path = "/".join(p.strip("/") for p in parts)
        for theirs, ours in self.HERE:
            if path == theirs or path.startswith(theirs + "/"):
                rest = [x for x in path[len(theirs):].split("/") if x]
                return os.path.join(self.data, *([ours] if ours else []), *rest)
        return self.under(*parts)

    def under(self, *parts):
        path = os.path.join(*parts)
        if self.root == "/":
            return path
        return os.path.join(self.root, os.path.splitdrive(path)[1].lstrip("\\/"))

    @property
    def logs(self):
        return os.path.join(self.data, "logs")


def label(unit):
    """proxyctl-core.service -> proxyctl-core"""
    return unit.rsplit(".", 1)[0]


class WindowsPlatform(HourlyUpdates, Platform):
    name = "windows"
    listen_tool = "the list of sockets"
    root_hint = ("open a terminal as administrator and run it there (right-click Terminal or "
                 "PowerShell, Run as administrator)")
    editors = ("notepad",)

    def __init__(self, paths=None, services=None):
        super().__init__(WinPaths((paths or Paths()).root))
        self.services = services or ws.Services()
        if os.name == "nt":
            # Programs are never looked for in the current folder.
            os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"
            api.colors()
            if self.owns_units() and self.is_root():
                self._first_since_start()

    def unavailable(self, command):
        return NOT_HERE.get(command)

    def _first_since_start(self):
        """Empty `run` once after every start of Windows, like /run on Linux."""
        run = self.paths.run
        if not os.path.isdir(run):
            return
        fd = os.open(os.path.join(self.paths.data, "start.lock"), os.O_RDWR | os.O_CREAT)
        try:
            lock_file(fd)
            if api.first_since_start():
                for name in os.listdir(run):
                    if not name.endswith("lock"):
                        with contextlib.suppress(OSError):
                            os.unlink(os.path.join(run, name))
        finally:
            unlock_file(fd)
            os.close(fd)

    # ----- rights and accounts -----

    def is_root(self):
        return api.is_admin()

    def user_ids(self, name):
        return None

    def group_id(self, name):
        return None

    def account(self, user):
        return None

    def current_user(self):
        return api.desktop_user()[0]

    def ensure_system_user(self, name):
        """The core's account is there as soon as its service is; make the folders it reads."""
        if self.owns_units():
            self.secure()

    def _icacls(self, path, *args):
        rc, _ = self.run([os.path.join(api.system_dir(), "icacls.exe"), path, *args, "/Q"],
                         timeout=300)
        if rc != 0:
            raise PlatformError(f"the access rights of {path} could not be set")

    def secure(self):
        """Close the data folder to everybody but administrators and Windows, whoever made it,
        and open to the core's account what it reads."""
        p = self.paths
        for d in (p.data, p.lib, p.run, p.logs, p.units):
            if os.path.lexists(d) and (os.path.islink(d) or os.path.isjunction(d)):
                raise PlatformError(f"{d} is a link to another folder; remove it first")
        os.makedirs(p.data, exist_ok=True)
        self._icacls(p.data, "/setowner", "*" + api.ADMINS_SID, "/T", "/C")
        self._icacls(p.data, "/inheritance:r", "/grant:r",
                     f"*{api.SYSTEM_SID}:(OI)(CI)F", f"*{api.ADMINS_SID}:(OI)(CI)F")
        core = "*" + api.service_sid(CORE)
        for path, rights in ((os.path.join(p.lib, "cores"), "RX"), (p.geo, "RX"),
                             (p.core_dir, "RX"), (p.units, "RX"),
                             (os.path.join(p.logs, "core"), "M")):
            os.makedirs(path, exist_ok=True)
            self._icacls(path, "/grant:r", f"{core}:(OI)(CI){rights}")
        for d in (p.run, p.guard):
            os.makedirs(d, exist_ok=True)

    def open_folder(self, path):
        """Python makes a temporary folder that only its maker may read; give it the rights of
        the folder it is in."""
        if self.owns_units():
            self._icacls(path, "/reset", "/T", "/C")

    def open_files(self, paths):
        """The folder's access list must name nobody but administrators, Windows and the core."""
        if not self.owns_units():
            return []
        rc, out = self.run([os.path.join(api.system_dir(), "WindowsPowerShell", "v1.0",
                                         "powershell.exe"), "-NoProfile", "-NonInteractive",
                            "-Command", "(Get-Acl -LiteralPath $args[0]).Access | ForEach-Object "
                            "{ $_.IdentityReference.Translate("
                            "[Security.Principal.SecurityIdentifier]).Value }".replace(
                                "$args[0]", "'" + self.paths.data.replace("'", "''") + "'")])
        who = set(out.split())
        if rc != 0 or not who:
            return [f"the access rights of {self.paths.data} cannot be read"]
        if who - {api.SYSTEM_SID, api.ADMINS_SID}:
            return [f"others may read {self.paths.data} (run: proxyctl init)"]
        return []

    # ----- commands -----

    def run(self, cmd, input=None, timeout=30):
        """`env` at the front, with -i, -u NAME and NAME=VALUE, is done here: Windows has none."""
        cmd, env = self._environment(list(cmd))
        program = cmd[0] if os.path.isabs(cmd[0]) else self.which(cmd[0])
        if not program:
            return 127, ""
        try:
            r = subprocess.run([program, *cmd[1:]], input=input, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=timeout, env=env,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except FileNotFoundError:
            return 127, ""
        except subprocess.TimeoutExpired:
            return 124, ""
        return r.returncode, r.stdout

    @staticmethod
    def _environment(cmd):
        if cmd[0] != "env":
            return cmd, None
        env, cmd = {k.upper(): v for k, v in os.environ.items()}, cmd[1:]
        while cmd:
            if cmd[0] == "-i":       # a program needs these to start at all
                env = {k: v for k, v in env.items() if k in (
                    "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "PATH", "PATHEXT", "TEMP", "TMP",
                    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA")}
            elif cmd[0] == "-u":
                env.pop(cmd[1].upper(), None)
                cmd = cmd[1:]
            elif "=" in cmd[0]:
                name, _, value = cmd[0].partition("=")
                if name.upper() != "PATH":           # a Linux path is of no use
                    env[name.upper()] = value
            else:
                break
            cmd = cmd[1:]
        return cmd, env

    def which(self, name):
        return shutil.which(name)

    def interactive(self, cmd):
        program = self.which(cmd[0])
        if not program:
            return 127
        code = super().interactive([program, *cmd[1:]])
        if label(os.path.basename(program)).lower() == "notepad" and sys.stdin.isatty():
            # Notepad of Windows 11 can give the terminal back before the file is closed.
            input("Save the file in Notepad, close it, then press Enter here: ")
        return code

    # ----- services -----

    def _unit(self, unit):
        try:
            with open(os.path.join(self.paths.units, unit), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _text(self, name, kind, **more):
        more.setdefault("log", os.path.join(self.paths.logs, label(name).split("-", 1)[1] + ".log"))
        return json.dumps({"name": label(name), "kind": kind, "account": SYSTEM, "start": "auto",
                           "depends": [], **more}, indent=1) + "\n"

    def install_unit(self, name, text):
        path, service = os.path.join(self.paths.units, name), label(name)
        same = False
        with contextlib.suppress(FileNotFoundError), open(path, encoding="utf-8") as f:
            same = f.read() == text
        if same and (not self.owns_units() or self.services.start_type(service) is not None):
            return False
        unit = json.loads(text)
        write_atomic(path, text)
        if self.owns_units():
            command = subprocess.list2cmdline([
                sys.executable, "-X", "utf8", "-m", "proxyctl.platform.win_services", path])
            self.services.install(service, TITLES.get(service, service), command,
                                  unit["account"], ws.DEMAND, unit["depends"])
        return True

    @staticmethod
    def _is_me(service):
        """True inside the service itself, which must not stop itself half way."""
        return os.environ.get("PROXYCTL_JOB") == service

    def service(self, action, name, no_block=False):
        if action not in ("start", "stop", "restart", "enable", "disable", "reset-failed"):
            raise ValueError(action)
        s, service = self.services, label(name)
        if action == "reset-failed" or not self.owns_units():
            return True
        if action == "enable":
            return s.set_start(service, ws.AUTO)
        if action == "disable":
            gone = s.delete(service)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.paths.units, name))
            return gone
        if self._is_me(service):
            return True
        if action == "stop":
            return s.stop(service)
        if action == "restart" and not s.stop(service):
            return False
        return s.start(service, wait=not no_block)

    def is_active(self, name):
        got = self.services.status(label(name)) if self.owns_units() else None
        return got is not None and got[0] == ws.RUNNING

    def is_enabled(self, name):
        if not self.owns_units():
            return os.path.exists(os.path.join(self.paths.units, name))
        return self.services.start_type(label(name)) == ws.AUTO

    def is_failed(self, name):
        got = self.services.status(label(name)) if self.owns_units() else None
        return got is not None and (got[0] == ws.PAUSED or (got[0] == ws.STOPPED
                                                            and got[1] not in (0, 1077)))

    def daemon_reload(self):
        """Nothing to do: a service reads its unit when it starts."""

    def comes_back(self, unit):
        return (self._unit(unit) or {}).get("kind") == "keep"

    def how_to_look(self, unit):
        return f"Get-Service {label(unit) if '.' in unit else unit}"

    def core_unit(self, core, settings):
        return self._text(core.service, "keep", argv=core.run_command(self.paths.core_config),
                          env={"XRAY_LOCATION_ASSET": self.paths.geo},
                          account="NT SERVICE\\" + CORE,
                          log=os.path.join(self.paths.logs, "core", "core.log"))

    def update_units(self, argv, interval):
        return [(UPDATE, self._text(UPDATE, "every", seconds=3600,
                                    argv=[*argv, "update", "--scheduled"]))]

    def mirror_units(self, cmd, name, db):
        unit = f"proxyctl-source-{name}.path"
        return [(unit, self._text(unit, "watch", files=[db, db + "-wal"],
                                  argv=[*cmd, "-q", "source", "sync", name],
                                  log=os.path.join(self.paths.logs, "source.log")))]

    # ----- the temporary core of `test` -----

    def test_core(self, cmd, cwd, env, ids):
        """It runs as the administrator, whom guard's rules do not let out; let the program out
        while it runs. Only administrators and the core's account can start that file."""
        if self.owns_units() and self.is_root():
            win_wfp.let_out(cmd[0])
        return subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_core_ended(self, cmd):
        if self.owns_units() and self.is_root():
            win_wfp.not_out(cmd[0])

    # ----- logs and sockets -----

    def unit_log(self, unit, since):
        return log_since((self._unit(unit) or {}).get("log") or "", since)

    def listening(self):
        return api.listening()

    # ----- tools -----

    def learn_roots(self, url, proxy):
        """Windows fetches a certificate authority when one of its own programs first meets it,
        and Python only knows those that are there already. Its curl is such a program."""
        curl = os.path.join(api.system_dir(), "curl.exe")
        if not os.path.exists(curl):
            return False
        self.run([curl, "-s", "-o", "NUL", "-I", "--max-time", "10",
                  *(["-x", proxy] if proxy else []), url], timeout=15)
        return True

    def git_configs(self):
        """The system-wide file of Git for Windows."""
        git = self.which("git")
        if not git:
            return []
        rc, out = self.run([git, "--exec-path"])          # ...\mingw64\libexec\git-core
        top = os.path.abspath(os.path.join(out.strip(), "..", "..", "..")) if rc == 0 else ""
        return [os.path.join(top, "etc", "gitconfig")] if os.path.isdir(
            os.path.join(top, "etc")) else []

    def variables(self):
        """The machine's own environment variables that are about a proxy: {name: value}."""
        return {n: api.read_value(api.winreg.HKEY_LOCAL_MACHINE, api.ENVIRONMENT, n)
                for n in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")}

    def set_variables(self, values):
        """{name: (value, type) or None}"""
        api.change_values(api.winreg.HKEY_LOCAL_MACHINE, api.ENVIRONMENT, values)
        api.tell_environment()

    def desktop_user(self):
        """(name, SID) of whose settings the system proxy is part."""
        return api.desktop_user()[:2]

    def user_proxy(self, sid, names):
        """{name: (value, type) or None} from a user's proxy settings; None when that user is not
        signed in."""
        path = sid + "\\" + api.PROXY
        try:
            api.winreg.OpenKey(api.winreg.HKEY_USERS, path).Close()
        except OSError:
            return None
        return {n: api.read_value(api.winreg.HKEY_USERS, path, n) for n in names}

    def set_user_proxy(self, sid, values):
        api.change_values(api.winreg.HKEY_USERS, sid + "\\" + api.PROXY, values)
        api.tell_proxy()

    def v2rayn_db(self):
        """v2rayN keeps its data next to the program, or in the user's folder when it may not
        write there. The program can be anywhere, so a running one is asked first."""
        found = api.running_program("v2rayN.exe")
        places = [os.path.dirname(found)] if found else []
        places.append(os.path.join(api.desktop_user()[2], "AppData", "Local", "v2rayN"))
        for place in places:
            if os.path.isfile(os.path.join(place, V2RAYN)):
                return os.path.join(place, V2RAYN)
        from proxyctl.sources.v2rayn import SourceError
        raise SourceError("no v2rayN database found; start v2rayN and try again, or give it with "
                          "--db PATH (guiConfigs\\guiNDB.db in v2rayN's folder)")

    # ----- guard -----

    def guard(self):
        from proxyctl.guard.windows import WinGuard
        return WinGuard(self)

    def _filters(self, path):
        from proxyctl.guard import wfp
        with open(path, encoding="utf-8") as f:
            return wfp.load(f.read())

    def firewall_check(self, ruleset_path):
        win_wfp.check(self._filters(ruleset_path))
        return True

    def firewall_apply(self, ruleset_path):
        win_wfp.apply(self._filters(ruleset_path))
        return True

    def firewall_remove(self, table=None):
        return win_wfp.remove()

    def firewall_loaded(self):
        return win_wfp.loaded()

    def firewall_close(self, addresses):
        try:
            return win_wfp.close(addresses)
        except PlatformError:
            return False

    def firewall_closed(self):
        return win_wfp.closed()

    def reload(self, name):
        return self.services.reload(label(name))

    # ----- timers -----

    def timer_start(self, unit, seconds, argv):
        """A service that waits and then runs argv; see Host.do_wait()."""
        name = unit + ".service"
        self.service("stop", name)
        self.install_unit(name, self._text(
            name, "wait", start="demand", seconds=int(seconds), end=int(time.time() + seconds),
            argv=list(argv), log=os.path.join(self.paths.logs, "guard.log")))
        return self.services.start(label(name)) and self.is_active(name)

    def timer_stop(self, unit):
        self.service("stop", unit + ".service")

    def timer_active(self, unit):
        return self.is_active(unit + ".service")
