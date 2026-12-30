"""The Windows backend and its tools under a temporary root, with a fake service manager, registry
and filter platform, so they run on any system. The real ones are tested by tests/windows/e2e.py."""
import contextlib
import copy
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from proxyctl import autoupdate, cores, settings, sshproxy, tools
from proxyctl.cli import common, main
from proxyctl.model import State
from proxyctl.pipeline import Context
from proxyctl.platform import Paths, win_api, windows
from proxyctl.platform import win_services as ws
from proxyctl.store import Store
from proxyctl.tools.base import OFF, ON, STALE
from proxyctl.tools.windows import exceptions

CORE = "proxyctl-core.service"


class FakeServices:
    """The service manager: {name: [start type, state, account]}."""

    def __init__(self):
        self.all, self.calls, self.on_start, self.inside = {}, [], {}, None

    def install(self, name, display, command, account, start, depends):
        self.calls.append(("install", name))
        old = self.all.get(name)
        self.all[name] = [start, old[1] if old else ws.STOPPED, account]

    def delete(self, name):
        self.calls.append(("delete", name))
        self.all.pop(name, None)
        return True

    def set_start(self, name, start):
        if name in self.all:
            self.all[name][0] = start
        return name in self.all

    def start_type(self, name):
        return self.all[name][0] if name in self.all else None

    def status(self, name):
        return (self.all[name][1], 0, 77) if name in self.all else None

    def start(self, name, wait=True):
        self.calls.append(("start", name))
        if name not in self.all:
            return False
        self.all[name][1] = ws.RUNNING
        self.on_start.get(name, lambda: None)()
        return True

    def stop(self, name):
        assert name != self.inside, "a service must not stop itself half way"
        self.calls.append(("stop", name))
        if name in self.all:
            self.all[name][1] = ws.STOPPED
        return True

    def reload(self, name):
        self.calls.append(("reload", name))
        self.on_start.get(name, lambda: None)()
        return True


class FakeWindows(windows.WindowsPlatform):
    def __init__(self, paths=None):
        super().__init__(paths, FakeServices())
        self.git, self.calls = {}, []
        self.values = {"NO_PROXY": ("example.org", 1)}
        self.user = {"ProxyEnable": (0, 4), "ProxyServer": ("proxy.example.com:3128", 1),
                     "AutoConfigURL": ("http://proxy.example.com/x.pac", 1)}
        self.up = True

    def owns_units(self):
        return True

    def is_root(self):
        return True

    def secure(self):
        self.calls.append("secure")

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        return self.up

    def run(self, cmd, input=None, timeout=30):
        self.calls.append(tuple(cmd))
        return 127, ""

    def git_configs(self):
        return [r"Git/etc/gitconfig"]

    def variables(self):
        return {n: self.values.get(n) for n in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY")}

    @staticmethod
    def _set(where, values):
        for k, v in values.items():
            where.pop(k, None)
            if v is not None:
                where[k] = tuple(v)

    def set_variables(self, values):
        self._set(self.values, values)

    def desktop_user(self):
        return "alice", "S-1-5-21-1"

    def user_proxy(self, sid, names):
        return {n: self.user.get(n) for n in names} if self.user is not None else None

    def set_user_proxy(self, sid, values):
        self._set(self.user, values)

    def test_core_ended(self, cmd):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.plat = FakeWindows(Paths(self.root))
        self.services = self.plat.services
        self.ctx = self.context()

    def context(self, text=""):
        paths, s = self.plat.paths, settings.loads(text)
        return Context(paths, s, self.plat, cores.get("xray", paths),
                       Store(paths.state, paths.lock), say=lambda *a: None, wait_seconds=0,
                       settle_seconds=0)

    def data(self, *parts):
        return os.path.join(self.root, "ProgramData", "proxyctl", *parts)

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("proxyctl.cli.common.current_platform", lambda paths: self.plat), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, "--no-color", *argv])
        return rc, out.getvalue() + err.getvalue()


class PlacesTest(Base):
    def test_paths(self):
        p = self.plat.paths
        self.assertEqual(p.config, self.data("config.toml"))
        self.assertEqual(p.state, self.data("lib", "state.json"))
        self.assertEqual(p.lock, self.data("run", "lock"))
        self.assertEqual(p.units, self.data("services"))
        self.assertEqual(p.guard, self.data("lib", "guard"))
        self.assertEqual(p.program[-2:], ("--root", self.root))

    def test_release_files(self):
        core = self.ctx.core
        self.assertEqual(core.binary_name, "xray.exe")
        self.assertEqual(core.release_asset("AMD64", "windows"), "Xray-windows-64.zip")
        self.assertEqual(core.release_asset("ARM64", "windows"), "Xray-windows-arm64-v8a.zip")

    def test_service_account(self):
        # Windows's own TrustedInstaller, whose SID is documented
        self.assertEqual(win_api.service_sid("TrustedInstaller"), "S-1-5-80-956008885-3418522649-"
                         "1831038044-1853292631-2271478464")


class ServiceTest(Base):
    def install(self):
        return self.plat.install_unit(CORE, self.plat.core_unit(self.ctx.core, self.ctx.settings))

    def test_core(self):
        self.assertTrue(self.install())
        self.assertFalse(self.install())
        with open(self.data("services", CORE)) as f:
            unit = json.load(f)
        self.assertEqual((unit["kind"], unit["account"]), ("keep", r"NT SERVICE\proxyctl-core"))
        self.assertEqual(unit["argv"][1:], ["run", "-c", self.plat.paths.core_config])
        self.assertEqual(self.services.all, {"proxyctl-core": [
            ws.DEMAND, ws.STOPPED, r"NT SERVICE\proxyctl-core"]})
        self.assertTrue(self.plat.comes_back(CORE))
        self.assertFalse(self.plat.is_enabled(CORE))
        self.plat.service("enable", CORE)
        self.assertTrue(self.plat.is_enabled(CORE))
        self.plat.service("restart", CORE)
        self.assertTrue(self.plat.is_active(CORE))
        self.services.all["proxyctl-core"][1] = ws.PAUSED      # the program is down
        self.assertFalse(self.plat.is_active(CORE))
        self.assertTrue(self.plat.is_failed(CORE))
        self.plat.service("disable", CORE)
        self.assertEqual((self.services.all, os.listdir(self.data("services"))), ({}, []))

    def test_a_deleted_service_is_made_again(self):
        self.install()
        self.services.all.clear()
        self.assertTrue(self.install())
        self.assertIn("proxyctl-core", self.services.all)

    def test_update_service_does_not_stop_itself(self):
        autoupdate.sync(self.ctx)
        self.assertEqual(self.services.all["proxyctl-update"][:2], [ws.AUTO, ws.RUNNING])
        self.services.inside = "proxyctl-update"
        with mock.patch.dict(os.environ, PROXYCTL_JOB="proxyctl-update"):
            self.assertTrue(self.plat.service("restart", autoupdate.TIMER))

    def test_another_root_touches_no_service(self):
        self.plat.owns_units = lambda: False
        self.install()
        self.assertTrue(self.plat.service("restart", CORE))
        self.assertFalse(self.plat.is_active(CORE))
        self.assertEqual((self.services.calls, self.services.all), ([], {}))

    def test_env_words_are_done_here(self):
        env = windows.WindowsPlatform._environment
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "x", "SYSTEMROOT": "w"}, clear=True):
            self.assertEqual(env(["git", "x"]), (["git", "x"], None))
            self.assertEqual(env(["env", "-u", "https_proxy", "A=b=c", "git", "x=y"]),
                             (["git", "x=y"], {"SYSTEMROOT": "w", "A": "b=c"}))
            self.assertEqual(env(["env", "-i", "PATH=/bin", "z"]), (["z"], {"SYSTEMROOT": "w"}))

    def test_messages_have_no_sudo(self):
        with mock.patch.object(common, "WINDOWS", True):
            self.assertEqual(common.for_here("run: sudo proxyctl init"), "run: proxyctl init")
        self.assertIn("administrator", self.plat.root_hint)

    def test_not_here(self):
        for argv in (["migrate", "plan"], ["bundle", "create", "x.tar"], ["tools", "on", "apt"],
                     ["guard", "wrap", "v2rayn", "--user", "alice"]):
            self.assertEqual(self.cli(*argv)[0], 1, argv)
        self.assertEqual(self.services.calls, [])


class HostTest(unittest.TestCase):
    """The program behind the services, without a service manager."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = os.path.join(self.tmp.name, "log")
        self.states = []

    def host(self, kind, code="", **unit):
        h = ws.Host({"kind": kind, "log": self.log, "argv": [sys.executable, "-c", code], **unit},
                    lambda state, code=0: self.states.append(state))
        self.addCleanup(h.log.file.close)
        return h

    def text(self):
        with open(self.log) as f:
            return f.read()

    def test_keep_starts_again(self):
        h = self.host("keep", "print('up')", again=0.01)
        t = threading.Thread(target=h.run)
        t.start()
        end = time.monotonic() + 20
        while self.text().count("up") < 2 and time.monotonic() < end:
            time.sleep(0.05)
        h.stopping.set()
        t.join(10)
        self.assertFalse(t.is_alive())
        self.assertEqual(self.states[:3], [ws.RUNNING, ws.PAUSED, ws.RUNNING])

    def test_stop_ends_the_program(self):
        h = self.host("once", "import time; time.sleep(60)")
        threading.Timer(0.3, h.stopping.set).start()
        t = time.monotonic()
        self.assertEqual(h.run(), 0)
        self.assertLess(time.monotonic() - t, 20)

    def test_trial_ends_with_the_command(self):
        with mock.patch("proxyctl.guard.windows.emergency_off") as off:
            self.host("wait", "print('back')", seconds=0, end=time.time() + 99).run()
        off.assert_not_called()

    def test_trial_ends_by_the_clock_and_without_the_command(self):
        """The PC slept, and proxyctl does not start."""
        with mock.patch("proxyctl.guard.windows.emergency_off", return_value=["x"]) as off:
            self.host("wait", "raise SystemExit(1)", seconds=999, end=time.time() - 1).run()
        off.assert_called_once()
        self.assertIn("giving the network back without it", self.text())

    def test_trial_ends_when_the_command_hangs(self):
        with mock.patch("proxyctl.guard.windows.emergency_off", return_value=[]) as off, \
                mock.patch.object(ws, "LIMIT", 0.3):
            self.host("wait", "import time; time.sleep(60)", seconds=0, end=0).run()
        off.assert_called_once()

    def test_kept_trial_does_nothing(self):
        h = self.host("wait", seconds=999, end=time.time() + 999)
        h.stopping.set()
        with mock.patch("proxyctl.guard.windows.emergency_off") as off:
            self.assertEqual(h.run(), 0)
        off.assert_not_called()

    def test_long_log(self):
        log = ws.Log(self.log)
        with mock.patch.object(ws, "MAX_LOG", 100), mock.patch.object(ws, "KEEP_LOG", 20):
            log.write(b"x" * 90 + b"0123456789\n")
            log.write(b"after\n")
        self.assertEqual(self.text(), "after\n")
        self.assertEqual(os.path.getsize(self.log + ".old"), 20)
        log.file.close()


class ToolsTest(Base):
    def tool(self, name):
        return tools.get(self.ctx, name)

    def test_which_tools(self):
        self.assertEqual(sorted(tools.names("windows")), ["git", "shell", "ssh", "system-proxy"])

    def test_shell(self):
        before = dict(self.plat.values)
        t = self.tool("shell")
        self.assertEqual(t.state()[0], OFF)
        t.on()
        t.on()
        self.assertEqual(t.state()[0], ON)
        self.assertEqual(self.plat.values["HTTPS_PROXY"][0], "http://127.0.0.1:10808")
        self.ctx = self.context("[proxy]\nport = 20808\n")
        self.assertEqual(self.tool("shell").state()[0], STALE)
        self.tool("shell").on()
        self.tool("shell").off()
        self.assertEqual(self.plat.values, before)
        self.assertEqual(self.tool("shell").record(), {})

    def test_system_proxy(self):
        before = copy.deepcopy(self.plat.user)
        t = self.tool("system-proxy")
        t.on()
        self.assertEqual(t.state()[0], ON)
        self.assertEqual((self.plat.user["ProxyEnable"][0], self.plat.user["ProxyServer"][0]),
                         (1, "127.0.0.1:10808"))
        self.assertNotIn("AutoConfigURL", self.plat.user)
        t.off()
        self.assertEqual(self.plat.user, before)

    def test_what_somebody_changed_stays(self):
        t = self.tool("system-proxy")
        t.on()
        self.plat.user["ProxyServer"] = ("other.example.com:1", 1)
        self.assertIn("ProxyServer", t.off())
        self.assertEqual(self.plat.user["ProxyServer"][0], "other.example.com:1")
        self.assertEqual(self.plat.user["ProxyEnable"][0], 0)

    def test_system_proxy_needs_a_running_proxy(self):
        self.plat.up = False
        before = copy.deepcopy(self.plat.user)
        with self.assertRaises(tools.ToolError):
            self.tool("system-proxy").on()
        self.assertEqual(self.plat.user, before)

    def test_exceptions(self):
        self.assertEqual(exceptions("localhost,127.0.0.0/8,::1,192.168.0.0/16,172.16.0.0/15,.local,"
                                    "corp.example,192.0.2.7"), [
            "localhost", "127.*", "[::1]", "192.168.*", "172.16.*", "172.17.*", "*.local",
            "corp.example", "*.corp.example", "192.0.2.7", "<local>"])

    def test_ssh(self):
        there, absent = os.path.join(self.root, "a"), os.path.join(self.root, "b")
        with open(there, "w", newline="") as f:
            f.write("Host x\r\n  User y\r\n")
        t = self.tool("ssh")
        t._files = lambda: {"one": "/a", "two": "/b"}
        t.on()
        t.on()
        self.assertEqual(t.state()[0], ON)
        with open(there, newline="") as f:
            text = f.read()
        self.assertEqual(text.count("ProxyCommand"), 1)
        self.assertLess(text.index("Host *\n"), text.index("Host x\r\n"))
        t.off()
        with open(there, newline="") as f:
            self.assertEqual(f.read(), "Host x\r\n  User y\r\n")
        self.assertFalse(os.path.exists(absent))


class V2raynTest(Base):
    def test_mirror_is_a_service(self):
        self.ctx.store.save(State())
        unit, text = self.plat.mirror_units(["proxyctl"], "v2rayn", r"C:\x\guiNDB.db")[0]
        self.assertEqual(unit, "proxyctl-source-v2rayn.path")
        self.assertEqual(json.loads(text)["files"], [r"C:\x\guiNDB.db", r"C:\x\guiNDB.db-wal"])


class SshProxyTest(unittest.TestCase):
    def test_relay(self):
        """A CONNECT proxy that then says what it gets, backwards."""
        with socket.create_server(("127.0.0.1", 0)) as server:
            asked = []

            def serve():
                conn, _ = server.accept()
                with conn:
                    head = b""
                    while b"\r\n\r\n" not in head:
                        head += conn.recv(1000)
                    asked.append(head.split(b"\r\n")[0])
                    conn.sendall(b"HTTP/1.1 200 OK\r\n\r\nhello\n")
                    conn.sendall(conn.recv(1000)[::-1])
            threading.Thread(target=serve, daemon=True).start()
            r = subprocess.run([sys.executable, "-m", "proxyctl.sshproxy", "127.0.0.1",
                                str(server.getsockname()[1]), "example.com", "22"], input=b"abc",
                               capture_output=True, timeout=30,
                               env={**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(
                                   os.path.abspath(sshproxy.__file__)))})
        self.assertEqual(r.stdout, b"hello\ncba")
        self.assertEqual(asked, [b"CONNECT example.com:22 HTTP/1.1"])


if __name__ == "__main__":
    unittest.main()
