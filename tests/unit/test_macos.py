"""The macOS backend and its tools under a temporary root, with a fake launchd and fake network
settings, so they run on any system. The real ones are tested by tests/macos/e2e.py."""
import contextlib
import copy
import io
import json
import os
import plistlib
import tempfile
import time
import unittest
from unittest import mock

from proxyctl import autoupdate, cores, package, settings, tools
from proxyctl.cli import main
from proxyctl.model import State
from proxyctl.pipeline import Context
from proxyctl.platform import Paths, PlatformError, macos, macos_prefs
from proxyctl.store import Store
from proxyctl.tools.base import OFF, ON, STALE, ToolError
from proxyctl.tools.system_proxy import exceptions
from tests.unit import fake_pf as pf_module

CORE = "proxyctl-core.service"
OURS = {"HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 10808}


class FakeMac(macos.MacPlatform):
    """launchd and git as dictionaries; everything else is the real backend."""

    def __init__(self, paths=None):
        super().__init__(paths)
        self.calls = []
        self.jobs = {}              # label -> has a process
        self.off = set()            # labels turned off with `launchctl disable`
        self.git = {}               # (file, key) -> value
        self.nets = {}              # what proxy_services() answers
        self.up = True              # the proxy port answers
        self.answers = {"xcode-select": (0, ""), "visudo": (0, "")}
        self.pf = pf_module.FakePf()
        self.dns = ["192.0.2.1"]    # the network's DNS servers
        self.port_53 = True         # free
        self.left = None            # what dns_back() says
        self.inside = None          # the job that is running this

    def owns_units(self):
        return True

    def user_ids(self, name):
        return os.getuid(), os.getgid()

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        return self.up

    def run(self, cmd, input=None, timeout=30):
        self.calls.append(tuple(cmd))
        if cmd[0] == "launchctl":
            return self.launchctl(*cmd[1:])
        if "pfctl" in cmd[-1] or cmd[0] == "pfctl":
            return self.pf.run(cmd)
        if cmd[0] == "scutil":
            return self.answers.get("scutil", (0, ""))
        if cmd[0] == "git":
            return self.git_config(cmd[3], *cmd[4:])
        return self.answers.get(cmd[0], (127, ""))

    def launchctl(self, action, *args):
        job = args[-1].rsplit("/", 1)[-1].removesuffix(".plist")
        if action == "bootstrap":
            if job in self.jobs or job in self.off:
                return 5, ""
            self.jobs[job] = job in ("proxyctl.core", "proxyctl.dns", "proxyctl.guard-revert")
            if job == "proxyctl.dns":
                self.dns_runs()
        elif action == "bootout":
            assert job != self.inside, "launchd kills the job that unloads itself"
            return (0, "") if self.jobs.pop(job, None) is not None else (3, "")
        elif action == "print":
            if job not in self.jobs:
                return 113, ""
            return 0, "x = {\n" + ("\tpid = 77\n" if self.jobs[job] else "") + "}\n"
        elif action == "print-disabled":
            return 0, "".join(f'\t"{j}" => disabled\n' for j in self.off)
        elif action == "enable":
            self.off.discard(job)
        elif action == "kill":
            self.dns_runs()
        return 0, ""

    @contextlib.contextmanager
    def as_job(self, name, directory):
        """Run something the way launchd runs a job."""
        with open(os.path.join(directory, name + ".plist"), "rb") as f:
            env = plistlib.load(f).get("EnvironmentVariables", {})
        self.inside = name
        try:
            with mock.patch.dict(os.environ, env):
                yield
        finally:
            self.inside = None

    def dns_runs(self):
        """The DNS job took its config, as its record says."""
        from proxyctl.guard import macos as mac_guard
        with open(os.path.join(self.paths.guard, "dns.json")) as f:
            loaded = mac_guard._digest(f.read())
        with open(mac_guard.record_path(self.paths), "w") as f:
            json.dump({"keys": {}, "loaded": loaded}, f)

    def network_dns(self):
        return list(self.dns)

    def dns_back(self, path):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        return self.left

    def dns_port_free(self):
        return self.port_53

    def git_config(self, file, *args):
        if args[0] == "--get":
            v = self.git.get((file, args[1]))
            return (0, v + "\n") if v else (1, "")
        if args[0] == "--unset":
            self.git.pop((file, args[1]), None)
        else:
            os.makedirs(os.path.dirname(file), exist_ok=True)
            open(file, "a").close()
            self.git[(file, args[0])] = args[1]
        return 0, ""

    def proxy_services(self):
        return copy.deepcopy(self.nets)

    def change_proxies(self, changes):
        for i, keys in changes.items():
            name, now, here = self.nets[i]
            self.nets[i] = (name, macos_prefs.merged(now, keys), here)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.plat = FakeMac(Paths(self.root))
        self.ctx = self.context()

    def context(self, text=""):
        paths, s = self.plat.paths, settings.loads(text)
        return Context(paths, s, self.plat, cores.get("xray", paths),
                       Store(paths.state, paths.lock), say=lambda *a: None, wait_seconds=0,
                       settle_seconds=0)

    def path(self, rel):
        return os.path.join(self.root, rel)

    def write(self, rel, text, mode=0o644):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "w") as f:
            f.write(text)
        os.chmod(self.path(rel), mode)

    def text(self, rel):
        with open(self.path(rel)) as f:
            return f.read()

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("proxyctl.cli.common.current_platform", lambda paths: self.plat), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, "--no-color", *argv])
        return rc, out.getvalue() + err.getvalue()

    def files(self):
        return sorted(os.path.join(d, f) for d, _dirs, fs in os.walk(self.root) for f in fs)


class PlacesTest(Base):
    def test_paths_and_labels(self):
        p = macos.MacPlatform(Paths("/tmp/r")).paths
        self.assertEqual(p.state, "/tmp/r/var/lib/proxyctl/state.json")
        self.assertEqual(p.lock, "/tmp/r/var/run/proxyctl/lock")
        self.assertEqual(p.units, "/tmp/r/Library/LaunchDaemons")
        self.assertEqual(macos.label(CORE), "proxyctl.core")
        self.assertEqual(macos.label(autoupdate.TIMER), "proxyctl.update")

    def test_release_files(self):
        core = self.ctx.core
        self.assertEqual(core.release_asset("arm64", "macos"), "Xray-macos-arm64-v8a.zip")
        self.assertEqual(core.release_asset("x86_64", "macos"), "Xray-macos-64.zip")
        self.assertIsNone(core.release_asset("riscv64", "macos"))

    def test_another_root_touches_no_job(self):
        self.plat.owns_units = lambda: False
        self.plat.install_unit(CORE, self.plat.core_unit(self.ctx.core, self.ctx.settings))
        self.assertTrue(self.plat.service("restart", CORE))
        self.assertFalse(self.plat.is_active(CORE))
        self.assertEqual(self.plat.calls, [])


class JobTest(Base):
    def install(self):
        return self.plat.install_unit(CORE, self.plat.core_unit(self.ctx.core, self.ctx.settings))

    def test_core_job(self):
        self.assertTrue(self.install())
        self.assertFalse(self.install())
        with open(self.path("Library/LaunchDaemons/proxyctl.core.plist"), "rb") as f:
            job = plistlib.load(f)
        self.assertEqual(job["Label"], "proxyctl.core")
        self.assertEqual(job["UserName"], "_proxyctl")
        self.assertEqual(job["ProgramArguments"][1:], ["run", "-c", self.plat.paths.core_config])
        self.assertEqual(os.stat(job["StandardOutPath"]).st_mode & 0o777, 0o640)
        self.assertTrue(self.plat.comes_back(CORE))

    def test_restart_loads_again(self):
        self.install()
        self.assertTrue(self.plat.is_enabled(CORE))       # so nobody calls enable
        for _ in range(2):
            self.assertTrue(self.plat.service("restart", CORE))
            self.assertTrue(self.plat.is_active(CORE))
        self.assertIn("proxyctl.logs", self.plat.jobs)
        self.plat.service("stop", CORE)
        self.assertFalse(self.plat.is_active(CORE))
        self.assertTrue(self.plat.is_enabled(CORE))
        self.plat.service("disable", CORE)
        self.assertFalse(self.plat.is_enabled(CORE))
        self.assertEqual((self.plat.jobs, self.files()),
                         ({}, [self.path("var/log/proxyctl/core.log")]))

    def test_switched_off_by_launchctl(self):
        self.install()
        self.plat.off.add("proxyctl.core")
        self.assertFalse(self.plat.is_enabled(CORE))
        self.plat.service("enable", CORE)
        self.assertTrue(self.plat.is_enabled(CORE))

    def test_update_job(self):
        autoupdate.sync(self.ctx)
        self.assertEqual(self.plat.jobs, {"proxyctl.update": False})
        self.assertTrue(self.plat.is_active(autoupdate.TIMER))
        with mock.patch.dict(os.environ, PROXYCTL_JOB="proxyctl.update"):
            autoupdate.switch(self.ctx, False)     # inside the job: it must not unload itself
            autoupdate.sync(self.ctx)
        self.assertIn("proxyctl.update", self.plat.jobs)
        self.assertFalse(self.plat.is_enabled(autoupdate.TIMER))
        autoupdate.sync(self.ctx)
        self.assertEqual(self.plat.jobs, {})

    def test_update_due(self):
        self.assertTrue(self.plat.update_due("daily"))
        self.plat.update_done()
        self.assertFalse(self.plat.update_due("hourly"))
        old = time.time() - 24 * 3600
        os.utime(self.plat._stamp, (old, old))
        self.assertTrue(self.plat.update_due("daily"))
        self.assertFalse(self.plat.update_due("weekly"))

    def test_log_since(self):
        now = int(time.time())
        lines = [time.strftime("%Y/%m/%d %H:%M:%S", time.localtime(now + s)) + f".5 line {s}"
                 for s in (-10, 0, 5)]
        self.write("var/log/proxyctl/core.log", "\n".join([*lines, "no time"]) + "\n")
        self.assertEqual(self.plat.unit_log(CORE, now), "\n".join([*lines[1:], "no time"]))
        self.assertIsNone(self.plat.unit_log(autoupdate.TIMER, now))

    def test_listening(self):
        self.plat.answers["netstat"] = (0, """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.10808        *.*                    LISTEN
tcp6       0      0  ::1.10809              *.*                    LISTEN
tcp4       0      0  *.22                   *.*                    LISTEN
tcp4       0      0  192.0.2.7.50000        198.51.100.9.443       ESTABLISHED
""")
        self.assertEqual(self.plat.listening(), [("127.0.0.1", 10808), ("::1", 10809), ("*", 22)])


class NotHereTest(Base):
    def test_others_change_nothing(self):
        for argv in (["migrate", "plan"], ["bundle", "create", "x.tar"],
                     ["source", "add", "v2rayn", "--sync"], ["tools", "on", "apt"],
                     ["guard", "wrap", "v2rayn", "--user", "alice"]):
            self.assertEqual(self.cli(*argv)[0], 1, argv)
        self.assertEqual((self.files(), self.plat.calls), ([], []))

    def test_linux_tools(self):
        self.ctx.store.save(State())
        self.assertEqual([r["name"] for r in json.loads(self.cli("tools", "list", "--json")[1])],
                         list(tools.names("macos")))
        self.assertNotIn("apt", tools.names("macos"))
        self.assertNotIn("system-proxy", tools.names("linux"))


class SystemProxyTest(Base):
    def setUp(self):
        super().setUp()
        self.plat.nets = {
            "A": ("Wi-Fi", {"ExceptionsList": ["*.local", "169.254/16"], "FTPPassive": 1}, True),
            "B": ("Ethernet", {"HTTPEnable": 0, "HTTPProxy": "192.0.2.1", "HTTPPort": 3128,
                               "HTTPUser": "someone", "ProxyAutoConfigEnable": 1,
                               "ProxyAutoConfigURLString": "http://192.0.2.1/x.pac"}, True),
            "C": ("New", {}, True),
            "D": ("Elsewhere", {"HTTPEnable": 0}, False)}
        self.before = copy.deepcopy(self.plat.nets)

    def tool(self):
        return tools.get(self.ctx, "system-proxy")

    def test_on_and_back(self):
        self.tool().on()
        for i in "ABC":
            now = self.plat.nets[i][1]
            self.assertEqual({k: now[k] for k in OURS}, OURS)
            self.assertEqual((now["SOCKSPort"], now["HTTPSProxy"]), (10808, "127.0.0.1"))
            self.assertNotIn("HTTPUser", now)
        self.assertEqual(self.plat.nets["B"][1]["ProxyAutoConfigEnable"], 0)
        self.assertNotIn("ProxyAutoConfigEnable", self.plat.nets["A"][1])
        self.assertEqual(self.plat.nets["A"][1]["ExceptionsList"][:3],
                         ["*.local", "169.254/16", "localhost"])
        self.assertEqual(self.plat.nets["D"], self.before["D"])
        self.assertEqual(self.tool().state()[0], ON)
        self.tool().on()
        self.tool().off()
        self.assertEqual(self.plat.nets, self.before)
        self.assertEqual(self.tool().state()[0], OFF)
        self.assertEqual(self.tool().record(), {})

    def test_back_after_the_port_changed(self):
        self.tool().on()
        self.ctx.settings.proxy.port = 10999
        self.assertEqual(self.tool().state()[0], STALE)
        self.tool().on()
        self.assertEqual(self.tool().state()[0], ON)
        self.tool().off()
        self.assertEqual(self.plat.nets, self.before)

    def test_switched_off_by_hand_still_goes_back(self):
        self.tool().on()
        self.plat.nets["A"][1]["HTTPEnable"] = 0
        self.assertEqual(self.tool().state()[0], STALE)
        self.tool().off()
        self.assertEqual(self.plat.nets, self.before)

    def test_a_foreign_proxy_stays(self):
        self.tool().on()
        self.plat.nets["A"][1].update(HTTPProxy="192.0.2.9")
        mine = copy.deepcopy(self.plat.nets["A"])
        self.assertIn("Wi-Fi", self.tool().off())
        self.assertEqual(self.plat.nets["A"], mine)
        self.assertEqual(self.plat.nets["B"], self.before["B"])

    def test_a_new_or_lost_service(self):
        self.tool().on()
        self.plat.nets["E"] = ("USB", {}, True)
        del self.plat.nets["C"]
        self.assertEqual(self.tool().state()[0], STALE)
        self.tool().on()
        self.assertEqual(self.tool().state()[0], ON)
        self.tool().off()
        self.assertEqual(self.plat.nets["E"][1], {})
        self.assertEqual(self.plat.nets["A"], self.before["A"])

    def test_nothing_listens(self):
        self.plat.up = False
        with self.assertRaises(ToolError):
            self.tool().on()
        self.assertEqual(self.plat.nets, self.before)

    def test_recorded_before_the_change(self):
        with mock.patch.object(self.plat, "change_proxies", side_effect=PlatformError("no")), \
                self.assertRaises(ToolError):
            self.tool().on()
        self.assertEqual(set(self.tool().record()["before"]), set("ABC"))
        self.tool().off()
        self.assertEqual(self.plat.nets, self.before)

    def test_package_remove_restores(self):
        self.tool().on()
        lines = package.remove(self.ctx)
        self.assertEqual(self.plat.nets, self.before)
        self.assertFalse([x for x in lines if "guard off" in x or "apt" in x], lines)

    def test_exceptions(self):
        self.assertEqual(exceptions("localhost,::1,.lan,10.0.0.0/8,example.org"),
                         ["localhost", "::1", "*.lan", "10.0.0.0/8", "example.org",
                          "*.example.org"])

    def test_reading_the_preferences_file(self):
        self.write("p.plist", plistlib.dumps({
            "CurrentSet": "/Sets/S1",
            "Sets": {"S1": {"Network": {"Service": {"A": {"__LINK__": "/NetworkServices/A"}}}}},
            "NetworkServices": {"A": {"UserDefinedName": "Wi-Fi", "Proxies": {"HTTPEnable": 1}},
                                "B": {}}}).decode())
        self.assertEqual(macos_prefs.services(self.path("p.plist")),
                         {"A": ("Wi-Fi", {"HTTPEnable": 1}, True), "B": ("B", {}, False)})


class FileToolsTest(Base):
    def test_shell(self):
        profile = "# System-wide .profile\nPATH=x"
        self.write("etc/profile", profile + "\n", 0o444)
        os.makedirs(self.path("etc/sudoers.d"))
        t = tools.get(self.ctx, "shell")
        t.on()
        t.on()
        zshenv = self.text("etc/zshenv")
        self.assertIn("export https_proxy=http://127.0.0.1:10808\n", zshenv)
        self.assertEqual(self.text("etc/profile"), profile + "\n" + zshenv)
        self.assertEqual(os.stat(self.path("etc/profile")).st_mode & 0o777, 0o444)
        self.assertEqual(t.state()[0], ON)
        self.ctx.settings.proxy.port = 10999
        self.assertEqual(t.state()[0], STALE)
        t.off()
        self.assertEqual(self.text("etc/profile"), profile + "\n")
        self.assertFalse(os.path.exists(self.path("etc/zshenv")))
        self.assertFalse(os.path.exists(self.path("etc/sudoers.d/proxyctl")))

    def test_shell_keeps_a_zshenv_that_was_there(self):
        self.write("etc/zshenv", "")
        t = tools.get(self.ctx, "shell")
        t.on()
        t.off()
        self.assertEqual(self.text("etc/zshenv"), "")

    def test_git_of_apple_and_homebrew(self):
        self.write("opt/homebrew/bin/git", "", 0o755)
        self.write("etc/gitconfig", "")
        t = tools.get(self.ctx, "git")
        t.on()
        self.assertEqual({f for f, _k in self.plat.git},
                         {self.path("etc/gitconfig"), self.path("opt/homebrew/etc/gitconfig")})
        self.assertEqual(t.state()[0], ON)
        os.unlink(self.path("opt/homebrew/bin/git"))      # gone since: still cleaned up
        t.off()
        self.assertEqual(self.plat.git, {})
        self.assertTrue(os.path.exists(self.path("etc/gitconfig")))
        self.assertFalse(os.path.exists(self.path("opt/homebrew/etc/gitconfig")))

    def test_git_without_command_line_tools(self):
        self.plat.answers["xcode-select"] = (2, "")
        self.assertFalse(tools.get(self.ctx, "git").installed())

    def test_ssh_uses_the_systems_nc(self):
        with self.assertRaises(ToolError):
            tools.get(self.ctx, "ssh").on()
        self.write("usr/bin/nc", "")
        tools.get(self.ctx, "ssh").on()
        self.assertIn("ProxyCommand /usr/bin/nc -X 5 -x 127.0.0.1:10808 %h %p",
                      self.text("etc/ssh/ssh_config.d/proxyctl.conf"))


if __name__ == "__main__":
    unittest.main()
