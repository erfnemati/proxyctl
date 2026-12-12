"""The tools under a temporary root with a fake platform: on, status, off, and what stays."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import tools
from proxyctl.cli import main
from proxyctl.tools.base import OFF, ON, STALE, ToolError
from tests.unit.fakes import make_context


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.ctx = make_context(self.root)
        self.plat = self.ctx.platform

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, rel):
        return os.path.join(self.root, rel)

    def write(self, rel, text):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with open(self.path(rel), "w") as f:
            f.write(text)

    def text(self, rel):
        with open(self.path(rel)) as f:
            return f.read()

    def tool(self, name, users=()):
        return tools.get(self.ctx, name, users)

    def moved(self):
        """The same machine after the proxy's port changed."""
        self.ctx.settings.proxy.port = 10999


class AptTest(Base):
    def test_on_stale_off(self):
        t = self.tool("apt")
        self.assertEqual(t.state()[0], OFF)
        t.on()
        conf = self.text("etc/apt/apt.conf.d/95proxyctl")
        self.assertIn('Acquire::https::Proxy "http://127.0.0.1:10808";', conf)
        self.assertEqual(t.state()[0], ON)
        self.moved()
        self.assertEqual(self.tool("apt").state()[0], STALE)
        self.tool("apt").off()
        self.assertFalse(os.path.exists(self.path("etc/apt/apt.conf.d/95proxyctl")))


class ShellTest(Base):
    ENV = 'PATH="/usr/bin"\nLANG=C.UTF-8\n'

    def setUp(self):
        super().setUp()
        self.write("etc/environment", self.ENV)
        os.makedirs(self.path("etc/sudoers.d"))
        self.plat.answers = {"visudo": (0, "")}

    def test_on_twice_off_leaves_the_rest(self):
        self.tool("shell").on()
        first = self.text("etc/environment")
        self.tool("shell").on()
        self.assertEqual(self.text("etc/environment"), first)
        self.assertTrue(first.startswith(self.ENV + "# BEGIN proxyctl\n"))
        self.assertIn("https_proxy=http://127.0.0.1:10808\n", first)
        self.assertIn("10.0.0.0/8", first)
        self.assertIn("export HTTP_PROXY=", self.text("etc/profile.d/proxyctl.sh"))
        self.assertIn("env_keep", self.text("etc/sudoers.d/proxyctl"))
        self.assertEqual(os.stat(self.path("etc/sudoers.d/proxyctl")).st_mode & 0o777, 0o440)
        self.assertEqual(self.tool("shell").state()[0], ON)
        self.tool("shell").off()
        self.assertEqual(self.text("etc/environment"), self.ENV)
        self.assertFalse(os.path.exists(self.path("etc/profile.d/proxyctl.sh")))
        self.assertFalse(os.path.exists(self.path("etc/sudoers.d/proxyctl")))

    def test_refused_sudoers_changes_nothing(self):
        self.plat.answers = {"visudo": (1, "")}
        with self.assertRaises(ToolError):
            self.tool("shell").on()
        self.assertEqual(self.text("etc/environment"), self.ENV)
        self.assertFalse(os.path.exists(self.path("etc/sudoers.d/proxyctl")))


class GitTest(Base):
    def setUp(self):
        super().setUp()
        self.config = {}
        self.plat.programs.add("git")
        self.plat.answers = {"git": self.git}

    def git(self, cmd):
        self.assertEqual(cmd[1:3], ["config", "--file"])
        self.assertTrue(cmd[3].startswith(self.root))
        args = cmd[4:]
        if args[0] == "--get":
            v = self.config.get(args[1])
            return (0, v + "\n") if v else (1, "")
        if args[0] == "--unset":
            self.config.pop(args[1], None)
        else:
            self.config[args[0]] = args[1]
        return 0, ""

    def test_on_off_keeps_a_foreign_proxy(self):
        t = self.tool("git")
        t.on()
        self.assertEqual(self.config["http.https://gitlab.com/.proxy"], "http://127.0.0.1:10808")
        self.assertEqual(t.state()[0], ON)
        self.config["http.https://github.com/.proxy"] = "http://192.0.2.1:3128"
        self.tool("git").off()
        self.assertEqual(self.config, {"http.https://github.com/.proxy": "http://192.0.2.1:3128"})

    def test_off_after_the_port_changed(self):
        self.tool("git").on()
        self.moved()
        self.assertEqual(self.tool("git").state()[0], STALE)
        self.tool("git").off()
        self.assertEqual(self.config, {})


class SshTest(Base):
    def test_needs_netcat(self):
        self.plat.answers = {"env": (100, "")}
        with self.assertRaises(ToolError):
            self.tool("ssh").on()
        self.assertFalse(os.path.exists(self.path("etc/ssh/ssh_config.d/proxyctl.conf")))
        installs = [c for c in self.plat.calls if c[0] == "run" and "netcat-openbsd" in c[1]]
        self.assertIn("Acquire::http::Proxy=http://127.0.0.1:10808", installs[0][1])

    def test_on_off(self):
        self.write("bin/nc.openbsd", "")
        t = self.tool("ssh")
        t.on()
        conf = self.text("etc/ssh/ssh_config.d/proxyctl.conf")
        self.assertIn("Host github.com ssh.github.com gitlab.com altssh.gitlab.com\n", conf)
        self.assertIn("-X 5 -x 127.0.0.1:10808 %h %p", conf)
        self.assertEqual(t.state()[0], ON)
        t.off()
        self.assertEqual(t.state()[0], OFF)


class DockerTest(Base):
    def test_restarts_only_a_running_or_failed_docker(self):
        self.plat.programs.add("dockerd")
        self.tool("docker").on()
        self.assertIn(("daemon-reload",), self.plat.calls)
        self.assertNotIn(("restart", "docker.service"), self.plat.calls)    # stopped on purpose
        self.plat.active = True
        self.tool("docker").on()                                            # nothing changed
        self.assertNotIn(("restart", "docker.service"), self.plat.calls)
        self.tool("docker").off()
        self.assertIn(("restart", "docker.service"), self.plat.calls)
        self.plat.calls.clear()
        self.plat.failed.add("docker.service")
        self.tool("docker").on()
        self.assertIn(("reset-failed", "docker.socket"), self.plat.calls)
        self.assertIn(("restart", "docker.service"), self.plat.calls)

    def test_dropin(self):
        self.tool("docker").on()
        text = self.text("etc/systemd/system/docker.service.d/proxyctl.conf")
        self.assertIn('Environment="HTTP_PROXY=http://127.0.0.1:10808"', text)


class ClaudeTest(Base):
    def setUp(self):
        super().setUp()
        self.plat.accounts["alice"] = (os.getuid(), os.getgid(), "/home/alice")
        os.makedirs(self.path("home/alice/.claude"))
        self.rel = "home/alice/.claude/settings.json"

    def test_merge_and_remove(self):
        self.write(self.rel, json.dumps({"env": {"FOO": "1"}, "model": "x",
                                         "permissions": {"deny": ["Read(./secret)"]}}))
        t = self.tool("claude-code")
        t.on()
        t.on()
        data = json.loads(self.text(self.rel))
        self.assertEqual(data["env"]["HTTPS_PROXY"], "http://127.0.0.1:10808")
        self.assertEqual(data["env"]["FOO"], "1")
        self.assertEqual(data["permissions"]["deny"], [
            "Read(./secret)", "Read(//var/lib/proxyctl/**)", "Read(//etc/proxyctl/**)"])
        self.assertEqual(t.state()[0], ON)
        self.tool("claude").off()
        data = json.loads(self.text(self.rel))
        self.assertEqual(data["env"], {"FOO": "1"})
        self.assertEqual(data["model"], "x")
        self.assertIn("Read(//etc/proxyctl/**)", data["permissions"]["deny"])

    def test_bad_json_is_left_alone(self):
        self.write(self.rel, "{not json")
        with self.assertRaises(ToolError):
            self.tool("claude-code").on()
        self.assertEqual(self.text(self.rel), "{not json")

    def test_a_foreign_proxy_stays(self):
        self.write(self.rel, json.dumps({"env": {"HTTPS_PROXY": "http://192.0.2.1:3128"}}))
        self.tool("claude-code").off()
        self.assertIn("192.0.2.1", self.text(self.rel))

    def test_not_installed(self):
        os.rmdir(self.path("home/alice/.claude"))
        self.assertFalse(self.tool("claude-code").installed())


class CliTest(Base):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("proxyctl.cli.common.current_platform", lambda paths: self.plat), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, "--no-color", *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_on_status_off(self):
        self.plat.programs |= {"apt-get"}
        rc, out, err = self.run_cli("tools", "on")
        self.assertEqual(rc, 0, err)
        self.assertIn("apt         on", out)
        self.assertIn("docker      skipped: Docker is not installed", out)
        rows = json.loads(self.run_cli("tools", "status", "--json")[1])
        states = {r["name"]: r["state"] for r in rows}
        self.assertEqual((states["apt"], states["docker"]), ("on", "off"))
        rc, out, err = self.run_cli("tools", "off", "apt")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(self.run_cli("tools", "list", "--json")[1])[0]["state"], "off")

    def test_one_failure_does_not_stop_the_rest(self):
        self.plat.programs |= {"apt-get", "ssh"}
        self.plat.answers = {"env": (100, "")}       # netcat cannot be installed
        rc, out, err = self.run_cli("tools", "on", "ssh", "apt")
        self.assertEqual(rc, 1)
        self.assertIn("not turned on: ssh", err)
        self.assertIn("apt         on", out)

    def test_unknown_tool(self):
        rc, _, err = self.run_cli("tools", "on", "npm")
        self.assertEqual(rc, 1)
        self.assertIn("no tool named npm", err)


if __name__ == "__main__":
    unittest.main()
