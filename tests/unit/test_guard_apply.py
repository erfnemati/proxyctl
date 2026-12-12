"""Guard on, off, trials and keep, against a fake platform under a temporary root."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from proxyctl.cli import main
from proxyctl.guard import apply as gapply
from proxyctl.guard import plan as gplan
from proxyctl.guard import setup as gsetup
from proxyctl.guard import units
from proxyctl.model import State
from tests.unit.fakes import make_context

RESOLV = "nameserver 192.0.2.1\nsearch example.lan\n"
CONFIG = '[guard]\nallow_users = ["root"]\n'


def fake_ctx(root, config=CONFIG):
    ctx = make_context(root, config_text=config)
    ctx.platform.answers = {"dnsmasq": (0, ""), "dnscrypt-proxy": (0, "")}
    os.makedirs(os.path.join(root, "etc"), exist_ok=True)
    with open(os.path.join(root, "etc/resolv.conf"), "w") as f:
        f.write(RESOLV)
    ctx.store.save(State.from_dict({"version": 1, "kill": ["domain:ai.example"]}))
    return ctx


class ApplyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.ctx = fake_ctx(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def policy(self, ctx=None):
        ctx = ctx or self.ctx
        return gplan.inputs_from(ctx.settings, ctx.store.load())

    def resolv(self):
        with open(os.path.join(self.root, "etc/resolv.conf")) as f:
            return f.read()

    def calls(self, kind):
        return [c for c in self.ctx.platform.calls if c[0] == kind]

    def try_(self, seconds=60):
        state = self.ctx.store.load()
        return gapply.start_trial(self.ctx, self.policy(), state, seconds)

    def test_trial_arms_timer_first_and_reverts_to_off(self):
        lines, _ = self.try_()
        self.assertIn("goes back by itself in 60 s", lines[0])
        kinds = [c[0] for c in self.ctx.platform.calls]
        self.assertLess(kinds.index("timer-start"), kinds.index("nft-apply"))
        timer = self.calls("timer-start")[0]
        self.assertEqual(timer[1], units.REVERT)
        self.assertIn("revert", timer[3])
        self.assertIn("nameserver 127.0.0.1", self.resolv())
        self.assertIn("search example.lan", self.resolv())
        self.assertTrue(gapply.applied(self.ctx.paths))
        token = gapply.trial(self.ctx.paths)["token"]
        self.assertEqual(gapply.revert(self.ctx, token="stale"), "that trial is over already")
        msg = gapply.revert(self.ctx, token=token)
        self.assertIn("off again", msg)
        self.assertEqual(self.resolv(), RESOLV)
        self.assertFalse(gapply.applied(self.ctx.paths))
        self.assertFalse(self.ctx.platform.table)
        self.assertEqual(gapply.boot_mode(self.ctx.paths), "off")

    def test_no_timer_no_change(self):
        self.ctx.platform.timer_ok = False
        with self.assertRaises(gapply.GuardError):
            self.try_()
        self.assertEqual(self.calls("nft-apply"), [])
        self.assertEqual(self.resolv(), RESOLV)
        self.assertIsNone(gapply.trial(self.ctx.paths))

    def test_rejected_rules_change_nothing(self):
        self.ctx.platform.nft_ok = False
        with self.assertRaises(gapply.GuardError):
            self.try_()
        self.assertEqual(self.calls("timer-start"), [])
        self.assertEqual(self.resolv(), RESOLV)
        self.ctx.platform.nft_ok = True
        self.ctx.platform.answers["dnsmasq"] = (1, "")
        with self.assertRaises(gapply.GuardError) as e:
            self.try_()
        self.assertIn("dnsmasq refuses", str(e.exception))
        self.assertEqual(self.calls("timer-start"), [])

    def test_keep_then_trial_reverts_to_kept_rules(self):
        self.try_()
        self.assertIn("kept", gapply.keep(self.ctx))
        self.assertEqual(gapply.boot_mode(self.ctx.paths), "on")
        self.assertTrue(os.path.exists(os.path.join(self.ctx.paths.guard, "last-good",
                                                    "ruleset.nft")))
        self.assertIsNone(gapply.trial(self.ctx.paths))
        self.assertIn(units.REVERT, [c[1] for c in self.calls("timer-stop")])
        kept_digest = gplan.digest(gapply.kept(self.ctx.paths))
        # a second trial with other settings, which runs out
        ctx2 = fake_ctx(self.root, CONFIG + 'kill_switch = "all"\n')
        ctx2.platform = self.ctx.platform
        gapply.start_trial(ctx2, self.policy(ctx2), ctx2.store.load(), 60)
        self.assertEqual(gapply.applied(ctx2.paths)["policy"]["kill_switch"], "all")
        self.assertEqual(gapply.trial(ctx2.paths)["before"], "on")
        msg = gapply.revert(ctx2)
        self.assertIn("kept rules are on", msg)
        a = gapply.applied(ctx2.paths)
        self.assertEqual(a["policy"]["kill_switch"], "domains")
        self.assertEqual(gplan.digest(a["policy"]), kept_digest)
        with open(os.path.join(self.root, "var/lib/proxyctl/guard/ruleset.nft")) as f:
            self.assertNotIn("jump block\nadd rule inet proxyctl forward ct state", f.read())

    def test_on_is_a_trial_until_kept(self):
        state = self.ctx.store.load()
        lines, _ = gapply.turn_on(self.ctx, self.policy(), state)
        self.assertIn("this is a trial", lines[0])
        gapply.keep(self.ctx)
        gapply.turn_off(self.ctx)
        self.assertEqual(self.resolv(), RESOLV)
        n = len(self.calls("timer-start"))
        lines, _ = gapply.turn_on(self.ctx, self.policy(), state)
        self.assertEqual(lines, ["guard is on (and stays on after a reboot)"])
        self.assertEqual(len(self.calls("timer-start")), n)
        # a new kill entry applies directly and is kept
        state.kill.append("domain:more.example")
        gapply.apply_rules(self.ctx, state)
        self.assertIn("domain:more.example", gapply.kept(self.ctx.paths)["kill"])
        self.assertIsNone(gapply.trial(self.ctx.paths))

    def test_boot(self):
        self.assertIn("off at boot", gapply.boot(self.ctx))
        self.try_()
        gapply.keep(self.ctx)
        gapply.turn_off(self.ctx)       # until the next boot
        self.assertIn("kept rules are on", gapply.boot(self.ctx))
        # a kept policy that no longer builds: the last kept files are used as they are
        w = gapply.Where(self.ctx.paths)
        with open(w.kept, "w") as f:
            json.dump({"version": 99}, f)
        gapply.turn_off(self.ctx)
        self.assertIn("last kept files are on", gapply.boot(self.ctx))
        self.assertIn("restart", [c[0] for c in self.ctx.platform.calls])
        # and with neither, guard stays off
        os.unlink(os.path.join(w.last_good, "dnsmasq.conf"))
        gapply.turn_off(self.ctx)
        self.assertIn("no kept rules that work", gapply.boot(self.ctx))
        self.assertFalse(gapply.applied(self.ctx.paths))

    def reboot(self, ctx=None):
        """What a reboot leaves: files on disk stay; /run, the firewall table, running services
        and timers are gone. Then the boot unit runs, if it is installed and enabled."""
        ctx = ctx or self.ctx
        plat = ctx.platform
        shutil.rmtree(ctx.paths.run, ignore_errors=True)
        plat.table = False
        plat.active = False
        plat.timers = set()
        if units.BOOT in plat.units and plat.is_enabled(units.BOOT):
            return gapply.boot(ctx)
        return None

    def test_reboot_during_first_trial_without_setup(self):
        # no guard setup, never kept: the first trial must still survive a reboot
        self.try_()
        self.assertIn("nameserver 127.0.0.1", self.resolv())
        self.assertIsNotNone(self.reboot())
        self.assertEqual(self.resolv(), RESOLV)
        self.assertFalse(gapply.applied(self.ctx.paths))
        self.assertEqual(gapply.boot_mode(self.ctx.paths), "off")
        # the boot unit was only there for the trial: gone again, and a second reboot is quiet
        self.assertFalse(self.ctx.platform.is_enabled(units.BOOT))
        self.assertIsNone(self.reboot())
        self.assertEqual(self.resolv(), RESOLV)

    def test_trial_without_setup_that_ends_removes_its_boot_unit(self):
        self.try_()
        self.assertTrue(self.ctx.platform.is_enabled(units.BOOT))
        gapply.revert(self.ctx)
        self.assertFalse(self.ctx.platform.is_enabled(units.BOOT))
        self.try_()
        gapply.turn_off(self.ctx)
        self.assertFalse(self.ctx.platform.is_enabled(units.BOOT))
        # kept: the boot unit stays, and a reboot brings the kept rules back
        self.try_()
        gapply.keep(self.ctx)
        self.assertTrue(self.ctx.platform.is_enabled(units.BOOT))
        self.assertIn("kept rules are on", self.reboot())
        self.assertIn("nameserver 127.0.0.1", self.resolv())

    def test_reboot_during_trial_over_kept_rules(self):
        self.try_()
        gapply.keep(self.ctx)
        ctx2 = fake_ctx(self.root, CONFIG + 'kill_switch = "all"\n')
        ctx2.platform = self.ctx.platform
        gapply.start_trial(ctx2, self.policy(ctx2), ctx2.store.load(), 60)
        self.assertIn("kept rules are on", self.reboot(ctx2))
        a = gapply.applied(ctx2.paths)
        self.assertEqual(a["policy"]["kill_switch"], "domains")
        self.assertIsNone(gapply.trial(ctx2.paths))
        self.assertTrue(self.ctx.platform.is_enabled(units.BOOT))

    def test_reboot_during_trial_after_teardown_keeps_guard_off(self):
        # teardown disabled the boot unit while guard was kept: the kept state is "off at boot"
        self.try_()
        gapply.keep(self.ctx)
        gapply.turn_off(self.ctx)
        gsetup.teardown(self.ctx)
        self.assertFalse(self.ctx.platform.is_enabled(units.BOOT))
        self.try_()
        self.assertIn("off", self.reboot())
        self.assertEqual(self.resolv(), RESOLV)
        self.assertFalse(gapply.applied(self.ctx.paths))
        self.assertFalse(self.ctx.platform.is_enabled(units.BOOT))

    def test_trial_refused_when_the_boot_unit_cannot_be_enabled(self):
        plat = self.ctx.platform
        real = plat.service
        plat.service = lambda action, name, no_block=False: (
            False if (action, name) == ("enable", units.BOOT) else real(action, name, no_block))
        with self.assertRaises(gapply.GuardError) as e:
            self.try_()
        self.assertIn("boot unit", str(e.exception))
        self.assertEqual(self.calls("timer-start"), [])
        self.assertEqual(self.calls("nft-apply"), [])
        self.assertEqual(self.resolv(), RESOLV)

    def test_setup_during_trial_keeps_the_boot_unit(self):
        self.try_()
        gsetup.setup(self.ctx, self.policy())
        gapply.revert(self.ctx)
        self.assertTrue(self.ctx.platform.is_enabled(units.BOOT))

    def test_disable(self):
        self.try_()
        gapply.keep(self.ctx)
        msg, problems = gapply.turn_off(self.ctx, disable=True)
        self.assertEqual(problems, [])
        self.assertEqual(gapply.boot_mode(self.ctx.paths), "off")
        self.assertIn("off at boot", gapply.boot(self.ctx))

    def test_resolv_symlink_restored(self):
        rc = os.path.join(self.root, "etc/resolv.conf")
        os.unlink(rc)
        os.symlink("../run/somewhere/resolv.conf", rc)
        self.try_()
        self.assertFalse(os.path.islink(rc))
        gapply.revert(self.ctx)
        self.assertEqual(os.readlink(rc), "../run/somewhere/resolv.conf")

    def test_all_mode_needs_someone_out(self):
        ctx = fake_ctx(self.root, 'mode = "external"\n[guard]\nkill_switch = "all"\n')
        with self.assertRaises(gapply.GuardError) as e:
            gapply.start_trial(ctx, self.policy(ctx), ctx.store.load(), 60)
        self.assertIn("not even the proxy", str(e.exception))
        self.assertEqual([c for c in ctx.platform.calls if c[0] == "timer-start"], [])

    def test_setup_without_nm(self):
        os.makedirs(os.path.join(self.root, "etc/dhcp"))
        with open(os.path.join(self.root, "etc/dhcpcd.conf"), "w") as f:
            f.write("option rapid_commit\n")
        lines = gsetup.setup(self.ctx, self.policy())
        self.assertTrue(any("DHCP clients" in x for x in lines))
        with open(os.path.join(self.root, "etc/dhcpcd.conf")) as f:
            self.assertIn("nohook resolv.conf", f.read())
        self.assertIn(units.BOOT, self.ctx.platform.units)
        gsetup.teardown(self.ctx)
        with open(os.path.join(self.root, "etc/dhcpcd.conf")) as f:
            self.assertEqual(f.read(), "option rapid_commit\n")
        self.assertFalse(os.path.exists(os.path.join(self.root, gsetup.DHCLIENT_HOOK)))


class CliOffTest(unittest.TestCase):
    """`guard off` works when config.toml and state.json are broken."""

    def test_off_with_broken_files(self):
        with tempfile.TemporaryDirectory() as root:
            ctx = fake_ctx(root)
            gapply.start_trial(ctx, gplan.inputs_from(ctx.settings, ctx.store.load()),
                               ctx.store.load(), 60)
            os.makedirs(ctx.paths.etc, exist_ok=True)
            with open(ctx.paths.config, "w") as f:
                f.write("this is [ not toml")
            with open(ctx.paths.state, "w") as f:
                f.write("{ broken")
            plat = ctx.platform
            with mock.patch("proxyctl.cli.common.current_platform", lambda paths: plat):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["--root", root, "guard", "off"])
                    rc_on = main(["--root", root, "guard", "on"])
            self.assertEqual(rc, 0, err.getvalue())
            self.assertIn("guard is off", out.getvalue())
            self.assertNotEqual(rc_on, 0)      # on needs a config that reads
            self.assertFalse(gapply.applied(ctx.paths))
            with open(os.path.join(root, "etc/resolv.conf")) as f:
                self.assertEqual(f.read(), RESOLV)


if __name__ == "__main__":
    unittest.main()
