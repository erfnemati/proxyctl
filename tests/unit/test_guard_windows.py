"""Guard on Windows: the filters, on/off/trials and the DNS service's part with rights, against a
fake service manager, registry and filter platform. The real ones are tested by
tests/windows/e2e.py."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from proxyctl.guard import apply as gapply
from proxyctl.guard import plan as gplan
from proxyctl.guard import wfp
from proxyctl.guard import windows as win
from proxyctl.model import State
from proxyctl.platform import win_api, win_wfp
from proxyctl.platform import win_services as ws
from proxyctl.platform.base import PlatformError
from tests.unit import test_windows
from tests.unit.test_guard_render import CONFIG_ALL, CONFIG_DOMAINS, env, policy

CORE_SID = win_api.service_sid("proxyctl-core")


def sids(**kw):
    return env(uids={"_proxyctl": CORE_SID}, gids={"proxyout": "S-1-5-21-9"},
               dns_uid=win_api.LOCAL_SERVICE_SID, ntp_uids=[wfp.TIME_SERVICE], **kw)


def decide(filters, **what):
    """What our sublayer says about a connection: the heaviest filter that matches."""
    import ipaddress
    ip = ipaddress.ip_address(what["to"])

    def matches(f):
        if f["ip"] != ip.version:
            return False
        if "to" in f and not any(ip in ipaddress.ip_network(n) for n in f["to"]):
            return False
        if "accounts" in f and what.get("account") not in f["accounts"]:
            return False
        return all(f[k] == what.get(k) for k in ("loopback", "open_before", "program", "protocol",
                                                 "port", "from_port") if k in f)
    found = sorted((f["weight"], f["action"]) for f in filters if matches(f))
    if len(found) > 1:
        assert found[-1][0] != found[-2][0] or found[-1][1] == found[-2][1], "a tie"
    return found[-1][1] if found else None


class FiltersTest(unittest.TestCase):
    def test_domains(self):
        p = gplan.build(policy(CONFIG_DOMAINS), sids())
        fs = wfp.load(wfp.render(p))
        self.assertEqual(decide(fs, to="198.51.100.9"), wfp.BLOCK)
        self.assertEqual(decide(fs, to="2001:db8::9"), wfp.BLOCK)
        self.assertEqual(decide(fs, to="198.51.100.9", account=CORE_SID), wfp.PERMIT)
        self.assertEqual(decide(fs, to="198.51.100.9", account="S-1-5-21-9"), wfp.PERMIT)
        self.assertEqual(decide(fs, to="198.51.100.9", loopback=True), wfp.PERMIT)
        self.assertIsNone(decide(fs, to="203.0.113.99"))       # nothing else is matched at all
        self.assertIsNone(decide(fs, to="2001:4860::1"))       # public-ok

    def test_closed_addresses_are_weaker_than_who_is_allowed(self):
        self.assertLess(wfp.CLOSED, wfp.ALLOWED)

    def test_all(self):
        p = gplan.build(policy(CONFIG_ALL), sids(programs=[r"C:\x\a.exe"]))
        fs = wfp.load(wfp.render(p))

        def ok(**what):
            return decide(fs, **what) == wfp.PERMIT
        self.assertFalse(ok(to="203.0.113.99", protocol=6, port=443))
        self.assertFalse(ok(to="2001:db8:9::1", protocol=17, port=443))
        self.assertTrue(ok(to="203.0.113.99", account=CORE_SID))
        self.assertTrue(ok(to="203.0.113.99", program=r"C:\x\a.exe"))
        self.assertTrue(ok(to="203.0.113.99", open_before=True))
        self.assertTrue(ok(to="203.0.113.5"))                  # direct_allow
        for local in ("127.0.0.1", "10.0.0.1", "192.168.0.9", "169.254.1.1",  # public-ok
                      "224.0.0.251", "fe80::1", "ff02::fb"):   # public-ok
            self.assertTrue(ok(to=local), local)
        dns = {"to": p.dns_targets[0], "port": 53, "protocol": 17}
        self.assertTrue(ok(**dns, account=win_api.LOCAL_SERVICE_SID))
        self.assertFalse(ok(to="203.0.113.99", port=53, protocol=17,
                            account=win_api.LOCAL_SERVICE_SID))
        self.assertTrue(ok(to="203.0.113.99", port=123, protocol=17, account=wfp.TIME_SERVICE))
        self.assertTrue(ok(to="255.255.255.255", port=67, from_port=68, protocol=17))

    def test_nonsense_is_refused(self):
        for text in ("{}", "[]", '{"version": 1, "filters": []}',
                     '{"version": 1, "filters": [{"ip": 5, "action": "block", "weight": 1}]}'):
            with self.assertRaises((ValueError, KeyError)):
                wfp.load(text)

    def test_layout(self):
        """Sizes and places that Windows expects (64 bit); guard-off.ps1 counts on one."""
        self.assertEqual((win_wfp.ctypes.sizeof(win_wfp.Filter), win_wfp.Filter.provider.offset,
                          win_wfp.ctypes.sizeof(win_wfp.Condition)), (200, 40, 40))

    def test_rescue_script_knows_the_same_names(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(root, "packaging", "windows", "guard-off.ps1")) as f:
            text = f.read()
        for name in (win_wfp.PROVIDER, win_wfp.SUBLAYER, win_api.RULE, win_api.RESOLVER, win.MADE):
            self.assertIn(name, text)


class ProgramsTest(unittest.TestCase):
    def test_files_and_folders(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "bin"))
            for f in ("a.exe", "a.dll", os.path.join("bin", "B.EXE")):
                open(os.path.join(d, f), "w").close()
            one = os.path.join(d, "a.exe")
            found, notes = win.programs([d, one, os.path.join(d, "gone.exe")])
            self.assertEqual(found, [one, os.path.join(d, "bin", "B.EXE")])
            self.assertEqual(len(notes), 1)


class FakeSystem:
    """The filter platform and the DNS rule."""

    def __init__(self):
        self.filters, self.closed, self.rule, self.refuses = [], set(), None, False
        self.policies, self.port_53, self.parent = 0, True, False
        self.found = [{"name": "Ethernet", "type": 6, "dns": ["192.0.2.1"], "gateway": True,
                       "metric": 1}]

    def check(self, filters):
        if self.refuses:
            raise PlatformError("no")

    def apply(self, filters):
        self.filters = filters

    def loaded(self):
        return bool(self.filters)

    def close(self, addresses):
        self.closed.update(addresses)
        return True

    def remove(self):
        self.filters, self.closed = [], set()
        return True

    def take(self, address, made):
        if not self.parent:
            made()
            self.parent = True
        self.rule = address

    def back(self, also_parent=False):
        self.rule = None
        self.parent = self.parent and not also_parent

    def bind(self, *a, **kw):
        if not self.port_53:
            raise OSError
        return mock.Mock(), mock.Mock()

    @property
    def nothing(self):
        return not self.filters and self.rule is None and not self.parent


class GuardBase(test_windows.Base):
    CONFIG = '[guard]\nallow_users = ["S-1-5-32-544"]\n'

    def setUp(self):
        super().setUp()
        self.ctx = self.context(self.CONFIG)
        self.ctx.store.save(State.from_dict({"version": 1, "kill": ["domain:ai.example"]}))
        self.system = s = FakeSystem()
        self.services.on_start["proxyctl-dns"] = self.dns_runs
        for where, name, fn in (
                (win_wfp, "check", s.check), (win_wfp, "apply", s.apply),
                (win_wfp, "loaded", s.loaded), (win_wfp, "close", s.close),
                (win_wfp, "closed", lambda: len(s.closed)), (win_wfp, "remove", s.remove),
                (win_api, "resolver_set", lambda: s.rule), (win_api, "resolver_take", s.take),
                (win_api, "resolver_back", s.back), (win_api, "flush_dns", lambda: None),
                (win_api, "policy_rules", lambda: s.policies),
                (win_api, "adapters", lambda: s.found),
                (win_api, "network_dns", lambda found: found[0]["dns"]),
                (win.resolver, "bind", s.bind), (self.plat, "learn_roots", lambda *a: False)):
            patch = mock.patch.object(where, name, fn)
            patch.start()
            self.addCleanup(patch.stop)

    def dns_runs(self):
        """The DNS service took its config."""
        job = win.DnsJob(self.plat, mock.Mock(), mock.Mock())
        with open(self.data("lib", "guard", "dns.json")) as f:
            job.message(json.dumps({"loaded": win._digest(f.read())}))

    def policy(self, ctx=None):
        ctx = ctx or self.ctx
        return gplan.inputs_from(ctx.settings, ctx.store.load())

    def try_(self, seconds=60, ctx=None):
        ctx = ctx or self.ctx
        return gapply.start_trial(ctx, self.policy(ctx), ctx.store.load(), seconds)

    def names(self):
        return {n for n, (_s, state, _a) in self.services.all.items() if state == ws.RUNNING}


class WindowsGuardTest(GuardBase):
    def test_trial_and_back(self):
        lines, warnings = self.try_()
        self.assertIn("goes back by itself", lines[0])
        self.assertEqual(warnings, [])
        self.assertEqual(self.system.rule, "127.0.0.1")
        self.assertEqual(self.names(), {"proxyctl-dns", "proxyctl-guard-revert"})
        # nothing starts at boot, and the timer ran before anything changed
        self.assertNotIn(ws.AUTO, [s[0] for s in self.services.all.values()])
        started = [n for what, n in self.services.calls if what == "start"]
        self.assertEqual(started, ["proxyctl-guard-revert", "proxyctl-dns"])
        with open(self.data("services", "proxyctl-guard-revert.service")) as f:
            unit = json.load(f)
        token = gapply.trial(self.ctx.paths)["token"]
        self.assertEqual((unit["kind"], unit["seconds"], unit["argv"][-3:]),
                         ("wait", 60, ["revert", "--timer", token]))
        info = gapply.status(self.ctx)
        self.assertEqual((info["dns"], info["rules_loaded"], info["kill_set"]), (True, True, 0))
        self.services.inside = "proxyctl-guard-revert"
        with mock.patch.dict(os.environ, PROXYCTL_JOB="proxyctl-guard-revert"):
            self.assertIn("off again", gapply.revert(self.ctx, token=token))
        self.assertTrue(self.system.nothing)
        self.assertNotIn("proxyctl-dns", self.services.all)
        self.assertFalse(gapply.applied(self.ctx.paths))

    def test_refused_before_anything_changes(self):
        def refused(text):
            with self.assertRaises(gapply.GuardError) as e:
                self.try_()
            self.assertIn(text, str(e.exception))
            self.assertTrue(self.system.nothing)
            self.assertEqual(self.services.all, {})
        self.system.port_53 = False
        refused("port 53")
        self.system.port_53, self.system.refuses = True, True
        refused("refuses the generated filters")
        self.system.refuses, self.system.policies = False, 1
        refused("group policy")

    def test_a_failure_in_the_middle_goes_back(self):
        self.services.start = lambda name, wait=True, real=self.services.start: \
            name != "proxyctl-dns" and real(name, wait)
        with self.assertRaises(gapply.GuardError) as e:
            self.try_()
        self.assertIn("off again", str(e.exception))
        self.assertTrue(self.system.nothing)

    def test_no_timer_no_change(self):
        self.services.start = lambda name, wait=True: False
        with self.assertRaises(gapply.GuardError):
            self.try_()
        self.assertTrue(self.system.nothing)

    def test_keep_reboot_and_disable(self):
        self.try_()
        gapply.keep(self.ctx)
        self.assertEqual(self.services.all["proxyctl-guard"][0], ws.AUTO)
        self.assertEqual(self.names(), {"proxyctl-dns"})
        # Windows starts again: filters and DNS rule are gone
        self.system.filters, self.system.rule = [], None
        self.services.stop("proxyctl-dns")
        shutil.rmtree(self.ctx.paths.run)
        self.assertIn("kept rules are on", gapply.boot(self.ctx))
        self.assertEqual((self.system.rule, self.system.loaded()), ("127.0.0.1", True))
        _msg, problems = gapply.turn_off(self.ctx, disable=True)
        self.assertEqual(problems, [])
        self.assertTrue(self.system.nothing)
        self.assertIn("off at boot", gapply.boot(self.ctx))
        self.plat.guard().teardown(self.ctx)
        self.assertEqual(self.services.all, {})

    def test_a_new_kill_entry_keeps_what_is_closed(self):
        self.try_()
        gapply.keep(self.ctx)
        self.system.closed.add("198.51.100.7")
        state = self.ctx.store.load()
        state.kill.append("domain:more.example")
        self.services.calls.clear()
        self.assertEqual(gapply.apply_rules(self.ctx, state), ["guard: applied"])
        self.assertIn(("reload", "proxyctl-dns"), self.services.calls)
        self.assertNotIn(("stop", "proxyctl-dns"), self.services.calls)
        self.assertEqual(self.system.closed, {"198.51.100.7"})

    def test_emergency_off(self):
        self.try_()
        paths = self.plat.paths
        with mock.patch.object(win, "WinPaths", lambda: paths), \
                mock.patch.object(ws, "Services", lambda: self.services), \
                mock.patch.object(win_wfp, "remove", side_effect=OSError("x")):
            out = win.emergency_off()
        self.assertTrue(out[0].startswith("FAILED"))      # and the others went on
        self.assertIsNone(self.system.rule)
        self.assertNotIn("proxyctl-dns", self.names())
        self.assertFalse(gapply.applied(paths))

    def test_notes(self):
        self.system.found.append({"name": "vEthernet (WSL)", "dns": []})
        ctx = self.context(self.CONFIG + '[guard.wireguard]\nconnections = ["x"]\n')
        _, warnings = self.try_(ctx=ctx)
        self.assertEqual(len([n for n in warnings if "on Windows" in n]), 2)


class DnsJobTest(GuardBase):
    def setUp(self):
        super().setUp()
        os.makedirs(self.ctx.paths.guard, exist_ok=True)
        os.makedirs(self.ctx.paths.run, exist_ok=True)
        with open(self.data("lib", "guard", "dns.json"), "w") as f:
            json.dump({"network": ["192.0.2.1"]}, f)
        self.watched = os.path.join(self.root, "watched")
        open(self.watched, "w").close()
        self.plat.guard().watch("proxyctl", [self.watched])
        self.sent = []
        self.host = mock.Mock(marks=ws.Host.marks)
        self.host.spawn.return_value.poll.return_value = 0
        self.job = win.DnsJob(self.plat, self.host, mock.Mock(
            sendall=lambda b: self.sent.append(json.loads(b))))
        self.system.filters = [1]

    def ready(self):
        self.job.load()
        self.job.message(json.dumps({"loaded": self.sent[-1]["id"]}))
        self.job.look()

    def refreshes(self):
        return self.host.spawn.call_count

    def test_takes_dns_only_once_it_runs(self):
        self.job.load()
        self.job.look()
        self.assertIsNone(self.system.rule)
        self.ready()
        self.assertEqual((self.system.rule, self.refreshes()), ("127.0.0.1", 0))
        win.rule_back(self.job.w)
        self.assertFalse(self.system.parent)
        self.assertFalse(os.path.exists(self.data("lib", "guard", win.MADE)))

    def test_network_file_and_rules(self):
        self.ready()
        self.system.found[0]["dns"] = ["203.0.113.1"]
        self.job.look()
        self.job.look()
        self.assertEqual(self.refreshes(), 1)
        with open(self.watched, "w") as f:
            f.write("changed")
        self.job.look()
        self.job.look()
        self.assertEqual(self.refreshes(), 2)
        self.system.rule = None
        self.job.checked -= 100
        self.job.look()
        self.assertEqual((self.refreshes(), self.system.rule), (3, "127.0.0.1"))

    def test_closing_addresses(self):
        self.job.message('{"close": ["198.51.100.7", "127.0.0.1"], "id": 4}')
        self.assertEqual(self.sent[-1], {"closed": True, "id": 4})
        self.assertEqual(self.system.closed, {"198.51.100.7"})
        with self.assertRaises(ValueError):             # nothing but addresses gets any further
            self.job.message('{"close": ["x"], "id": 5}')


if __name__ == "__main__":
    unittest.main()
