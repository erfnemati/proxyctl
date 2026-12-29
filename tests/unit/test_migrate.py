"""migrate: reading the old setup, converting it, comparing renders, run, rollback, finish.

The old setup is synthetic (tests/unit/legacy_tree.py); the platform is a fake that tracks
each unit, so nothing on the machine is touched."""
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

from proxyctl import cores
from proxyctl.cores.xray import flat
from proxyctl.migrate import compare, convert, legacy
from proxyctl.migrate import run as mrun
from proxyctl.platform.base import Paths
from tests.unit import legacy_tree
from tests.unit.fakes import FakePlatform, make_context

SOURCES = {0: "link", 1: "sub:prov", 2: "import", 3: "v2rayn:Group A"}


class UnitPlatform(FakePlatform):
    """A fake that keeps each unit's state."""

    def __init__(self, paths, starts=True):
        super().__init__(paths, starts)
        self.state = {"xray.service": True}
        self.enabled_units = {"xray.service", "netguard.service"}
        self.fail = set()
        self.programs = {"apt-get", "ssh", "dockerd"}
        self.answers = {"dnsmasq": (0, ""), "dnscrypt-proxy": (0, ""), "nft": (0, ""),
                        "visudo": (0, "")}

    def service(self, action, name, no_block=False):
        self.calls.append((action, name))
        if action in ("start", "restart"):
            self.state[name] = name not in self.fail
        elif action == "stop":
            self.state[name] = False
        elif action == "enable":
            self.enabled_units.add(name)
        elif action == "disable":
            self.enabled_units.discard(name)
        return True

    def is_active(self, name):
        return self.state.get(name, False)

    def is_enabled(self, name):
        return name in self.enabled_units

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        return self.state.get("proxyctl-core.service") or self.state.get("xray.service")


def standin():
    spec = importlib.util.spec_from_file_location(
        "netguard_standin", os.path.join(legacy_tree.LEGACY, "netguard_standin.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def legacy_render(root, lib):
    """The stand-in's files for the guard config under root, written to lib."""
    with open(os.path.join(root, "usr/local/sbin/netguard")) as f:
        script = f.read()
    v = legacy.evaluate_conf(os.path.join(root, "etc/netguard/netguard.conf"), script)
    v["GEOSITE_FILE"] = root + v["GEOSITE_FILE"]
    v["PROXY_CONFIGS"] = " ".join(root + p for p in v["PROXY_CONFIGS"].split())
    mod = standin()
    mod.LIB = lib
    with mock.patch.dict(os.environ, v):
        return mod.render(lib)


def snapshot(root):
    """{path: (mode, content)} of every file and link under root, except migrate's own."""
    out = {}
    for d, dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root)
        if rel_d.startswith("var/lib/proxyctl/migrate"):
            continue
        for n in files + [x for x in dirs if os.path.islink(os.path.join(d, x))]:
            p = os.path.join(d, n)
            rel = os.path.relpath(p, root)
            if n.endswith("lock"):
                continue
            if os.path.islink(p):
                out[rel] = ("link", os.readlink(p))
            else:
                with open(p, "rb") as f:
                    out[rel] = (stat.S_IMODE(os.stat(p).st_mode), f.read())
    return out


class Base(unittest.TestCase):
    applied, mode = True, "on"
    guard_vars = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        with open(os.path.join(legacy_tree.FIXTURES, "xray", "legacy-auto.json")) as f:
            self.old_config = json.load(f)
        legacy_tree.build(self.root, legacy_tree.proxy_state_from_golden("auto", sources=SOURCES),
                          self.old_config, applied=self.applied, mode=self.mode,
                          guard_vars=self.guard_vars)
        legacy_render(self.root, os.path.join(self.root, "var/lib/netguard"))
        self.ctx = make_context(self.root)
        self.ctx.platform = UnitPlatform(self.ctx.paths)
        self.ctx.platform.answers[self.ctx.paths.under("usr/local/sbin/netguard")] = (0, "")
        legacy_tree._put(self.root, "bin/nc.openbsd", "", 0o755)   # the old ssh file used it
        p = mock.patch.object(mrun, "uid_of", lambda name: 990)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def lg(self):
        return legacy.find(Paths(self.root))


class ReadTest(Base):
    def test_finds_everything(self):
        lg = self.lg()
        self.assertTrue(lg.managed)
        self.assertEqual((lg.port, lg.api_port), (10808, 10809))
        self.assertEqual(lg.guard["KILL_SWITCH"], "domains")
        self.assertIn("notebooklm.google.com", lg.guard["KILL_DOMAINS"])
        self.assertEqual(lg.guard["DIRECT_GEOSITE"], "ir")
        self.assertTrue(lg.guard_applied)
        self.assertEqual(lg.guard_mode, "on")
        self.assertEqual(sorted(t.tool for t in lg.tools),
                         ["apt", "docker", "shell", "shell", "shell", "ssh"])
        self.assertEqual(sorted(lg.scripts), ["check-proxy", "netguard", "proxyctl", "use-proxy"])
        self.assertEqual(lg.core_user, "xray")
        self.assertEqual(lg.geo_version, "202611010000")

    def test_defaults_without_the_script(self):
        v = legacy.evaluate_conf(os.path.join(self.root, "etc/netguard/netguard.conf"), None)
        self.assertEqual(v["WG_MARK_BASE"], "51820")
        self.assertIn("anthropic.com", v["KILL_DOMAINS"])
        self.assertEqual(v["ALLOW_USERS"], "xray")

    def test_broken_conf(self):
        with open(os.path.join(self.root, "etc/netguard/netguard.conf"), "a") as f:
            f.write("this is not shell (\n")
        with self.assertRaises(legacy.LegacyError):
            self.lg()

    def test_git_keys(self):
        text = '[http "https://github.com/"]\n\tproxy = http://127.0.0.1:10808\n[user]\n\tx = 1\n'
        self.assertEqual(legacy.git_keys(text, "http://127.0.0.1:10808"), ["https://github.com/"])


class ConvertTest(Base):
    def test_state_renders_the_old_config(self):
        res = convert.convert(self.lg(), convert.hashes(self.lg()))
        self.assertEqual(res.problems, [])
        core = cores.get("xray", Paths("/"))
        # the old script nested the server in vnext/servers; proxyctl writes it flat
        old = dict(self.old_config, outbounds=[flat(o) for o in self.old_config["outbounds"]])
        self.assertEqual(core.render(res.state, res.settings()), old)

    def test_origins_subscriptions_raw(self):
        s = convert.convert(self.lg()).state
        c = s.connections
        self.assertEqual((c[0].origin.kind, c[1].origin.kind, c[2].origin.kind,
                          c[3].origin.kind), ("link", "sub", "config", "source"))
        self.assertEqual(c[3].origin.ref, "v2rayn-group-a")
        self.assertIn("v2rayn-group-a", s.sources)
        self.assertEqual(list(s.subscriptions), ["prov"])
        self.assertIsNone(s.subscriptions["prov"].user_agent)
        self.assertIsNotNone(c[0].endpoint)
        self.assertIsNone(c[2].endpoint)
        self.assertEqual(c[2].raw_core, "xray")
        self.assertTrue(c[0].test.ok and c[0].test.speed_failed)
        self.assertEqual([r.match for r in s.routes[:2]], [["geoip:ir"], ["geosite:ir"]])
        self.assertEqual(s.pins, {10810: "DE-1", 10811: "NL-reality"})
        self.assertEqual(s.geo["default"].geosite.version, "202611010000")
        self.assertTrue(s.geo["default"].geosite.url.endswith("/geosite.dat"))

    def test_settings(self):
        res = convert.convert(self.lg())
        st = res.settings()
        self.assertEqual(st.mode, "managed")
        self.assertEqual(st.proxy.no_proxy, ["localhost", "127.0.0.1", "::1", ".local",
                                             "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
        self.assertEqual(st.guard.allow_users, [])
        self.assertEqual(st.guard.external_configs, [])
        self.assertEqual([r.name for r in st.dns.resolver], ["internal1"])
        self.assertEqual(st.dns.resolver[0].when_connection, ["Office-VPN"])
        rules = {r.via: r.match for r in res.state.dns}
        self.assertEqual(rules["internal1"], ["domain:corp.example"])
        self.assertEqual(rules["network"], ["domain:ir", "domain:lan", "domain:home.arpa",
                                            "geosite:ir"])
        self.assertIn("160.79.104.0/23", res.state.kill)   # public-ok
        self.assertIn("domain:x.ai", res.state.kill)
        self.assertTrue(any("xray" in n for n in res.notes))

    def test_bad_names_are_renamed_everywhere(self):
        old = legacy_tree.proxy_state_from_golden("auto")
        old["connections"][0]["name"] = "auto"
        old["active"] = "auto"
        old["pins"] = {"10810": "auto"}
        res = convert.Result()
        convert.convert_state(old, res)
        new = res.renamed["auto"]
        self.assertEqual(res.state.connections[0].name, new)
        self.assertEqual(res.state.pins, {10810: new})

    def test_external_mode(self):
        os.unlink(os.path.join(self.root, legacy.STATE))
        res = convert.convert(self.lg())
        self.assertEqual(res.config["mode"], "external")
        self.assertEqual(res.config["proxy"]["port"], 10808)


class CompareTest(unittest.TestCase):
    def test_ruleset_known_and_unknown(self):
        old = ('add table inet netguard\nadd rule inet netguard block limit rate 10/minute log '
               'prefix "netguard-block: " level info\n'
               "add rule inet netguard output meta skuid { 101, 7 } accept\n"
               "add element inet netguard killnet4 { 192.0.2.1 }\n")
        new = ('# header\nadd table inet proxyctl\nadd rule inet proxyctl block limit rate '
               '10/minute log prefix "proxyctl-block: " level info\n'
               "add rule inet proxyctl output meta skuid { 990, 7 } accept\n"
               "add element inet proxyctl killnet4 { 192.0.2.1/32 }\n"
               "add rule inet proxyctl forward ip daddr { 203.0.113.5/32 } accept\n")
        known, unknown = compare.ruleset(old, new, "netguard", "netguard-block: ", "proxyctl",
                                         "proxyctl-block: ", {"101": "990"}, ["203.0.113.5"])
        self.assertEqual(unknown, [])
        self.assertTrue(any("forwarded" in k for k in known))
        _, unknown = compare.ruleset(old, new.replace("{ 990, 7 }", "{ 990 }"), "netguard",
                                     "netguard-block: ", "proxyctl", "proxyctl-block: ",
                                     {"101": "990"})
        self.assertEqual(len(unknown), 3, unknown)
        self.assertFalse(any("990" in u or "203.0" in u for u in unknown))

    def test_ruleset_forward_from_every_interface_is_known(self):
        head = ("add table inet netguard\n"
                "add rule inet netguard forward ct state established,related accept\n")
        old = (head + 'add rule inet netguard forward iifname "docker*" jump block\n'
               'add rule inet netguard forward iifname "br-*" jump block\n')
        new = head.replace("netguard", "proxyctl") + "add rule inet proxyctl forward jump block\n"
        known, unknown = compare.ruleset(old, new, "netguard", "netguard-block: ", "proxyctl",
                                         "proxyctl-block: ", {})
        self.assertEqual(unknown, [])
        self.assertTrue(any("every interface" in k for k in known), known)
        # only that exchange: a new block without the old pair is not explained by it
        _, unknown = compare.ruleset(head, new, "netguard", "netguard-block: ", "proxyctl",
                                     "proxyctl-block: ", {})
        self.assertEqual(len(unknown), 1, unknown)

    def test_ruleset_more_time_services_are_known(self):
        old = "add rule inet netguard output meta skuid 102 udp dport 123 accept\n"
        new = old.replace("netguard", "proxyctl")
        new += (new.replace("102", "103") + "add rule inet proxyctl output meta skuid 0 udp sport "
                "123 udp dport 123 accept\n")
        known, unknown = compare.ruleset(old, new, "netguard", "netguard-block: ", "proxyctl",
                                         "proxyctl-block: ", {})
        self.assertEqual(unknown, [])
        self.assertTrue(any("chrony" in k for k in known), known)

    def test_dnsmasq_by_meaning(self):
        old = ("port=53\nservers-file=/x\nserver=/a.example/b.example/127.0.0.1#5300\n"
               "nftset=/a.example/b.example/4#inet#netguard#kill4,6#inet#netguard#kill6\n"
               "server=192.0.2.1\n")
        new = ("port=53\nconf-file=/y\nserver=/a.example/127.0.0.1#5300\n"
               "nftset=/a.example/4#inet#proxyctl#kill4,6#inet#proxyctl#kill6\n"
               "server=/b.example/127.0.0.1#5300\n"
               "nftset=/b.example/4#inet#proxyctl#kill4,6#inet#proxyctl#kill6\n"
               "server=/corp.example/192.0.2.1\nserver=192.0.2.1\n")
        known, unknown = compare.dnsmasq([old], [new], "netguard", "proxyctl",
                                         resolver_names=["corp.example"], network=["192.0.2.1"])
        self.assertEqual(unknown, [])
        _, unknown = compare.dnsmasq([old], [new.replace("server=192.0.2.1", "server=192.0.2.9")],
                                     "netguard", "proxyctl", private_names=["corp.example"])
        self.assertIn("DNS: names without a rule go to other servers", unknown)

    def test_core_config_paths_only(self):
        _, unknown = compare.core_config({"a": {"password": "s3cret"}}, {"a": {"password": "x"}})
        self.assertEqual(unknown, ["core config: /a/password differs"])


class PlanTest(Base):
    def test_plan_is_clean_and_changes_nothing(self):
        before = snapshot(self.root)
        p = mrun.make_plan(self.ctx)
        self.assertEqual(p.problems, [], p.problems)
        self.assertEqual(p.unknown, [], p.unknown)
        self.assertFalse(p.blocked)
        after = snapshot(self.root)
        self.assertEqual(before, after)
        d = mrun.plan_dir(self.ctx.paths)
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        for name in ("config.toml", "state.json", "core-config.json", "report.json"):
            self.assertTrue(os.path.exists(os.path.join(d, name)), name)
        self.assertNotIn(("stop", "xray.service"), self.ctx.platform.calls)
        report = json.dumps(p.report())
        self.assertNotIn("xxxx", report)        # the subscription's token
        self.assertTrue(any("netguard" in a for a in p.actions))

    def test_changed_guard_is_an_unknown_difference(self):
        with open(os.path.join(self.root, "var/lib/netguard/dnsmasq.conf"), "a") as f:
            f.write("server=/extra.example/192.0.2.77\n")
        p = mrun.make_plan(self.ctx)
        self.assertTrue(p.blocked)
        self.assertIn("DNS: names under extra.example go to other servers", p.unknown)

    def test_existing_connections_block(self):
        from tests.unit.test_xray import state_from_links
        self.ctx.store.save(state_from_links(1))
        p = mrun.make_plan(self.ctx)
        self.assertTrue(any("already has connections" in x for x in p.problems))

    def test_nothing_there(self):
        ctx = make_context(tempfile.mkdtemp(dir=self.root))
        with self.assertRaises(mrun.MigrateError):
            mrun.make_plan(ctx)


class RunTest(Base):
    def run_it(self, **kw):
        mrun.make_plan(self.ctx)
        return mrun.start(self.ctx, **kw)

    def test_run_then_rollback_restores_everything(self):
        before = snapshot(self.root)
        plat = self.ctx.platform
        plat.state["docker.service"] = True
        lines = self.run_it()
        self.assertTrue(any("trial" in x for x in lines), lines)
        r = mrun.Run.current(self.ctx.paths)
        self.assertEqual(r.phase, "trial")
        t = [c for c in plat.calls if c[0] == "timer-start"][0]
        self.assertEqual(t[1], mrun.TIMER)
        self.assertEqual(t[3][-4:], ("migrate", "rollback", "--timer", r.stamp))
        # the switch
        self.assertFalse(plat.state["xray.service"])
        self.assertTrue(plat.state["proxyctl-core.service"])
        self.assertNotIn("xray.service", plat.enabled_units)
        self.assertIn(("run", ("nft", "insert", "rule", "inet", "netguard", "output", "meta",
                               "skuid", "990", "accept")), plat.calls)
        self.assertIn(("nft-remove", "netguard"), plat.calls)
        calls = [c for c in plat.calls if c[0] in ("stop", "nft-apply", "nft-remove")]
        self.assertLess(calls.index(("nft-apply", os.path.join(self.root, "var/lib/proxyctl/"
                                                                "guard/ruleset.nft.new"))),
                        calls.index(("nft-remove", "netguard")))
        state = self.ctx.store.load()
        self.assertEqual(len(state.connections), 13)
        u = self.ctx.paths.under
        self.assertTrue(os.path.exists(u("etc/proxyctl/config.toml")))
        self.assertFalse(os.path.exists(u("etc/apt/apt.conf.d/95old-proxy")))
        self.assertTrue(os.path.exists(u("etc/apt/apt.conf.d/95proxyctl")))
        with open(u("etc/environment")) as f:
            env = f.read()
        self.assertNotIn("# BEGIN old proxy", env)
        self.assertIn("# BEGIN proxyctl", env)
        self.assertNotIn(("restart", "docker.service"), plat.calls)   # same settings
        self.assertTrue(os.path.exists(u("usr/local/sbin/proxyctl.legacy")))
        self.assertFalse(os.path.exists(u("usr/local/sbin/proxyctl")))
        with open(u("usr/local/sbin/netguard")) as f:
            self.assertIn("proxyctl guard", f.read())
        self.assertFalse(os.path.exists(u("etc/NetworkManager/conf.d/90-netguard.conf")))
        with open(u("var/lib/proxyctl/guard/resolv.conf.orig")) as f:
            self.assertIn("192.0.2.1", f.read())
        self.assertEqual(self.ctx.core.linked_version(), "1.8.24")
        self.assertEqual(mrun.status(self.ctx)["phase"], "trial")
        with self.assertRaises(mrun.MigrateError):
            mrun.start(self.ctx)
        # back
        plat.calls.clear()
        out = mrun.rollback(self.ctx, r.stamp)
        self.assertIn("rolled back", out[0])
        self.assertEqual(snapshot(self.root), before)
        self.assertTrue(plat.state["xray.service"])
        self.assertIn("xray.service", plat.enabled_units)
        self.assertFalse(plat.state.get("proxyctl-core.service"))
        self.assertIn(("run", (u("usr/local/sbin/netguard"), "refresh")), plat.calls)
        self.assertEqual(mrun.Run.current(self.ctx.paths).phase, "rolled-back")
        self.assertIn("nothing to do", mrun.rollback(self.ctx, r.stamp)[0])

    def test_new_core_that_does_not_start(self):
        before = snapshot(self.root)
        self.ctx.platform.fail.add("proxyctl-core.service")
        mrun.make_plan(self.ctx)
        with self.assertRaises(mrun.MigrateError) as e:
            mrun.start(self.ctx)
        self.assertIn("moving the core failed", str(e.exception))
        self.assertIn("put back", str(e.exception))
        self.assertEqual(snapshot(self.root), before)
        self.assertTrue(self.ctx.platform.state["xray.service"])
        self.assertEqual(mrun.Run.current(self.ctx.paths).phase, "rolled-back")
        self.assertNotIn(mrun.TIMER, self.ctx.platform.timers)

    def test_guard_refused_rolls_back(self):
        before = snapshot(self.root)
        self.ctx.platform.nft_ok = False
        mrun.make_plan(self.ctx)
        with self.assertRaises(mrun.MigrateError) as e:
            mrun.start(self.ctx)
        self.assertIn("moving guard failed", str(e.exception))
        self.assertEqual(snapshot(self.root), before)
        self.assertTrue(self.ctx.platform.state["xray.service"])

    def test_no_timer_no_change(self):
        before = snapshot(self.root)
        self.ctx.platform.timer_ok = False
        mrun.make_plan(self.ctx)
        with self.assertRaises(mrun.MigrateError):
            mrun.start(self.ctx)
        self.assertEqual(snapshot(self.root), before)

    def test_needs_a_current_plan(self):
        with self.assertRaises(mrun.MigrateError):
            mrun.start(self.ctx)
        mrun.make_plan(self.ctx)
        with open(os.path.join(self.root, legacy.ENV), "a") as f:
            f.write("API_PORT=10900\n")
        with self.assertRaises(mrun.MigrateError) as e:
            mrun.start(self.ctx)
        self.assertIn("changed since", str(e.exception))

    def test_keep_and_finish(self):
        self.run_it()
        self.assertIn("kept", mrun.keep(self.ctx)[0])
        self.assertNotIn(mrun.TIMER, self.ctx.platform.timers)
        u = self.ctx.paths.under
        lines = mrun.finish(self.ctx)
        self.assertIn("removed", lines[0])
        for rel in ("usr/local/etc/xray", "usr/local/bin/xray", "etc/netguard", "var/lib/netguard",
                    "usr/local/sbin/netguard", "usr/local/sbin/proxyctl.legacy",
                    "etc/systemd/system/xray.service"):
            self.assertFalse(os.path.lexists(u(rel)), rel)
        r = mrun.Run.current(self.ctx.paths)
        self.assertFalse(os.path.exists(os.path.join(r.dir, "files")))
        self.assertTrue(os.path.exists(u("etc/proxyctl/config.toml")))
        with self.assertRaises(mrun.MigrateError):
            mrun.rollback(self.ctx)

    def test_hand_rollback_after_keep(self):
        before = snapshot(self.root)
        self.run_it()
        mrun.keep(self.ctx)
        mrun.rollback(self.ctx)
        self.assertEqual(snapshot(self.root), before)


class OffGuardTest(Base):
    """The old guard off but kept: the new one is kept too, and comes on at the next boot."""
    applied, mode = False, "on"

    def test_kept_not_applied(self):
        mrun.make_plan(self.ctx)
        mrun.start(self.ctx)
        u = self.ctx.paths.under
        self.assertTrue(os.path.exists(u("var/lib/proxyctl/guard/kept.json")))
        self.assertFalse(os.path.exists(u("run/proxyctl/guard-applied.json")))
        self.assertNotIn(("nft-remove", "netguard"), self.ctx.platform.calls)


class CliTest(Base):
    def test_cli(self):
        import contextlib
        import io

        from proxyctl.cli import main
        out = io.StringIO()
        plat = self.ctx.platform
        with mock.patch("proxyctl.cli.common.current_platform", lambda paths: plat), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = main(["--root", self.root, "--no-color", "migrate", "plan"])
            self.assertEqual(rc or 0, 0, out.getvalue())
            rc = main(["--root", self.root, "migrate", "status"])
        self.assertIn("nothing blocks the run", out.getvalue())
        self.assertIn("planned", out.getvalue())


if __name__ == "__main__":
    unittest.main()
