"""Automatic updates: the timer, the switch, the scheduled run and proxyctl's own update."""
import itertools
import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import autoupdate, geo, net, package, pipeline, subscriptions, updates
from proxyctl.model import GeoFile, GeoSource, Route, State, Subscription
from proxyctl.pipeline import ApplyError
from tests.unit.fakes import make_context
from tests.unit.test_admin import Base
from tests.unit.test_updates import fake_zip
from tests.unit.test_xray import state_from_links

SITE = geo.build_geosite({"private": [("full", "localhost")], "google": [("domain", "g.example")]})


class TimerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def ctx(self, text=""):
        return make_context(self.tmp.name, config_text=text)

    def test_on_by_default(self):
        ctx = self.ctx()
        self.assertEqual(autoupdate.sync(ctx), "automatic updates: daily (geo, subs)")
        plat = ctx.platform
        self.assertTrue(plat.is_enabled(autoupdate.TIMER) and plat.is_active(autoupdate.TIMER))
        self.assertIn("OnCalendar=daily\n", plat.units[autoupdate.TIMER])
        self.assertIn("RandomizedDelaySec=", plat.units[autoupdate.TIMER])
        self.assertIn(" update --scheduled\n", plat.units[autoupdate.SERVICE])
        n = len(plat.calls)
        autoupdate.sync(ctx)                       # nothing changed: the timer is left alone
        self.assertEqual(plat.calls[n:], [])

    def test_off_by_config_switch_or_no_parts(self):
        for text in ("[update]\nauto = false", "[update]\ngeo = false\nsubs = false"):
            ctx = self.ctx()
            autoupdate.sync(ctx)
            ctx.settings = self.ctx(text).settings
            self.assertIn("off", autoupdate.sync(ctx))
            self.assertFalse(ctx.platform.is_enabled(autoupdate.TIMER))
            self.assertFalse(ctx.platform.is_active(autoupdate.TIMER))
        ctx = self.ctx()
        autoupdate.switch(ctx, False)
        self.assertIn("off", autoupdate.sync(ctx))
        self.assertFalse(ctx.platform.is_enabled(autoupdate.TIMER))
        autoupdate.switch(ctx, True)
        autoupdate.sync(ctx)
        self.assertTrue(ctx.platform.is_enabled(autoupdate.TIMER))

    def test_new_interval_restarts_the_timer(self):
        ctx = self.ctx()
        autoupdate.sync(ctx)
        ctx.settings = self.ctx('[update]\ninterval = "weekly"\nself = true').settings
        self.assertEqual(autoupdate.sync(ctx), "automatic updates: weekly (geo, subs, self)")
        self.assertEqual(ctx.platform.calls[-1], ("restart", autoupdate.TIMER))

    def test_another_root_touches_no_unit(self):
        ctx = self.ctx()
        ctx.platform.owns_units = lambda: False
        autoupdate.sync(ctx)
        self.assertEqual((ctx.platform.units, ctx.platform.calls), ({}, []))

    def test_package_hooks(self):
        ctx = self.ctx()
        package.configure(ctx)                     # not set up yet: no timer
        self.assertFalse(ctx.platform.is_enabled(autoupdate.TIMER))
        ctx.store.save(State())
        lines = package.configure(ctx, "0.0.1")
        self.assertTrue(any("automatic updates: daily" in x for x in lines), lines)
        self.assertEqual(package.configure(ctx, "0.0.1"), [])
        package.remove(ctx)
        self.assertFalse(ctx.platform.is_enabled(autoupdate.TIMER))
        self.assertFalse(ctx.platform.is_active(autoupdate.TIMER))
        autoupdate.switch(ctx, False)              # turned off: an upgrade keeps it off
        package.configure(ctx, "0.0.1")
        self.assertFalse(ctx.platform.is_enabled(autoupdate.TIMER))


class ScheduledTest(Base):
    def setUp(self):
        super().setUp()
        self.ctx = make_context(self.root)
        self.plat = self.ctx.platform
        state = state_from_links(2)
        updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        state.subscriptions = {"a": Subscription("https://example.com/a"),
                               "b": Subscription("https://example.com/b")}
        self.ctx.store.save(state)
        self.plat.calls.clear()

    def config(self, text):
        path = self.path("etc/proxyctl/config.toml")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def test_default_parts_only(self):
        with mock.patch.object(updates, "update_geo", return_value=["geo ok"]) as g, \
                mock.patch.object(subscriptions, "update", return_value=["sub ok"]) as s, \
                mock.patch.object(updates, "update_core") as c, \
                mock.patch.object(updates, "update_self") as me:
            out = self.ok("update", "--scheduled")
        self.assertIn("geo ok", out)
        self.assertEqual((g.call_count, s.call_count), (1, 2))
        c.assert_not_called()
        me.assert_not_called()

    def test_self_runs_last(self):
        self.config("[update]\ncore = true\nself = true\n")
        order = []

        def note(name):
            return lambda *a, **kw: order.append(name) or [name]
        with mock.patch.object(updates, "update_geo", side_effect=note("geo")), \
                mock.patch.object(subscriptions, "update", side_effect=note("sub")), \
                mock.patch.object(updates, "update_core", side_effect=note("core")), \
                mock.patch.object(updates, "update_self", side_effect=note("self")):
            self.ok("update", "--scheduled")
        self.assertEqual(order, ["geo", "sub", "sub", "core", "self"])

    def test_a_stopped_core_is_left_alone(self):
        self.plat.active = False
        with mock.patch.object(updates, "update_geo") as g:
            self.assertIn("not running", self.ok("update", "--scheduled"))
        g.assert_not_called()
        self.assertNotIn(("restart", "proxyctl-core.service"), self.plat.calls)

    def test_config_turned_off_by_hand(self):
        self.ok("update", "auto", "on")
        self.config("[update]\nauto = false\n")
        with mock.patch.object(updates, "update_geo") as g:
            self.assertIn("off", self.ok("update", "--scheduled"))
        g.assert_not_called()
        self.assertFalse(self.plat.is_enabled(autoupdate.TIMER))

    def test_one_failing_subscription_does_not_stop_the_other(self):
        def update(ctx, state, name):
            if name == "a":
                raise subscriptions.SubError("subscription a: no answer")
            return ["b is new"]
        with mock.patch.object(subscriptions, "update", side_effect=update):
            rc, out, err = self.run_cli("update", "subs")
        self.assertEqual((rc, "b is new" in out), (1, True))
        self.assertIn("not updated: sub a", err)

    def test_all_subscriptions_failing_changes_nothing(self):
        self.plat.active = False
        with mock.patch.object(subscriptions, "update",
                               side_effect=subscriptions.SubError("no answer")):
            rc, _, err = self.run_cli("update", "subs")
        self.assertEqual(rc, 1)
        self.assertIn("sub a, sub b", err)
        self.assertNotIn(("restart", "proxyctl-core.service"), self.plat.calls)

    def test_a_geo_update_that_stops_the_core_is_rolled_back(self):
        self.plat.starts = [False, True]
        with mock.patch.object(net, "url_checksum", return_value=(net.sha256(SITE), "2")), \
                mock.patch.object(net, "fetch", return_value=SITE), \
                mock.patch.object(subscriptions, "update", return_value=[]), \
                mock.patch.object(pipeline, "time", mock.Mock(
                    monotonic=mock.Mock(side_effect=itertools.count(0, 60)))), \
                mock.patch.dict(self.ctx.core.geo_urls, clear=True,
                                geosite="https://example.com/geosite.dat"):
            rc, _, err = self.run_cli("update", "--scheduled")
        self.assertEqual(rc, 1)
        self.assertIn("runs again", err)
        self.assertTrue(self.plat.active)
        self.assertEqual(geo.categories(self.path("var/lib/proxyctl/geo/geosite.dat")),
                         ["private"])

    def test_switch_command(self):
        self.assertIn("daily (geo, subs)", self.ok("update", "auto"))
        self.assertIn("off", self.ok("update", "auto", "off"))
        self.assertFalse(json.loads(self.ok("update", "auto", "--json"))["on"])
        self.assertIn("daily", self.ok("update", "auto", "on"))
        self.assertTrue(self.plat.is_enabled(autoupdate.TIMER))
        self.config("[update]\nauto = false\n")
        rc, _, err = self.run_cli("update", "auto", "on")
        self.assertEqual((rc, "config.toml" in err), (1, True))
        rc, _, _ = self.run_cli("update", "geo", "off")
        self.assertEqual(rc, 1)


class InitTest(Base):
    def test_init_sets_the_timer(self):
        self.assertIn("proxyctl update auto off", self.ok("init"))
        self.assertTrue(self.plat.is_enabled(autoupdate.TIMER))


class DefaultGeoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ctx = make_context(self.tmp.name)
        self.state = state_from_links(1)
        updates.install_core(self.ctx, self.state, fake_zip("1.0.0"))

    def update(self, site):
        ip = geo.build_geoip({"private": ["10.0.0.0/8"]})
        files = {url: site if kind == "geosite" else ip
                 for kind, url in self.ctx.core.geo_urls.items()}
        with mock.patch.object(net, "url_checksum",
                               side_effect=lambda c, u: (net.sha256(files[u]), None)), \
                mock.patch.object(net, "fetch", side_effect=lambda c, u, **kw: files[u]):
            return updates.update_geo(self.ctx, self.state)

    def test_bundled_files_get_updates(self):
        lines = self.update(SITE)
        self.assertEqual(len(lines), 1)            # geoip is the bundled one still
        self.assertIn("geo default geosite", lines[0])
        path = os.path.join(self.ctx.paths.geo, "geosite.dat")
        self.assertEqual(geo.categories(path), ["private", "google"])
        self.assertEqual(self.state.geo["default"].geosite.url,
                         self.ctx.core.geo_urls["geosite"])
        self.assertEqual(self.update(SITE), ["geo default: up to date"])

    def test_a_file_the_user_gave_stays(self):
        self.state.geo["default"] = GeoSource(GeoFile(None, "file", "0" * 64))
        self.assertIn("no URL", self.update(SITE)[0])

    def test_a_category_in_use_must_stay(self):
        self.update(SITE)
        self.state.kill = ["geosite:google"]
        smaller = geo.build_geosite({"private": [("full", "localhost")]})
        with self.assertRaises(geo.GeoError) as cm:
            self.update(smaller)
        self.assertIn("google", str(cm.exception))
        self.state.kill = []
        self.state.routes = [Route(["geosite:never-there"], "direct")]
        self.update(smaller)                       # that one was missing before, too


class SelfUpdateTest(unittest.TestCase):
    DEB = b"a package"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ctx = make_context(self.tmp.name)
        self.version, self.apt_rc, self.apt = "0.1.0", 0, []
        self.ctx.platform.answers = {
            "dpkg-query": lambda cmd: (0, f"installed {self.version}"),
            "dpkg-deb": lambda cmd: (0, "Package: proxyctl\nVersion: 0.2.0\n"),
            "env": self.install}

    def install(self, cmd):
        self.apt.append(cmd)
        with open(cmd[-1], "rb") as f:
            self.assertEqual(f.read(), self.DEB)
        if self.apt_rc == 0:
            self.version = "0.2.0"
        return self.apt_rc, ""

    def update(self, tag="v0.2.0", sha=None, assets=("proxyctl_0.2.0_all.deb", "SHA256SUMS"),
               **kw):
        sums = (f"{'1' * 64}  ./other.deb\n{sha or net.sha256(self.DEB)}  "
                "./proxyctl_0.2.0_all.deb\n").encode()
        rel = (tag, {n: {"name": n, "browser_download_url": n} for n in assets})
        with mock.patch.object(net, "latest_release", return_value=rel), \
                mock.patch.object(net, "fetch", side_effect=lambda c, u, **k: sums
                                  if u == "SHA256SUMS" else self.DEB):
            return updates.update_self(self.ctx, **kw)

    def test_installs_a_newer_release(self):
        self.assertEqual(self.update(), "proxyctl: 0.1.0 -> 0.2.0")
        self.assertEqual(len(self.apt), 1)
        self.assertIn("latest", self.update())
        self.assertEqual(len(self.apt), 1)

    def test_versions(self):
        self.version = "0.2.0~dev0"                # a pre-release is older than its release
        self.assertIn("-> 0.2.0", self.update())
        self.version = "0.10.0"
        self.assertIn("latest", self.update(force=True))
        with self.assertRaises(net.NetError):
            self.update(tag="nightly")

    def test_refuses_bad_checksums(self):
        with self.assertRaises(net.NetError) as cm:
            self.update(sha="f" * 64)
        self.assertIn("mismatch", str(cm.exception))
        with self.assertRaises(net.NetError):
            self.update(assets=("proxyctl_0.2.0_all.deb",))
        self.assertEqual(self.apt, [])

    def test_refuses_another_package(self):
        self.ctx.platform.answers["dpkg-deb"] = (0, "Package: other\nVersion: 0.2.0\n")
        with self.assertRaises(ApplyError):
            self.update()
        self.assertEqual(self.apt, [])

    def test_apt_failing(self):
        self.apt_rc = 100
        with self.assertRaises(ApplyError):
            self.update()

    def test_no_release_yet_and_no_package(self):
        with mock.patch.object(net, "latest_release", side_effect=net.NetError("HTTP 404", 404)):
            self.assertIn("no release yet", updates.update_self(self.ctx))
        with mock.patch.object(net, "latest_release", side_effect=net.NetError("timed out")):
            with self.assertRaises(net.NetError):
                updates.update_self(self.ctx)
        self.ctx.platform.answers["dpkg-query"] = (1, "")
        self.assertIn("not installed from the .deb", updates.update_self(self.ctx))


if __name__ == "__main__":
    unittest.main()
