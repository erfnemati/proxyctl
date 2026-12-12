import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import pipeline
from proxyctl.pipeline import ApplyError

from tests.unit.fakes import make_context
from tests.unit.test_xray import state_from_links


class PipelineTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def ctx(self, starts=True, check=True, installed=True):
        ctx = make_context(self.root, starts)
        ctx.core.check = mock.Mock(return_value=check)
        ctx.core.installed = mock.Mock(return_value=installed)
        for name in ("geosite.dat", "geoip.dat"):
            os.makedirs(ctx.paths.geo, exist_ok=True)
            open(os.path.join(ctx.paths.geo, name), "w").close()
        return ctx

    def config(self, ctx):
        with open(ctx.paths.core_config) as f:
            return json.load(f)

    def test_success_saves_state_and_config(self):
        ctx = self.ctx()
        s = state_from_links(2)
        self.assertEqual(pipeline.apply(ctx, s), "core restarted")
        self.assertEqual(ctx.store.load(), s)
        self.assertEqual(self.config(ctx)["outbounds"][0]["tag"], "c-DE-1")
        self.assertIn(("reset-failed", "proxyctl-core.service"), ctx.platform.calls)
        self.assertTrue(ctx.platform.enabled)
        with open(ctx.paths.names) as f:
            self.assertEqual(f.read(), "DE-1\nNL-reality\n")
        self.assertFalse(os.path.exists(ctx.paths.core_config + ".prev"))

    def test_unchanged_does_not_restart(self):
        ctx = self.ctx()
        pipeline.apply(ctx, state_from_links(2))
        n = len(ctx.platform.calls)
        self.assertIn("did not change", pipeline.apply(ctx, state_from_links(2)))
        self.assertEqual(len(ctx.platform.calls), n)

    def test_rejected_config_changes_nothing(self):
        ctx = self.ctx(check=False)
        with self.assertRaises(ApplyError):
            pipeline.apply(ctx, state_from_links(2))
        self.assertFalse(ctx.store.exists())
        self.assertEqual(os.listdir(os.path.dirname(ctx.paths.core_config)), [])

    def test_failed_start_rolls_back(self):
        ctx = self.ctx(starts=[True, False, True])
        pipeline.apply(ctx, state_from_links(1))
        with self.assertRaises(ApplyError) as cm:
            pipeline.apply(ctx, state_from_links(2))
        self.assertIn("runs again", str(cm.exception))
        self.assertEqual(len(ctx.store.load().connections), 1)
        self.assertEqual(len(self.config(ctx)["outbounds"]), 3)

    def test_failed_start_still_down(self):
        ctx = self.ctx(starts=[True, False, False])
        pipeline.apply(ctx, state_from_links(1))
        with self.assertRaises(ApplyError) as cm:
            pipeline.apply(ctx, state_from_links(2))
        self.assertIn("still not running", str(cm.exception))

    def test_no_core_or_external_only_saves(self):
        ctx = self.ctx(installed=False)
        self.assertIn("install the core", pipeline.apply(ctx, state_from_links(1)))
        self.assertTrue(ctx.store.exists())
        ctx2 = make_context(self.root + "/x", config_text='mode = "external"')
        self.assertIn("external", pipeline.apply(ctx2, state_from_links(1)))

    def test_missing_geo_file(self):
        ctx = self.ctx()
        os.unlink(os.path.join(ctx.paths.geo, "geoip.dat"))
        with self.assertRaises(ApplyError):
            pipeline.apply(ctx, state_from_links(1))

    def test_swap_files_rolls_back(self):
        ctx = self.ctx(starts=[False, True])
        ctx.platform.active = True
        dest = os.path.join(self.root, "f")
        with open(dest, "w") as f:
            f.write("old")
        with open(dest + ".new", "w") as f:
            f.write("new")
        with self.assertRaises(ApplyError):
            pipeline.swap_files(ctx, {dest: dest + ".new"})
        with open(dest) as f:
            self.assertEqual(f.read(), "old")
