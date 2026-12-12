"""The v2rayN reader, import and sync, against databases built from schema-only fixtures with
made-up rows."""
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

from proxyctl import cores, links
from proxyctl.cli import main
from proxyctl.model import Connection, Origin, Route, State
from proxyctl.platform import Paths
from proxyctl.sources import v2rayn
from tests.unit import v2rayn_db as vdb
from tests.unit.fakes import FakePlatform

UUID = "11111111-2222-3333-4444-555555555555"
SUPPORTS = cores.get("xray", Paths("/nonexistent")).supports


def rows():
    return [
        vdb.profile("p1", 5, "DE 1", "de.example.com", 443, UUID, Network="tcp",
                    StreamSecurity="reality", Sni="www.example.com", Fingerprint="chrome",
                    PublicKey="pubkey", ShortId="ab", Flow="xtls-rprx-vision", Security="none",
                    Subid="s-main", IsSub=1),
        vdb.profile("p2", 1, "NL ws", "nl.example.com", 8443, UUID, Network="ws",
                    StreamSecurity="tls", RequestHost="cdn.example.com", Path="/ws",
                    Security="auto", Subid="s-main", IsSub=1),
        vdb.profile("p3", 6, "trojan grpc", "203.0.113.5", 443, "example-pass", Network="grpc",
                    StreamSecurity="tls", Path="svc", HeaderType="multi", Sni="t.example.com"),
        vdb.profile("p4", 3, "ss", "198.51.100.4", 8388, "example-ss",
                    Security="aes-128-gcm"),
        vdb.profile("p5", 4, "chain hop", "192.0.2.9", 1080, "pw", Security="user"),
        vdb.profile("p6", 7, "hy2", "192.0.2.10", 443, "x"),
        vdb.profile("p7", 2, "custom", "", 0),
        vdb.profile("p8", 101, "group", "", 0),
    ]


SUBS = [{"Id": "s-main", "Remarks": "main", "Url": "https://example.com/sub", "Enabled": 1},
        {"Id": "s-hand", "Remarks": "manual", "Url": "", "Enabled": 1}]
ORDER = ["p3", "p1", "p2", "p4", "p5", "p6", "p7", "p8"]


class ReaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "guiNDB.db")

    def tearDown(self):
        self.tmp.cleanup()

    def snap(self, profiles=None, layout="layout-2026.sql", order=ORDER):
        vdb.build(self.db, rows() if profiles is None else profiles, SUBS, order, layout)
        with contextlib.closing(v2rayn.open_snapshot(self.db)) as db:
            return v2rayn.read(db)

    def test_both_layouts(self):
        for layout in ("layout-2026.sql", "layout-classic.sql"):
            snap = self.snap(layout=layout)
            self.assertEqual([p.id for p in snap.profiles][:4], ["p3", "p1", "p2", "p4"])
            items, skipped = v2rayn.wanted(snap)
            self.assertEqual([p.id for p, _ in items], ["p3", "p1", "p2", "p4"])
            self.assertEqual(sum(skipped.values()), 4, skipped)
            e = dict((p.id, e) for p, e in items)
            self.assertEqual(e["p1"].params, {"type": "tcp", "security": "reality",
                                              "sni": "www.example.com", "fp": "chrome",
                                              "pbk": "pubkey", "sid": "ab",
                                              "flow": "xtls-rprx-vision", "encryption": "none"})
            self.assertEqual(e["p2"].params["host"], "cdn.example.com")
            self.assertEqual(e["p2"].params["scy"], "auto")
            self.assertEqual(e["p3"].params["serviceName"], "svc")
            self.assertEqual(e["p3"].params["mode"], "multi")
            self.assertNotIn("path", e["p3"].params)
            self.assertEqual(e["p4"].params, {"method": "aes-128-gcm"})
            for _, ep in items:
                self.assertEqual(SUPPORTS(ep), (True, None))
            self.assertEqual(snap.group(snap.profiles[1]), "main")

    def test_include_types_and_only(self):
        snap = self.snap()
        items, _ = v2rayn.wanted(snap, include_types=("socks",))
        socks = [e for p, e in items if p.id == "p5"][0]
        self.assertEqual((socks.protocol, socks.secret, socks.params), ("socks", "pw",
                                                                         {"user": "user"}))
        items, _ = v2rayn.wanted(snap, only=["main"])
        self.assertEqual([p.id for p, _ in items], ["p1", "p2"])
        items, _ = v2rayn.wanted(snap, only=["none"])
        self.assertEqual([p.id for p, _ in items], ["p3", "p4"])

    def test_json_columns(self):
        p = vdb.profile("j1", 5, "json", "j.example.com", 443, UUID, Network="ws",
                        TransportExtra=json.dumps({"Path": "/from-json", "RequestHost": "h"}),
                        ProtoExtra=json.dumps({"Flow": ""}))
        snap = self.snap([p])
        (prof, e), = v2rayn.wanted(snap)[0]
        self.assertEqual((e.params["path"], e.params["host"]), ("/from-json", "h"))

    def test_bad_databases(self):
        with open(self.db, "w") as f:
            f.write("not a database")
        with self.assertRaises(v2rayn.SourceError):
            v2rayn.read(v2rayn.open_snapshot(self.db))
        os.unlink(self.db)
        db = sqlite3.connect(self.db)
        db.execute('CREATE TABLE "ProfileItem" ("IndexId" varchar, "ConfigType" integer, '
                   '"Address" varchar, "Remarks" varchar)')
        db.commit()
        db.close()
        with self.assertRaises(v2rayn.SourceError) as e, \
                contextlib.closing(v2rayn.open_snapshot(self.db)) as db:
            v2rayn.read(db)
        self.assertIn("no Port column", str(e.exception))
        with self.assertRaises(v2rayn.SourceError):
            v2rayn.open_snapshot(os.path.join(self.tmp.name, "missing.db"))

    def test_from_bytes(self):
        vdb.build(self.db, rows(), SUBS, ORDER)
        with open(self.db, "rb") as f, \
                contextlib.closing(v2rayn.open_snapshot(data=f.read())) as db:
            snap = v2rayn.read(db)
        self.assertEqual(len(snap.profiles), 8)


class ImportSyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "guiNDB.db")

    def tearDown(self):
        self.tmp.cleanup()

    def snap(self, profiles=None, order=ORDER):
        vdb.build(self.db, rows() if profiles is None else profiles, SUBS, order)
        with contextlib.closing(v2rayn.open_snapshot(self.db)) as db:
            return v2rayn.read(db)

    def test_import_once(self):
        state = State()
        lines = v2rayn.import_once(state, self.snap(), "v2rayn", SUPPORTS, db=self.db)
        self.assertEqual(state.names(), ["trojan-grpc", "DE-1", "NL-ws", "ss"])
        self.assertEqual(list(state.subscriptions), ["main"])
        self.assertEqual(state.get("DE-1").origin.to_dict(), {"kind": "sub", "ref": "main"})
        self.assertEqual(state.get("ss").origin.to_dict(),
                         {"kind": "source", "ref": "v2rayn", "id": "p4"})
        self.assertIn("subscriptions (proxyctl updates them from now on): main", lines)
        with self.assertRaises(v2rayn.SourceError):      # all there already
            v2rayn.import_once(state, self.snap(), "v2rayn", SUPPORTS)
        lines = v2rayn.import_once(state, self.snap([rows()[3]]), "v2rayn", SUPPORTS,
                                   replace=True)
        self.assertEqual(len([c for c in state.connections if c.origin.kind == "source"]), 1)

    def test_selected(self):
        snap = self.snap()
        snap.selected = "p2"
        state = State()
        v2rayn.import_once(state, snap, "v2rayn", SUPPORTS, selected=True)
        self.assertEqual(state.names(), ["NL-ws"])

    def sync_state(self):
        state = State()
        state.connections.append(Connection("mine", links.parse(
            "trojan://k@hand.example.com:443#mine")[1], origin=Origin("link")))
        state.sources["v2rayn"] = v2rayn.Source(v2rayn.KIND, self.db, True)
        return state

    def test_sync(self):
        state = self.sync_state()
        changed, lines = v2rayn.sync(state, self.snap(), "v2rayn", SUPPORTS)
        self.assertTrue(changed)
        self.assertEqual(state.names(), ["mine", "trojan-grpc", "DE-1", "NL-ws", "ss"])
        self.assertTrue(all(c.origin.kind == "source" for c in state.connections[1:]))
        # unchanged database (v2rayN only saved test results): no change at all
        changed, lines = v2rayn.sync(state, self.snap(), "v2rayn", SUPPORTS)
        self.assertEqual((changed, lines), (False, ["source v2rayn: no change"]))
        # rename, edit, remove, add
        state.routes.append(Route(["domain:example.org"], "DE-1"))
        state.pins[10810] = "ss"
        new = rows()
        new[0]["Remarks"] = "DE fast"
        new[1]["Port"] = 9443
        del new[3]
        new.append(vdb.profile("p9", 6, "new one", "new.example.com", 443, "pw2"))
        changed, lines = v2rayn.sync(state, self.snap(new, ORDER + ["p9"]), "v2rayn", SUPPORTS)
        text = "\n".join(lines)
        self.assertIn("renamed: DE-1 -> DE-fast", text)
        self.assertIn("updated: NL-ws", text)
        self.assertIn("removed: ss", text)
        self.assertIn("unpinned port 10810", text)
        self.assertIn("added: new-one", text)
        self.assertEqual(state.routes[0].via, "DE-fast")
        self.assertEqual(state.get("NL-ws").endpoint.port, 9443)
        self.assertEqual(state.get("mine").origin.kind, "link")

    def test_sync_safety(self):
        state = self.sync_state()
        v2rayn.sync(state, self.snap(), "v2rayn", SUPPORTS)
        before = state.to_dict()
        with self.assertRaises(v2rayn.SourceError) as e:
            v2rayn.sync(state, self.snap([rows()[5]]), "v2rayn", SUPPORTS)   # nothing usable
        self.assertIn("nothing changed", str(e.exception))
        self.assertEqual(state.to_dict(), before)
        # a dry run changes nothing
        changed, lines = v2rayn.sync(state, self.snap([rows()[3]]), "v2rayn", SUPPORTS,
                                     dry_run=True)
        self.assertTrue(changed)
        self.assertEqual(state.to_dict(), before)
        # the same server as a hand-added connection is not mirrored twice
        dup = vdb.profile("d1", 6, "dup", "hand.example.com", 443, "k")
        _, lines = v2rayn.sync(state, self.snap([dup, rows()[3]]), "v2rayn", SUPPORTS)
        self.assertIn("already there as mine", "\n".join(lines))


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.db = os.path.join(self.root, "guiNDB.db")
        vdb.build(self.db, rows(), SUBS, ORDER)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv, stdin=None):
        plat = FakePlatform(Paths(self.root))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("proxyctl.cli.common.current_platform", lambda paths: plat), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, *argv])
        return rc, out.getvalue() + err.getvalue(), plat

    def test_add_sync_list_remove(self):
        rc, out, plat = self.run_cli("source", "add", "v2rayn", "--sync", "--db", self.db)
        self.assertEqual(rc, 0, out)
        self.assertIn("source v2rayn: 4 connections", out)
        self.assertIn("proxyctl-source-v2rayn.path", plat.units)
        self.assertIn(f"PathChanged={self.db}", plat.units["proxyctl-source-v2rayn.path"])
        rc, out, _ = self.run_cli("source", "sync")
        self.assertIn("no change", out)
        rc, out, _ = self.run_cli("source", "list")
        self.assertIn("v2rayn: v2rayn, mirrored (sync), 4 connections", out)
        rc, out, _ = self.run_cli("source", "import", "v2rayn", "--db", self.db)
        self.assertEqual(rc, 1)
        self.assertIn("is mirrored", out)
        rc, out, _ = self.run_cli("source", "remove", "v2rayn")
        self.assertEqual(rc, 1)
        self.assertIn("would leave no connections", out)
        self.run_cli("add", "trojan://k@hand.example.com:443#mine")
        rc, out, _ = self.run_cli("source", "remove", "v2rayn")
        self.assertEqual(rc, 0, out)
        self.assertIn("removed source v2rayn and its 4 connections", out)


if __name__ == "__main__":
    unittest.main()
