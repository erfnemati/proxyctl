import json
import os
import unittest

from proxyctl.model import (
    Connection,
    Endpoint,
    Invalid,
    Origin,
    Route,
    State,
    name_ok,
    new_name,
    slug,
)

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(__file__)), "fixtures")


def load_fixture(name):
    with open(os.path.join(FIXTURES, name)) as f:
        return json.load(f)


class NameTest(unittest.TestCase):
    def test_slug(self):
        self.assertEqual(slug("DE 1 | fast"), "DE-1-fast")
        self.assertEqual(slug("آلمان ۱"), "آلمان-۱")
        self.assertEqual(slug("$(rm -rf)"), "rm--rf")

    def test_new_name(self):
        taken = {"de-1"}
        self.assertEqual(new_name("de 1", "vless", taken), "de-1-2")
        self.assertEqual(new_name("de 1", "vless", taken), "de-1-3")
        self.assertEqual(new_name("42", "vless", taken), "vless-42")
        self.assertEqual(new_name("", "trojan", taken), "trojan")
        self.assertEqual(new_name("auto", "ss", taken), "auto-1")
        self.assertTrue(all(name_ok(n) for n in taken))

    def test_name_ok(self):
        for bad in ("", "12", "-x", ".x", "a b", "auto", "direct", "x" * 41, "a;b"):
            self.assertFalse(name_ok(bad), bad)


class StateTest(unittest.TestCase):
    def test_round_trip(self):
        data = load_fixture("state-v1.json")
        state = State.from_dict(data)
        self.assertEqual(state.to_dict(), data)
        self.assertEqual(state.pins, {10810: "de-1"})
        self.assertEqual(state.connections[0].test.mbs, 8.1)
        self.assertTrue(state.connections[1].test.speed_failed)

    def test_defaults(self):
        s = State.from_dict({"version": 1})
        self.assertEqual(s.active, "auto")
        self.assertEqual(s.to_dict()["connections"], [])

    def test_invalid(self):
        good = load_fixture("state-v1.json")
        breakers = [
            lambda d: d.update(version=2),
            lambda d: d.update(extra=1),
            lambda d: d["connections"][0].update(name="12"),
            lambda d: d["connections"][0]["endpoint"].update(port=0),
            lambda d: d["connections"][0]["endpoint"].update(protocol="wireguard"),
            lambda d: d["connections"].append(dict(d["connections"][0])),
            lambda d: d["routes"][0].update(match=["nonsense"]),
            lambda d: d["dns"][0].update(match=["geoip:ir"]),
            lambda d: d.update(pins={"abc": "de-1"}),
            lambda d: d.update(kill=["keyword:x"]),
            lambda d: d["connections"][0].update(raw=[{}]),
        ]
        for i, brk in enumerate(breakers):
            d = json.loads(json.dumps(good))
            brk(d)
            with self.assertRaises(Invalid, msg=str(i)):
                State.from_dict(d)

    def test_error_never_quotes_secret(self):
        d = load_fixture("state-v1.json")
        d["connections"][0]["endpoint"]["port"] = "443"
        try:
            State.from_dict(d)
        except Invalid as e:
            self.assertNotIn(d["connections"][0]["endpoint"]["secret"], str(e))

    def test_remove_and_rename(self):
        s = State.from_dict(load_fixture("state-v1.json"))
        s.active = "de-1"
        gone = s.remove(["de-1"])
        self.assertEqual(gone, {10810: "de-1"})
        self.assertEqual(s.active, "auto")
        self.assertEqual([r.via for _, r in s.dangling_routes()], ["de-1"])
        s2 = State.from_dict(load_fixture("state-v1.json"))
        s2.active = "de-1"
        s2.rename("de-1", "de-fast")
        self.assertEqual((s2.active, s2.pins[10810], s2.routes[0].via),
                         ("de-fast", "de-fast", "de-fast"))
        with self.assertRaises(Invalid):
            s2.rename("de-fast", "nl-1")

    def test_ident(self):
        a = Endpoint("vless", "Example.com", 443, "k")
        b = Endpoint("vless", "example.com", 443, "k", {"type": "ws"})
        self.assertEqual(a.ident(), b.ident())
        c = Connection("x", raw=[{"protocol": "vless", "settings": {"a": 1}}], raw_core="xray",
                       origin=Origin("config"))
        self.assertEqual(c.protocol(), "vless")
        self.assertEqual(Connection.from_dict(c.to_dict()), c)

    def test_route_via(self):
        for via in ("auto", "direct", "block", "de-1"):
            Route.from_dict({"match": ["geosite:x"], "via": via}, "route")
        with self.assertRaises(Invalid):
            Route.from_dict({"match": ["geosite:x"], "via": "-x"}, "route")
        s = State(routes=[Route(["geosite:x"], "auto")])
        self.assertTrue(s.auto_routes())
        self.assertEqual(s.dangling_routes(), [])
