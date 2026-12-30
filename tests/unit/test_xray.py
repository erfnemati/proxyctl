"""The Xray renderer against configs the earlier private script wrote for the same synthetic
inputs (tests/fixtures/xray/legacy-*.json)."""
import io
import json
import os
import tempfile
import unittest
import zipfile

from proxyctl import cores, links, settings
from proxyctl.cores.base import CoreError
from proxyctl.cores.xray import flat, matcher
from proxyctl.model import Connection, Endpoint, Origin, Route, State, new_name
from proxyctl.platform import Paths
from tests.unit.test_links import FIXTURES, fixture_links

# The old script always sent these two direct; proxyctl has them as explicit --always routes.
LEGACY_ALWAYS = [Route(["geoip:ir"], "direct", True), Route(["geosite:ir"], "direct", True)]


def state_from_links(n=None):
    s, taken = State(), set()
    for link in fixture_links()[:n]:
        remark, e = links.parse(link)
        s.connections.append(Connection(new_name(remark, e.protocol, taken), e, remark=remark))
    return s


def scenario_state(spec):
    s = state_from_links(spec["n"])
    s.active = spec["active"]
    s.routes = LEGACY_ALWAYS + [Route.from_dict(r, "route") for r in spec["routes"]]
    s.pins = {int(p): n for p, n in spec["pins"].items()}
    return s


class GoldenTest(unittest.TestCase):
    def setUp(self):
        self.core = cores.get("xray", Paths("/"))
        self.settings = settings.Settings()
        with open(os.path.join(FIXTURES, "xray", "scenarios.json")) as f:
            self.scenarios = json.load(f)

    def test_equal_to_legacy(self):
        for name, spec in self.scenarios.items():
            with open(os.path.join(FIXTURES, "xray", f"legacy-{name}.json")) as f:
                want = json.load(f)
            want["outbounds"] = [flat(o) for o in want["outbounds"]]
            got = self.core.render(scenario_state(spec), self.settings)
            self.assertEqual(got, want, name)

    def test_names_match_legacy(self):
        names = state_from_links().names()
        self.assertEqual(names, ["DE-1", "NL-reality", "grpc-one", "xhttp", "upgrade",
                                 "tcp-http", "Trojan", "vm-ws", "vm-kcp", "vm-grpc", "ss-new",
                                 "ss-old", "vless-12345"])


class FlatTest(unittest.TestCase):
    """Xray 26.12 refuses `vnext` and `servers`, so no rendered outbound may have them."""

    def test_rendered_outbounds_are_flat(self):
        cfg = cores.get("xray", Paths("/")).render(state_from_links(), settings.Settings())
        for o in cfg["outbounds"]:
            self.assertNotIn("vnext", o.get("settings", {}), o["tag"])
            self.assertNotIn("servers", o.get("settings", {}), o["tag"])

    def test_raw_outbounds_are_flattened(self):
        where = {"address": "example.com", "port": 443}
        vless = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [
            dict(where, users=[{"id": "u", "encryption": "none"}])]}}
        socks = {"protocol": "socks", "settings": {"servers": [dict(where)]}}
        s = State()
        s.connections.append(Connection("a", raw=[vless, socks], raw_core="xray"))
        cfg = cores.get("xray", Paths("/")).render(s, settings.Settings())
        self.assertEqual(cfg["outbounds"][0]["settings"],
                         dict(where, id="u", encryption="none"))
        self.assertEqual(cfg["outbounds"][1]["settings"], where)
        self.assertEqual(s.connections[0].raw[0], vless)   # the state keeps what came in

    def test_more_than_one_server_stays(self):
        two = {"protocol": "trojan", "settings": {"servers": [
            {"address": "a.example.com"}, {"address": "b.example.com"}]}}
        self.assertIs(flat(two), two)
        freedom = {"protocol": "freedom", "tag": "direct"}
        self.assertIs(flat(freedom), freedom)


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.core = cores.get("xray", Paths("/"))
        self.settings = settings.Settings()

    def rules(self, s):
        return self.core.render(s, self.settings)["routing"]["rules"]

    def test_order_always_pins_routes_default(self):
        s = state_from_links(2)
        s.routes = [Route(["domain:example.org"], "DE-1"), Route(["geoip:ir"], "direct", True)]
        s.pins = {10810: "NL-reality"}
        tags = [r.get("outboundTag") or r.get("balancerTag") for r in self.rules(s)]
        self.assertEqual(tags, ["direct", "direct", "direct", "c-NL-reality", "c-DE-1", "auto"])

    def test_auto_route_uses_the_balancer(self):
        s = state_from_links(2)
        s.routes = [Route(["geosite:google"], "auto"),
                    Route(["regexp:.*", "0.0.0.0/0", "::/0"], "direct")]
        for active, last in (("auto", "auto"), ("NL-reality", "c-NL-reality")):
            s.active = active
            cfg = self.core.render(s, self.settings)
            rules = cfg["routing"]["rules"][2:]
            self.assertEqual([r.get("outboundTag") or r["balancerTag"] for r in rules],
                             ["auto", "direct", "direct", last])
            self.assertEqual(rules[2]["ip"], ["0.0.0.0/0", "::/0"])
            self.assertEqual(cfg["routing"]["balancers"][0]["tag"], "auto")
            self.assertIn("observatory", cfg)
            self.assertIn("api", cfg)
            self.assertTrue(self.core.balances(s))
        s.routes = []
        self.assertNotIn("observatory", self.core.render(s, self.settings))
        self.assertFalse(self.core.balances(s))

    def test_auto_route_with_one_connection(self):
        s = state_from_links(1)
        s.routes = [Route(["geosite:google"], "auto")]
        cfg = self.core.render(s, self.settings)
        self.assertEqual(cfg["routing"]["rules"][2]["outboundTag"], "c-DE-1")
        self.assertNotIn("balancers", cfg["routing"])
        self.assertNotIn("observatory", cfg)

    def test_gone_pin_and_route_block(self):
        s = state_from_links(2)
        s.routes = [Route(["domain:example.org"], "gone")]
        s.pins = {10810: "gone"}
        cfg = self.core.render(s, self.settings)
        self.assertIn("pin-10810", [i["tag"] for i in cfg["inbounds"]])
        rules = cfg["routing"]["rules"]
        self.assertEqual(rules[2]["outboundTag"], "block")
        self.assertEqual(rules[3]["outboundTag"], "block")

    def test_geo_sources(self):
        self.assertEqual(matcher("geosite:extra:streaming"), "ext:geosite-extra.dat:streaming")
        self.assertEqual(matcher("geoip:extra:de"), "ext:geoip-extra.dat:de")
        self.assertEqual(matcher("geosite:openai"), "geosite:openai")
        s = state_from_links(1)
        s.routes = [Route(["geosite:extra:x"], "direct")]
        self.assertEqual(self.core.geo_files_needed(s),
                         {"geosite.dat", "geoip.dat", "geosite-extra.dat"})

    def test_settings_used(self):
        st = settings.loads('[proxy]\nport = 2080\napi_port = 2081\n[core]\nprobe_interval = "1m"')
        cfg = self.core.render(state_from_links(2), st)
        self.assertEqual(cfg["inbounds"][0]["port"], 2080)
        self.assertEqual(cfg["api"]["listen"], "127.0.0.1:2081")
        self.assertEqual(cfg["observatory"]["probeInterval"], "1m")

    def test_unsupported_skipped(self):
        s = state_from_links(1)
        s.connections.append(Connection("quic", Endpoint("vless", "example.com", 1, "k",
                                                         {"type": "quic"})))
        ok, skipped = self.core.usable(s)
        self.assertEqual([c.name for c in ok], ["DE-1"])
        self.assertIn("quic", skipped["quic"])
        self.assertFalse(self.core.supports(s.connections[1].endpoint)[0])
        with self.assertRaises(CoreError):
            self.core.render(State(), self.settings)

    def test_raw_chain(self):
        raw = [{"tag": "proxy", "protocol": "vless", "settings": {},
                "streamSettings": {"sockopt": {"dialerProxy": "front"}}},
               {"tag": "front", "protocol": "socks", "settings": {}}]
        s = State(connections=[Connection("chain", raw=raw, raw_core="xray",
                                          origin=Origin("config"))])
        outs = self.core.render(s, self.settings)["outbounds"]
        self.assertEqual([o["tag"] for o in outs], ["c-chain", "h-chain-front", "direct", "block"])
        self.assertEqual(outs[0]["streamSettings"]["sockopt"]["dialerProxy"], "h-chain-front")

    def test_test_config(self):
        s = state_from_links(2)
        cfg = self.core.test_config(s.connections, {"DE-1": 20001, "NL-reality": 20002})
        self.assertEqual([i["port"] for i in cfg["inbounds"]], [20001, 20002])
        self.assertEqual(cfg["routing"]["rules"][1]["outboundTag"], "c-NL-reality")

    @unittest.skipIf(os.name == "nt", "Linux file modes and paths")
    def test_unit_and_paths(self):
        core = cores.get("xray", Paths("/"))
        unit = core.unit(settings.Settings())
        self.assertIn("User=_proxyctl", unit)
        self.assertIn("ExecStart=/var/lib/proxyctl/cores/xray/current/xray run -c "
                      "/var/lib/proxyctl/core/config.json", unit)
        self.assertIn("ProtectSystem=strict", unit)

    def test_unpack(self):
        with tempfile.TemporaryDirectory() as d:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("xray", b"\x7fELFfake")
                z.writestr("geoip.dat", b"geo")
            core = cores.get("xray", Paths(d))
            core.unpack(buf.getvalue(), os.path.join(d, "v1"))
            self.assertEqual(sorted(os.listdir(os.path.join(d, "v1"))), ["geoip.dat", "xray"])
            self.assertTrue(os.access(os.path.join(d, "v1", "xray"), os.X_OK))
            with self.assertRaises(CoreError):
                core.unpack(b"nonsense", os.path.join(d, "v2"))
        self.assertEqual(core.release_asset("x86_64"), "Xray-linux-64.zip")
        self.assertIsNone(core.release_asset("sparc"))
