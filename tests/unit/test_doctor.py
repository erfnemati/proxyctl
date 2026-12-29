"""doctor's verdicts with a fake platform, the log lines it reads, and the full-tunnel check."""
import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import doctor
from proxyctl.guard import env as genv
from proxyctl.model import Route, State
from proxyctl.platform import Paths
from tests.unit.fakes import make_context
from tests.unit.test_xray import state_from_links

LOG = """2026/01/01 10:00:00.1 from 127.0.0.1:1 accepted tcp:pypi.org:443 [local -> c-de-1]
2026/01/01 10:00:00.2 from 127.0.0.1:2 accepted //github.com:443 [local >> c-nl]
2026/01/01 10:00:00.3 from 127.0.0.1:3 accepted http://up.test/generate_204 [local -> direct]
2026/01/01 10:00:00.4 from 127.0.0.1:4 accepted http://up.test:8080/x [pin-10810 -> block]
2026/01/01 10:00:01.0 from 127.0.0.1:5 accepted tcp:pypi.org:443 [local -> c-de-2] email: a
"""


class FindRouteTest(unittest.TestCase):
    def test_formats(self):
        self.assertEqual(doctor.find_route(LOG, "pypi.org", 443), "c-de-2")   # the latest
        self.assertEqual(doctor.find_route(LOG, "github.com", 443), "c-nl")
        self.assertEqual(doctor.find_route(LOG, "up.test", 80), "direct")
        self.assertEqual(doctor.find_route(LOG, "up.test", 8080), "block")
        self.assertIsNone(doctor.find_route(LOG, "hub.com", 443))             # not a suffix
        self.assertIsNone(doctor.find_route(LOG, "github.com", 22))


class DoctorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.ctx = make_context(self.root)
        self.plat = self.ctx.platform
        self.plat.log = LOG
        self.state = State()

    def tearDown(self):
        self.tmp.cleanup()

    def proved(self, proof):
        d = doctor.Doctor(self.ctx, self.state)
        d.proved("x", proof, 0)
        return d.results[0]

    def test_verdicts(self):
        r = self.proved(doctor.Proof(True, "got 200", "pypi.org", 443))
        self.assertEqual((r.status, r.text), ("ok", "got 200; the core sent pypi.org:443 through "
                                                    "de-2"))
        for host, port, word in (("up.test", 80, "direct"), ("up.test", 8080, "block"),
                                 ("example.org", 443, "went around")):
            r = self.proved(doctor.Proof(True, "got 200", host, port))
            self.assertEqual(r.status, "FAIL")
            self.assertIn(word, r.text)
        self.assertEqual(self.proved(doctor.Proof(False, "no answer")).status, "FAIL")
        self.plat.log = None
        self.assertEqual(self.proved(doctor.Proof(True, "ok", "a.test", 1)).status, "FAIL")

    def test_a_direct_route_explains_direct(self):
        self.state = State(routes=[Route(["domain:pypi.org"], "auto"),
                                   Route(["regexp:.*"], "direct")])
        r = self.proved(doctor.Proof(True, "got 204", "up.test", 80))
        self.assertEqual((r.status, r.text), ("ok", "got 204; the core sent up.test:80 direct, as "
                                                    "route 2 says"))
        self.assertEqual(self.proved(doctor.Proof(True, "x", "up.test", 8080)).status, "FAIL")
        self.plat.log = LOG.replace("c-de-2", "direct")     # should have gone through auto
        self.assertEqual(self.proved(doctor.Proof(True, "x", "pypi.org", 443)).status, "FAIL")

    def test_connections_are_checked_when_the_probe_goes_direct(self):
        self.state = state_from_links(2)
        self.state.active = "DE-1"
        self.state.routes = [Route(["geosite:google"], "auto"), Route(["regexp:.*"], "direct")]
        for pick, status in (("NL-reality", "ok"), (None, "FAIL")):
            d = doctor.Doctor(self.ctx, self.state)
            with mock.patch.object(self.ctx.core, "auto_pick", return_value=pick):
                d.connection("up.test")
            self.assertEqual(d.results[0].status, status)
            self.assertIn(pick or "no connection", d.results[0].text)
        self.state.routes = self.state.routes[1:]           # no balancer to ask
        d = doctor.Doctor(self.ctx, self.state)
        d.connection("up.test")
        self.assertEqual(d.results[0].status, "note")

    def test_kill_list_names_sent_direct(self):
        self.state = State(routes=[Route(["domain:a.test"], "block"),
                                   Route(["regexp:.*"], "direct")])
        d = doctor.Doctor(self.ctx, self.state)
        d.kill_routes({"kill": ["domain:a.test", "domain:b.test", "192.0.2.0/24"]})
        self.assertEqual([r.status for r in d.results], ["note"])
        self.assertTrue(d.results[0].text.endswith("direct: b.test"))

    def test_external_has_no_log(self):
        self.ctx = make_context(self.root, config_text='mode = "external"\n')
        r = self.proved(doctor.Proof(True, "got 200", "pypi.org", 443))
        self.assertEqual(r.status, "ok")
        self.assertIn("external mode", r.text)

    def test_nothing_installed(self):
        results = doctor.run(self.ctx, self.state)
        self.assertEqual(results[0].status, "FAIL")
        self.assertIn("not installed", results[0].text)
        self.assertNotIn("http", [r.part for r in results])     # no point without a core

    def test_listening_beyond_localhost_fails(self):
        d = doctor.Doctor(self.ctx, self.state)
        self.plat.answers = {"ss": (0, "LISTEN 0 1 127.0.0.1:10808 0.0.0.0:*\n")}
        d.listening()
        self.plat.answers = {"ss": (0, "LISTEN 0 1 0.0.0.0:10808 0.0.0.0:*\n")}
        d.listening()
        self.assertEqual([r.status for r in d.results], ["ok", "FAIL"])

    def test_json_shape(self):
        results = doctor.run(self.ctx, self.state, tools_only=True)
        json.dumps([r.to_dict() for r in results])
        self.assertEqual({r.status for r in results} - {"ok", "off", "skip", "FAIL", "note"},
                         set())


class FullTunnelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.paths.under(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def test_networkmanager_and_wg_quick(self):
        nm = "[connection]\nid={}\ntype=wireguard\n\n[wireguard-peer.abc=]\nallowed-ips={}\n"
        base = "etc/NetworkManager/system-connections/"
        self.write(base + "full", nm.format("Full VPN", "0.0.0.0/0;::/0;"))
        self.write(base + "split", nm.format("Office", "192.0.2.0/24;"))
        self.write(base + "wifi", "[connection]\nid=Home\ntype=wifi\n")
        self.write("etc/wireguard/halves.conf",
                   "[Peer]\nAllowedIPs = 0.0.0.0/1\nAllowedIPs = 128.0.0.0/1\n")
        self.write("etc/wireguard/table.conf",
                   "[Interface]\nTable = off\n[Peer]\nAllowedIPs = 0.0.0.0/0\n")
        self.assertEqual(genv.full_tunnels(self.paths), ["Full VPN", "halves"])

    def test_warning_text(self):
        ctx = make_context(self.tmp.name)
        self.write("etc/wireguard/wg0.conf", "[Peer]\nAllowedIPs = 0.0.0.0/0\n")
        lines = genv.full_tunnel_warnings(ctx.paths, ctx.platform)
        self.assertEqual(len(lines), 1)
        self.assertIn("wg0 routes everything", lines[0])


if __name__ == "__main__":
    unittest.main()
