"""Which route takes a host."""
import os
import tempfile
import unittest

from proxyctl import geo
from proxyctl.model import Route, State
from proxyctl.routing import route_for


class RouteForTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for name, data in (
                ("geosite.dat", geo.build_geosite({"google": [
                    ("domain", "g.example"), ("full", "one.example"), ("keyword", "goog"),
                    ("regexp", r"^r\d+\.example$")]})),
                ("geoip-extra.dat", geo.build_geoip({"de": ["203.0.113.0/24", "2001:db8::/32"]}))):
            with open(os.path.join(self.tmp.name, name), "wb") as f:
                f.write(data)

    def number(self, host, *routes):
        found = route_for(State(routes=[Route(list(m), "direct", a) for m, a in routes]), host,
                          self.tmp.name)
        return found[0] if found else None

    def test_kinds(self):
        cases = {
            "domain:example.org": (["example.org", "A.example.org."], ["badexample.org"]),
            "full:example.org": (["example.org"], ["a.example.org"]),
            "keyword:amp": (["example.org"], ["other.org"]),
            r"regexp:\.org$": (["example.org"], ["example.com", "192.0.2.1"]),
            "geosite:google": (["x.g.example", "one.example", "mygoogle.net", "r12.example"],
                               ["x.one.example", "example.org"]),
            "geosite:missing": ([], ["example.org"]),
            "geoip:extra:de": (["203.0.113.7", "2001:db8::1"], ["192.0.2.1", "example.org"]),
            "geoip:extra:!de": (["192.0.2.1"], ["203.0.113.7"]),
            "0.0.0.0/0": (["192.0.2.1"], ["2001:db8::1", "example.org"]),
            "::/0": (["2001:db8::1", "[2001:db8::1]"], ["192.0.2.1"]),
        }
        for text, (yes, no) in cases.items():
            for host in yes:
                self.assertEqual(self.number(host, ([text], False)), 1, f"{text} {host}")
            for host in no:
                self.assertIsNone(self.number(host, ([text], False)), f"{text} {host}")

    def test_order(self):
        routes = [(["domain:example.org"], False), (["regexp:.*"], False),
                  (["full:a.example.org"], True)]
        self.assertEqual(self.number("a.example.org", *routes), 3)     # always comes first
        self.assertEqual(self.number("b.example.org", *routes), 1)
        self.assertEqual(self.number("example.com", *routes), 2)


if __name__ == "__main__":
    unittest.main()
