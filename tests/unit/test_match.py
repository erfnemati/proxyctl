import unittest

from proxyctl import match
from proxyctl.match import BadMatch


class ParseTest(unittest.TestCase):
    def test_kinds(self):
        cases = {
            "geosite:openai": "geosite:openai",
            "geosite:extra:streaming": "geosite:extra:streaming",
            "geosite:default:ir": "geosite:ir",
            "geosite:google@cn": "geosite:google@cn",
            "geoip:IR": "geoip:ir",
            "geoip:extra:de": "geoip:extra:de",
            "domain:Example.COM": "domain:example.com",
            "example.org": "domain:example.org",
            "full:api.example.com": "full:api.example.com",
            "keyword:tracker": "keyword:tracker",
            "regexp:^ads\\.": "regexp:^ads\\.",
            "198.51.100.0/24": "198.51.100.0/24",
            "198.51.100.7": "198.51.100.7",
            "198.51.100.7/24": "198.51.100.0/24",
            "2001:db8::/32": "2001:db8::/32",
        }
        for text, want in cases.items():
            self.assertEqual(str(match.parse(text)), want, text)

    def test_bad(self):
        for text in ("", "nothing", "geosite:", "geosite:Bad Source:x", "regexp:(", "keyword:a b",
                     "domain:a b", "300.1.1.1/8x", "ftp:example.com"):
            with self.assertRaises(BadMatch, msg=text):
                match.parse(text)

    def test_places(self):
        self.assertEqual(match.check(["geosite:ir", "domain:lan"], match.DNS),
                         ["geosite:ir", "domain:lan"])
        with self.assertRaises(BadMatch):
            match.check(["geoip:ir"], match.DNS)
        with self.assertRaises(BadMatch):
            match.check(["keyword:x"], match.KILL)
        self.assertEqual(match.check(["198.51.100.0/24"], match.KILL), ["198.51.100.0/24"])
        with self.assertRaises(BadMatch):
            match.check([], match.ROUTE)

    def test_dedupe_and_split(self):
        ms = match.check(["example.com", "domain:example.com", "geoip:ir", "geosite:x:y"],
                         match.ROUTE)
        self.assertEqual(ms, ["domain:example.com", "geoip:ir", "geosite:x:y"])
        doms, ips = match.split(ms)
        self.assertEqual([str(m) for m in doms], ["domain:example.com", "geosite:x:y"])
        self.assertEqual([str(m) for m in ips], ["geoip:ir"])
        self.assertEqual(match.sources(ms), {"default", "x"})
