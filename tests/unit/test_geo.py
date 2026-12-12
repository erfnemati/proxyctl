import os
import tempfile
import unittest

from proxyctl import geo


class GeoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        site = geo.build_geosite({
            "private": [("full", "localhost")],
            "openai": [("domain", "example.com"), ("full", "api.example.net"),
                       ("keyword", "gpt"), ("regexp", "^chat\\.")],
            "ir": [("domain", "example.ir")]})
        ip = geo.build_geoip({"private": ["10.0.0.0/8", "fd00::/8"], "ir": ["192.0.2.0/24"]})
        self.site = os.path.join(self.tmp.name, "geosite.dat")
        self.ip = os.path.join(self.tmp.name, "geoip.dat")
        with open(self.site, "wb") as f:
            f.write(site)
        with open(self.ip, "wb") as f:
            f.write(ip)

    def tearDown(self):
        self.tmp.cleanup()

    def test_read_back(self):
        self.assertEqual(geo.categories(self.site), ["private", "openai", "ir"])
        self.assertEqual(geo.geosite_domains(self.site, "OpenAI"),
                         [("domain", "example.com"), ("full", "api.example.net"),
                          ("keyword", "gpt"), ("regexp", "^chat\\.")])
        self.assertEqual(geo.geoip_cidrs(self.ip, "private"), ["10.0.0.0/8", "fd00::/8"])
        with self.assertRaises(geo.GeoError):
            geo.geosite_domains(self.site, "nothing")

    def test_check_and_search(self):
        with open(self.site, "rb") as f:
            self.assertEqual(geo.check_file("geosite", f.read()), 3)
        for bad in (b"", b"<html>not found</html>", b"\x0a\xff"):
            with self.assertRaises(geo.GeoError):
                geo.check_file("geosite", bad)
        self.assertEqual(geo.search({"default": self.site, "x": "/nonexistent"}, "open"),
                         [("default", "openai")])
        self.assertEqual(geo.file_name("geoip", "extra"), "geoip-extra.dat")
