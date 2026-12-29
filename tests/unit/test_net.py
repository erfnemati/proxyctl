import unittest
from unittest import mock

from proxyctl import net
from proxyctl.net import NetError

SHA = "a" * 64


class NetTest(unittest.TestCase):
    def test_find_sha(self):
        self.assertEqual(net.find_sha(f"{SHA}  geosite.dat\n"), SHA)
        text = f"{'b' * 64}  geoip.dat\n{SHA}  geosite.dat\n"
        self.assertEqual(net.find_sha(text, "geosite.dat"), SHA)
        self.assertIsNone(net.find_sha("nothing"))

    def test_listed_sha_wants_the_exact_name(self):
        text = f"{'b' * 64}  ./x_1_all.deb.old\n{SHA} *./x_1_all.deb\n"
        self.assertEqual(net.listed_sha(text, "x_1_all.deb"), SHA)
        self.assertIsNone(net.listed_sha(f"{SHA}  other.deb\n", "x_1_all.deb"))

    def test_verify(self):
        data = b"hello"
        net.verify(data, net.sha256(data), "x")
        with self.assertRaises(NetError):
            net.verify(data, SHA, "x")
        with self.assertRaises(NetError):
            net.verify(data, None, "x")

    def test_asset_checksum(self):
        assets = {"x.zip": {"name": "x.zip", "browser_download_url": "u"},
                  "x.zip.dgst": {"name": "x.zip.dgst", "browser_download_url": "d"}}
        self.assertEqual(net.asset_checksum(None, {"name": "x.zip", "digest": "sha256:" + SHA},
                                            assets), SHA)
        dgst = f"MD5= {'1' * 32}\nSHA1= {'2' * 40}\nSHA2-256= {'c' * 64}\nSHA2-512= {'d' * 128}\n"
        with mock.patch.object(net, "fetch", return_value=dgst.encode()):
            self.assertEqual(net.asset_checksum(None, assets["x.zip"], assets), "c" * 64)
        self.assertIsNone(net.asset_checksum(None, {"name": "y"}, {}))

    def test_url_checksum_sidecar(self):
        calls = []

        def fake(ctx, url, **kw):
            calls.append(url)
            if url.endswith(".sha256sum"):
                raise NetError("download failed: HTTP 404")
            return f"{SHA} geosite.dat".encode()

        with mock.patch.object(net, "fetch", side_effect=fake):
            self.assertEqual(net.url_checksum(None, "https://example.com/geo/geosite.dat"),
                             (SHA, None))
        self.assertEqual(calls, ["https://example.com/geo/geosite.dat.sha256sum",
                                 "https://example.com/geo/geosite.dat.sha256"])

    def test_url_checksum_github(self):
        rel = {"tag_name": "202601010000", "assets": [
            {"name": "geosite.dat", "digest": "sha256:" + SHA, "browser_download_url": "u"}]}
        with mock.patch.object(net, "fetch_json", return_value=rel) as fj:
            got = net.url_checksum(None, "https://github.com/o/r/releases/latest/download/"
                                   "geosite.dat")
        self.assertEqual(got, (SHA, "202601010000"))
        fj.assert_called_once_with(None, "https://api.github.com/repos/o/r/releases/latest")

    def test_errors_hide_url(self):
        ctx = mock.Mock()
        ctx.platform.port_open.return_value = False
        with self.assertRaises(NetError) as cm:
            net.fetch(ctx, "http://127.0.0.1:9/secret-token", timeout=2)
        self.assertNotIn("secret-token", str(cm.exception))
