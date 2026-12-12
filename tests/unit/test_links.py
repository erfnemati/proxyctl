import os
import unittest

from proxyctl import links
from proxyctl.links import LinkError

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(__file__)), "fixtures")


def fixture_links():
    with open(os.path.join(FIXTURES, "links.txt")) as f:
        return f.read().split()


class LinksTest(unittest.TestCase):
    def test_all_fixture_links_parse(self):
        got = [links.parse(link) for link in fixture_links()]
        self.assertEqual(len(got), 13)
        remark, e = got[0]
        self.assertEqual((remark, e.protocol, e.address, e.port), ("DE 1", "vless", "example.com",
                                                                   443))
        self.assertEqual(e.params["path"], "/ws")
        self.assertEqual(got[6][0], "Trojan \U0001F1E9\U0001F1EA")
        vm = got[7][1]
        self.assertEqual((vm.protocol, vm.params["type"], vm.params["security"]),
                         ("vmess", "ws", "tls"))
        self.assertEqual(got[8][1].params["seed"], "seedvalue")
        self.assertEqual(got[9][1].params["serviceName"], "svc")
        ss_new, ss_old = got[10][1], got[11][1]
        self.assertEqual((ss_new.params["method"], ss_new.secret),
                         ("chacha20-ietf-poly1305", "example-pass"))
        self.assertEqual((ss_old.address, ss_old.port, ss_old.secret),
                         ("198.51.100.41", 8388, "old-pass"))

    def test_round_trip(self):
        for link in fixture_links():
            remark, e = links.parse(link)
            again = links.parse(links.to_link(e, remark))
            self.assertEqual(again, (remark, e), link[:10])

    def test_errors_hide_the_link(self):
        secret = "verysecretvalue"
        cases = [f"hysteria2://{secret}@example.com:443", f"vless://{secret}@example.com",
                 f"vmess://{secret}", f"ss://{secret}@example.com:1?plugin=obfs", "garbage"]
        for link in cases:
            with self.assertRaises(LinkError) as cm:
                links.parse(link)
            self.assertNotIn(secret, str(cm.exception))

    def test_split(self):
        import base64
        text = "\n".join(fixture_links()[:3])
        self.assertEqual(len(links.split(text)), 3)
        self.assertEqual(len(links.split(base64.b64encode(text.encode()).decode())), 3)
        self.assertEqual(links.split("not links"), [])
