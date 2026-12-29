import os
import tempfile
import unittest

from proxyctl import settings
from proxyctl.settings import BadConfig

FULL = """
mode = "managed"
core = { kind = "xray", probe_url = "https://www.gstatic.com/generate_204" }
[proxy]
address = "127.0.0.1"
port = 10808
api_port = 10809
no_proxy = ["localhost", "127.0.0.1", "::1", ".local"]
[guard]
kill_switch = "domains"
allow_users = []
allow_groups = []
direct_allow = ["198.51.100.0/24"]
block_forward = true
external_configs = []
trial_seconds = 120
wireguard = { connections = ["wg-example"], mark_base = 51820 }
[dns]
network_servers = "auto"
other = "auto"
doh = [{ ip = "1.1.1.1", name = "cloudflare-dns.com" }, { ip = "8.8.8.8", name = "dns.google" }]
resolver = [{ name = "office", servers = ["192.0.2.53"], when_connection = ["Office-VPN"] }]
"""


class SettingsTest(unittest.TestCase):
    def test_defaults_when_missing(self):
        s = settings.load("/nonexistent/config.toml")
        self.assertEqual((s.mode, s.proxy.port, s.proxy.api_port), ("managed", 10808, 10809))
        self.assertEqual(s.core.user, "_proxyctl")
        self.assertEqual(len(s.dns.doh), 2)

    def test_plan_example(self):
        s = settings.loads(FULL)
        self.assertEqual(s.guard.direct_allow, ["198.51.100.0/24"])
        self.assertEqual(s.guard.wireguard.connections, ["wg-example"])
        self.assertEqual(s.dns.resolver[0].servers, ["192.0.2.53"])
        self.assertEqual(s.dns.resolver_names(), ["office"])

    def test_example_file_loads(self):
        here = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        s = settings.load(os.path.join(here, "src/proxyctl/data/config.example.toml"))
        self.assertEqual(s.mode, "managed")
        self.assertEqual(s.update, settings.UpdateSettings())

    def test_errors_name_the_key(self):
        cases = {
            'mode = "other"': "mode",
            "[proxy]\nport = 70000": "proxy.port",
            "[proxy]\nport = 1\napi_port = 1": "proxy.api_port",
            "[proxy]\nprot = 1": "proxy.prot",
            "[guard]\nkill_switch = 1": "guard.kill_switch",
            '[guard]\ndirect_allow = ["nope"]': "guard.direct_allow",
            '[guard]\nforward_allow_from = ["wg0; accept"]': "guard.forward_allow_from",
            '[guard]\nforward_allow_from = ["a-name-that-is-too-long"]':
                "guard.forward_allow_from",
            '[guard]\nforward_allow_from = ["w*g"]': "guard.forward_allow_from",
            "[guard]\ntrial_seconds = 5": "guard.trial_seconds",
            '[dns]\nnetwork_servers = ["x"]': "dns.network_servers",
            '[dns]\nresolver = [{ name = "proxy", servers = ["192.0.2.1"] }]': "dns.resolver[1]",
            '[update]\ninterval = "2d"': "update.interval",
            "[update]\nself = 1": "update.self",
            '[update]\nself_releases = "x"': "update.self_releases",
            "x = = 1": "TOML",
        }
        for text, key in cases.items():
            with self.assertRaises(BadConfig, msg=text) as cm:
                settings.loads(text)
            self.assertIn(key, str(cm.exception), text)

    def test_unreadable(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.toml")
            with open(p, "w") as f:
                f.write("[proxy]\nport = 2000\n")
            self.assertEqual(settings.load(p).proxy.port, 2000)
