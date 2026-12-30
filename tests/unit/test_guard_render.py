"""Guard plan and renderers against golden files (tests/fixtures/guard/<scenario>/).

Regenerate the golden files after an intended change with:
    UPDATE_GOLDEN=1 make test
and read the diff before committing it."""
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import settings
from proxyctl.guard import plan as gplan
from proxyctl.guard import render_files
from proxyctl.guard.doh import stamp
from proxyctl.model import State

HERE = os.path.dirname(os.path.abspath(__file__))
GOLDEN = os.path.join(os.path.dirname(HERE), "fixtures", "guard")
GUARD_DIR = "/var/lib/proxyctl/guard"

STATE = {
    "version": 1,
    "connections": [
        {"name": "de-1", "endpoint": {"protocol": "vless", "address": "server.example.com",
                                      "port": 443, "secret": "x"}},
        {"name": "nl-1", "endpoint": {"protocol": "trojan", "address": "203.0.113.7",
                                      "port": 443, "secret": "y"}},
    ],
    "dns": [
        {"match": ["geosite:ir", "domain:lan"], "via": "network"},
        {"match": ["domain:corp.example"], "via": "office"},
        {"match": ["domain:lab.example"], "via": "lab"},
        {"match": ["domain:api.ai.example", "full:x.openai.example"], "via": "network"},
        {"match": ["full:dns.example"], "via": "proxy"},
        {"match": ["domain:missing.example"], "via": "nowhere"},
    ],
    "kill": ["domain:ai.example", "geosite:openai", "198.51.100.0/24", "2001:db8::/32"],
}

CONFIG_DOMAINS = """
[guard]
allow_groups = ["proxyout"]
[dns]
resolver = [{ name = "office", servers = ["192.0.2.53"], when_connection = ["Office-VPN"] },
            { name = "lab", servers = ["192.0.2.54"], when_connection = ["Lab-VPN"] }]
"""

CONFIG_ALL = """
[guard]
kill_switch = "all"
direct_allow = ["203.0.113.5", "2001:db8::1"]
wireguard = { connections = ["wg-a", "wg-b"] }
[dns]
network_servers = ["192.0.2.1", "2001:db8::53"]
resolver = [{ name = "office", servers = ["192.0.2.53"], when_connection = ["Office-VPN"] }]
"""


def env(**kw):
    e = gplan.Env(
        network_servers=["192.0.2.1"], active_connections=["Office-VPN"],
        uids={"_proxyctl": 990}, gids={"proxyout": 1001}, dns_user="dnsmasq", dns_uid=101,
        ntp_uids=[102], bootstrap=["server.example.com", "203.0.113.7"],
        geosite={(None, "ir"): [("domain", "ir"), ("domain", "example.ir"), ("keyword", "shop")],
                 (None, "openai"): [("domain", "openai.example"),
                                    ("full", "chat.openai.example"), ("regexp", ".*")]},
        ipv6_lo=True)
    for k, v in kw.items():
        setattr(e, k, v)
    return e


def policy(config):
    return gplan.inputs_from(settings.loads(config), State.from_dict(STATE))


class GoldenTest(unittest.TestCase):
    def check(self, scenario, plan):
        files = render_files(plan, GUARD_DIR)
        d = os.path.join(GOLDEN, scenario)
        if os.environ.get("UPDATE_GOLDEN"):
            os.makedirs(d, exist_ok=True)
            for name, text in files.items():
                with open(os.path.join(d, name), "w") as f:
                    f.write(text)
        for name, text in files.items():
            with open(os.path.join(d, name)) as f:
                self.assertEqual(text, f.read(), f"{scenario}/{name}")

    def test_domains(self):
        p = gplan.build(policy(CONFIG_DOMAINS), env())
        self.check("domains", p)
        notes = "\n".join(p.notes)
        self.assertIn("no resolver named nowhere", notes)
        self.assertIn("2 DNS rule names are on or under the kill list", notes)
        self.assertIn("geosite:ir: 1 keyword/regexp", notes)
        self.assertEqual(p.dns_targets, ["192.0.2.1", "192.0.2.53"])
        self.assertEqual(p.allow_uids, [990])     # the core's user, added in managed mode

    def test_all(self):
        p = gplan.build(policy(CONFIG_ALL), env(ipv6_lo=False, active_connections=[]))
        self.check("all", p)
        self.assertEqual(p.marks, [51821, 51822])
        self.assertEqual(p.dns_targets, ["192.0.2.1", "2001:db8::53"])

    def ntp_rules(self, **kw):
        p = gplan.build(policy(CONFIG_ALL), env(**kw))
        return [ln.split(" output ", 1)[1] for ln in
                render_files(p, GUARD_DIR)["ruleset.nft"].splitlines() if "dport 123" in ln]

    def test_time_services(self):
        self.assertEqual(self.ntp_rules(ntp_uids=[]), [])
        self.assertEqual(self.ntp_rules(ntp_uids=[102, 103], ntp_root=True),
                         ["meta skuid 102 udp dport 123 accept",
                          "meta skuid 103 udp dport 123 accept",
                          "meta skuid 0 udp sport 123 udp dport 123 accept"])

    def test_time_service_users(self):
        from proxyctl.guard import env as genv
        from tests.unit.fakes import make_context
        for users, uids, root in (({"_chrony": 5}, [5], False),
                                  ({"systemd-timesync": 4, "ntpsec": 6}, [4, 6], True)):
            with tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(genv, "uid_of", users.get):
                ctx = make_context(d)
                e = genv.gather(ctx.paths, ctx.platform, policy(CONFIG_ALL))
            self.assertEqual((e.ntp_uids, e.ntp_root), (uids, root))

    def forward_rules(self, config, **kw):
        p = gplan.build(policy(config), env(**kw))
        text = render_files(p, GUARD_DIR)["ruleset.nft"]
        return [ln.split(" forward ", 1)[1] for ln in text.splitlines()
                if ln.startswith("add rule inet proxyctl forward ")]

    def test_all_holds_forwarded_traffic_from_every_interface(self):
        # VMs on virbr0 or any other bridge are held like containers; no interface names
        rules = self.forward_rules(CONFIG_ALL)
        self.assertEqual(rules[0], "ct state established,related accept")
        self.assertEqual(rules[-1], "jump block")
        self.assertFalse(any("iifname" in r for r in rules), rules)
        # what must still pass comes before the block: replies, the local network, direct_allow
        accepts = rules[:-1]
        self.assertTrue(all(r.endswith(" accept") for r in accepts), accepts)
        self.assertTrue(any("10.0.0.0/8" in r and "192.168.0.0/16" in r for r in accepts))
        self.assertTrue(any("fc00::/7" in r for r in accepts))
        self.assertTrue(any("203.0.113.5" in r for r in accepts))

    def test_forward_allow_from(self):
        cfg = CONFIG_ALL.replace("[dns]", 'forward_allow_from = ["wg0", "hotspot*"]\n[dns]')
        rules = self.forward_rules(cfg)
        self.assertEqual(rules[:3], ["ct state established,related accept",
                                     'iifname "wg0" accept', 'iifname "hotspot*" accept'])
        self.assertEqual(rules[-1], "jump block")
        # domains mode: those interfaces pass before the kill list
        cfg = CONFIG_DOMAINS.replace("[dns]", 'forward_allow_from = ["wg0"]\n[dns]')
        rules = self.forward_rules(cfg)
        self.assertEqual(rules[0], 'iifname "wg0" accept')
        self.assertIn("ip daddr @kill4 jump block", rules)
        # nothing forwarded is filtered without block_forward
        cfg = cfg.replace("[guard]", "[guard]\nblock_forward = false")
        self.assertEqual(self.forward_rules(cfg), [])
        self.assertEqual(self.forward_rules(CONFIG_ALL.replace(
            "[guard]", "[guard]\nblock_forward = false")), [])

    def test_forward_allow_from_keeps_old_digests(self):
        # a policy kept before forward_allow_from existed has the same digest as today's
        a = policy(CONFIG_ALL)
        self.assertNotIn("forward_allow_from", a)
        b = policy(CONFIG_ALL.replace("[dns]", 'forward_allow_from = ["wg0"]\n[dns]'))
        self.assertEqual(b["forward_allow_from"], ["wg0"])
        self.assertNotEqual(gplan.digest(a), gplan.digest(b))

    def test_which(self):
        p = gplan.build(policy(CONFIG_DOMAINS), env())
        cases = {
            "www.example.ir": ["192.0.2.1"],
            "x.corp.example": ["192.0.2.53"],
            "lab.example": ["192.0.2.1"],               # resolver lab is not up
            "api.ai.example": [gplan.DOH],              # the kill list wins
            "chat.openai.example": [gplan.DOH],
            "server.example.com": ["192.0.2.1"],        # a proxy server's name
            "dns.example": [gplan.DOH],
            "other.example.net": ["192.0.2.1"],         # domains mode: other names, network
        }
        for name, ups in cases.items():
            self.assertEqual(p.which(name)[1], ups, name)
        self.assertTrue(p.which("a.ai.example")[0].kill)

    def test_all_needs_someone_allowed(self):
        cfg = '[guard]\nkill_switch = "all"\n'
        pol = gplan.inputs_from(settings.loads('mode = "external"\n' + cfg), State())
        with self.assertRaises(gplan.PlanError):
            gplan.build(pol, env(uids={}, gids={}))

    def test_no_network_dns(self):
        p = gplan.build(policy(CONFIG_DOMAINS), env(network_servers=[]))
        self.assertEqual(p.default, [gplan.DOH])
        self.assertEqual(p.which("server.example.com")[1], [gplan.DOH])
        self.assertIn("network's DNS servers are unknown", "\n".join(p.notes))

    def test_digest_follows_policy(self):
        a = policy(CONFIG_DOMAINS)
        b = policy(CONFIG_DOMAINS)
        self.assertEqual(gplan.digest(a), gplan.digest(b))
        b["kill"].append("domain:more.example")
        self.assertNotEqual(gplan.digest(a), gplan.digest(b))

    def test_stamp(self):
        # The stamp the earlier private script made for the same input.
        self.assertEqual(stamp("1.1.1.1", "cloudflare-dns.com"),
                         "sdns://AgAAAAAAAAAABzEuMS4xLjEAEmNsb3VkZmxhcmUtZG5zLmNvbQovZG5zLXF1ZXJ5")


if __name__ == "__main__":
    unittest.main()
