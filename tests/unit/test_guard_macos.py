"""Guard on macOS: the pf rules, the DNS service against fake servers, the DNS job against a fake
dynamic store, and on/off/trials against a fake launchd and pf. The real ones are tested by
tests/macos/e2e.py."""
import json
import os
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from proxyctl.guard import apply as gapply
from proxyctl.guard import macos as mac
from proxyctl.guard import pf, resolver
from proxyctl.guard import plan as gplan
from proxyctl.model import State
from proxyctl.platform import macos_dns
from tests.unit import test_macos
from tests.unit.test_guard_render import CONFIG_ALL, CONFIG_DOMAINS, env, policy

ANCHOR = pf.ANCHOR
BOOT_JOB = "Library/LaunchDaemons/proxyctl.guard.plist"


# ---------- DNS messages for the tests ----------

def query(name, kind=1, number=b"\x12\x34", size=None):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) if name else b""
    extra = b"\0" + struct.pack("!HHIH", 41, size, 0, 0) if size else b""
    return number + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 1 if size else 0) + labels + b"\0" \
        + struct.pack("!HH", kind, 1) + extra


def answer(q, *records, code=0):
    """An answer with (type, data) records whose name points at the question."""
    end = resolver.question(q)[3]
    return q[:2] + struct.pack("!HHHHH", 0x8180 | code, 1, len(records), 0, 0) + q[12:end] \
        + b"".join(b"\xc0\x0c" + struct.pack("!HHIH", k, 1, 60, len(d)) + d for k, d in records)


def ip4(text):
    return 1, socket.inet_aton(text)


def ip6(text):
    return 28, socket.inet_pton(socket.AF_INET6, text)


class Server:
    """A DNS server on 127.0.0.1, UDP and TCP, that answers with fn(query)."""

    def __init__(self, fn):
        self.fn, self.asked = fn, []
        self.udp, self.tcp = resolver.bind(port=0)
        self.at = f"127.0.0.1#{self.udp.getsockname()[1]}"
        for target in (self._udp, self._tcp):
            threading.Thread(target=target, daemon=True).start()

    def _answer(self, q):
        self.asked.append(resolver.question(q)[0])
        return self.fn(q)

    def _udp(self):
        while True:
            try:
                q, who = self.udp.recvfrom(4096)
            except OSError:
                return
            a = self._answer(q)
            if a:
                self.udp.sendto(a, who)

    def _tcp(self):
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                q = conn.recv(4096)[2:]
                a = self._answer(q)
                conn.sendall(struct.pack("!H", len(a)) + a)

    def stop(self):
        self.udp.close()
        self.tcp.close()


# ---------- the rules ----------

class RulesTest(unittest.TestCase):
    def test_domains(self):
        p = gplan.build(policy(CONFIG_DOMAINS), env())
        lines = pf.render(p).splitlines()
        self.assertIn("table <kill> persist", lines)            # without {}: loading keeps it
        self.assertIn("table <killnet> persist { 198.51.100.0/24 2001:db8::/32 }", lines)
        rules = [x for x in lines if x.startswith(("pass", "block"))]
        self.assertEqual(rules[-2:], ["block return out quick on ! lo0 from any to <kill>",
                                      "block return out quick on ! lo0 from any to <killnet>"])
        self.assertIn("pass out quick on ! lo0 proto tcp from any to <kill> user 990 flags any no "
                      "state", rules)
        self.assertIn("pass out quick on ! lo0 proto udp from any to <kill> group 1001 no state",
                      rules)
        # nothing but the kill list is matched at all
        self.assertTrue(all("<kill" in x for x in rules))

    def test_all(self):
        p = gplan.build(policy(CONFIG_ALL), env(ntp_uids=[266]))
        text = pf.render(p)
        opened = re.search(r"table <open> persist \{ (.*) \}", text).group(1).split()
        for net in ("127.0.0.0/8", "::1", "192.168.0.0/16", "fe80::/10", "203.0.113.5/32",
                    "2001:db8::1/128"):
            self.assertIn(net, opened)
        rules = [x for x in text.splitlines() if x.startswith(("pass", "block"))]
        new = rules.index("block return out quick on ! lo0 proto tcp from any to ! <open> flags "
                          "S/SA")
        self.assertEqual(rules[new + 1], "pass out quick on ! lo0 proto tcp from any to ! <open> "
                                         "flags any no state")
        self.assertEqual(rules[-1], "block return out quick on ! lo0 from any to ! <open>")
        self.assertTrue(all("user" in x or "group" in x for x in rules[:new]))
        self.assertTrue(any("port 123 user 266" in x for x in rules[:new]))
        self.assertTrue(any("<dns> port 53 user 101" in x for x in rules[:new]))

    def test_no_state_and_nothing_incoming(self):
        for text in (CONFIG_DOMAINS, CONFIG_ALL):
            for rule in pf.render(gplan.build(policy(text), env())).splitlines():
                if rule.startswith("pass"):
                    self.assertTrue(rule.endswith("no state"), rule)
                if rule.startswith(("pass", "block")):
                    self.assertIn(" out quick on ! lo0 ", rule)

    def test_link_local_server(self):
        p = gplan.build(policy(CONFIG_ALL), env())
        p.dns_targets = ["fe80::1%en0", "192.0.2.1"]
        self.assertIn("table <dns> persist { 192.0.2.1 }", pf.render(p))


# ---------- the DNS service ----------

class ResolverTest(unittest.TestCase):
    def setUp(self):
        self.closed = []
        self.may_close = True
        self.network = self.server(lambda q: answer(q, ip4("192.0.2.80")))
        self.r = resolver.Resolver(self.close)

    def server(self, fn):
        s = Server(fn)
        self.addCleanup(s.stop)
        return s

    def close(self, addresses):
        self.closed.append(addresses)
        return self.may_close

    def load(self, groups=(), default=None):
        self.r.load(json.dumps({"version": 1, "groups": list(groups), "network": [],
                                "default": default or [self.network.at],
                                "doh": [["192.0.2.9", "dns.example"]], "proxy": "127.0.0.1:1"}))

    def test_plan_to_config(self):
        p = gplan.build(policy(CONFIG_DOMAINS), env())
        c = resolver.Config(resolver.render(p))
        for name in ("www.ai.example", "chat.openai.example", "server.example.com",
                     "x.corp.example", "a.lan", "example.net", "dns.example"):
            entry, servers, _why = p.which(name)
            self.assertEqual(c.which(name), (servers, bool(entry and entry.kill)), name)

    def test_most_specific_name(self):
        other = self.server(lambda q: answer(q, ip4("192.0.2.81")))
        self.load([{"to": [other.at], "kill": False, "names": ["corp.example"]}])
        self.assertIn("192.0.2.81", resolver.addresses(self.r.answer(query("a.CORP.example"))))
        self.assertIn("192.0.2.80", resolver.addresses(self.r.answer(query("notcorp.example"))))
        self.assertEqual(self.r.answer(query("a.corp.example"))[:2], b"\x12\x34")

    def test_kill_name_is_closed_before_the_answer(self):
        ai = self.server(lambda q: answer(q, (5, b"\x01x\0"), ip4("198.51.100.7"),
                                          ip6("2001:db8::7"), ip4("127.0.0.1")))
        self.load([{"to": [ai.at], "kill": True, "names": ["ai.example"]}])
        got = self.r.answer(query("www.ai.example"))
        self.assertEqual(self.closed, [["198.51.100.7", "2001:db8::7"]])
        self.assertEqual(got[3] & 15, 0)
        self.r.answer(query("www.ai.example"))
        self.assertEqual(len(self.closed), 1)           # known
        # HTTPS records can hold addresses, so there are none for these names
        self.assertEqual(resolver.addresses(self.r.answer(query("www.ai.example", 65))), [])
        self.assertEqual(ai.asked.count("www.ai.example"), 2)

    def test_no_answer_when_it_cannot_be_closed(self):
        self.may_close = False
        self.load([{"to": [self.network.at], "kill": True, "names": ["ai.example"]}])
        got = self.r.answer(query("ai.example"))
        self.assertEqual((got[3] & 15, resolver.addresses(got)), (resolver.SERVFAIL, []))

    def test_no_answer_when_the_answer_is_broken(self):
        bad = self.server(lambda q: answer(q, ip4("198.51.100.7"))[:-2])
        self.load([{"to": [bad.at], "kill": True, "names": ["ai.example"]}])
        self.assertEqual(self.r.answer(query("ai.example"))[3] & 15, resolver.SERVFAIL)

    def test_next_server(self):
        bad = self.server(lambda q: answer(q, code=2))
        self.load(default=[bad.at, self.network.at])
        self.assertIn("192.0.2.80", resolver.addresses(self.r.answer(query("example.net"))))
        self.load(default=[bad.at])
        self.assertEqual(self.r.answer(query("example.net"))[3] & 15, 2)

    def test_answers_to_something_else_are_ignored(self):
        def forged(q):
            return b"\0\0" + answer(q, ip4("203.0.113.66"))[2:]
        bad = self.server(forged)
        self.load(default=[bad.at, self.network.at])
        with mock.patch.object(resolver, "PLAIN_TIMEOUT", 0.2):
            self.assertEqual(resolver.addresses(self.r.answer(query("example.net"))),
                             ["192.0.2.80"])

    def test_long_answers(self):
        big = self.server(lambda q: answer(q, *[ip4("192.0.2.80")] * 60))
        self.load(default=[big.at])
        self.assertTrue(self.r.answer(query("example.net"))[2] & 2)     # cut: ask over TCP
        self.assertEqual(len(resolver.addresses(self.r.answer(query("example.net", size=4096)))),
                         60)
        self.assertEqual(len(resolver.addresses(self.r.answer(query("example.net"), tcp=True))),
                         60)

    def test_plain_names_stay_here(self):
        self.load([{"to": [self.network.at], "kill": False, "names": ["lan"]}])
        self.assertEqual(self.r.answer(query("printer"))[3] & 15, resolver.NXDOMAIN)
        self.assertEqual(self.r.answer(query("lan"))[3] & 15, 0)
        self.assertEqual(self.network.asked, ["lan"])

    def test_nonsense(self):
        self.load()
        self.assertIsNone(self.r.answer(b"xx"))
        self.assertIsNone(self.r.answer(answer(query("a.example"))))
        self.assertEqual(self.r.answer(query("a.example")[:-3])[3] & 15, resolver.FORMERR)
        self.assertEqual(self.r.answer(query("a.example")[:2] + b"\x28\0"
                                       + query("a.example")[4:])[3] & 15, resolver.NOTIMP)
        loop = query("a.example")[:12] + b"\xc0\x0c\0\x01\0\x01"
        self.assertEqual(self.r.answer(loop)[3] & 15, resolver.FORMERR)

    def test_proxy_down_is_quick(self):
        self.load(default=[gplan.DOH])
        t = time.monotonic()
        self.assertEqual(self.r.answer(query("example.net"))[3] & 15, resolver.SERVFAIL)
        self.assertLess(time.monotonic() - t, 2)

    def test_service_over_udp_tcp_and_the_pipe(self):
        """run() as the DNS job uses it: configs and answers about closing over a socket."""
        udp, tcp = resolver.bind(port=0)
        self.addCleanup(udp.close)
        self.addCleanup(tcp.close)
        mine, theirs = socket.socketpair()
        self.addCleanup(mine.close)
        threading.Thread(target=resolver.run, args=(udp, tcp, theirs), daemon=True).start()
        lines = mine.makefile("rb")
        self.addCleanup(lines.close)

        def tell(value):
            mine.sendall(json.dumps(value).encode() + b"\n")
        tell({"config": "nonsense", "id": "a"})
        self.assertEqual(json.loads(lines.readline()), {"loaded": None})
        tell({"id": "b", "config": json.dumps({
            "version": 1, "default": [self.network.at], "doh": [], "proxy": "127.0.0.1:1",
            "groups": [{"to": [self.network.at], "kill": True, "names": ["ai.example"]}]})})
        self.assertEqual(json.loads(lines.readline()), {"loaded": "b"})
        where = ("127.0.0.1", udp.getsockname()[1])
        got = resolver._ask_udp(where, query("example.net"), 3)
        self.assertEqual(resolver.addresses(got), ["192.0.2.80"])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            s.sendto(query("ai.example"), where)
            m = json.loads(lines.readline())
            self.assertEqual(m["close"], ["192.0.2.80"])
            s.settimeout(0.2)
            with self.assertRaises(TimeoutError):
                s.recv(512)                 # not before it is closed
            tell({"closed": True, "id": m["id"]})
            s.settimeout(3)
            self.assertEqual(resolver.addresses(s.recv(512)), ["192.0.2.80"])
        self.assertEqual(resolver.addresses(resolver._ask_tcp(where, query("example.net"), 3)),
                         ["192.0.2.80"])


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class DohTest(unittest.TestCase):
    """DoH through an HTTP proxy, with real TLS."""

    def setUp(self):
        import http.server
        import ssl
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=dns.example", "-addext", "subjectAltName=DNS:dns.example",
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        test = self
        self.connects, self.posts, self.drop = [], [], False

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_CONNECT(self):
                test.connects.append(self.path)
                self.send_response(200)
                self.end_headers()
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(cert, key)
                try:
                    self.connection = context.wrap_socket(self.connection, server_side=True)
                except (ssl.SSLError, OSError):
                    self.close_connection = True
                    return
                self.rfile = self.connection.makefile("rb")
                self.wfile = self.connection.makefile("wb", buffering=0)

            def do_POST(self):
                q = self.rfile.read(int(self.headers["Content-Length"]))
                test.posts.append((self.path, q[:2]))
                a = answer(q, ip4("198.51.100.7"))
                self.send_response(200)
                self.send_header("Content-Length", str(len(a)))
                self.end_headers()
                self.wfile.write(a)
                if test.drop:           # without saying so
                    self.close_connection = True

            def log_message(self, *args):
                pass
        self.proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.proxy.daemon_threads = True
        self.addCleanup(self.proxy.server_close)
        self.addCleanup(self.proxy.shutdown)
        threading.Thread(target=self.proxy.serve_forever, daemon=True).start()
        self.good = ssl.create_default_context(cafile=cert)

    def resolver(self, name="dns.example", context=None):
        r = resolver.Resolver(lambda a: True, context or self.good)
        r.load(json.dumps({"version": 1, "groups": [], "default": [gplan.DOH], "network": [],
                           "doh": [["192.0.2.9", name]],
                           "proxy": f"127.0.0.1:{self.proxy.server_address[1]}"}))
        return r

    def test_over_one_connection(self):
        r = self.resolver()
        for _ in range(3):
            got = r.answer(query("example.net"))
            self.assertEqual((got[:2], resolver.addresses(got)), (b"\x12\x34", ["198.51.100.7"]))
        self.assertEqual(self.connects, ["192.0.2.9:443"])
        self.assertEqual(self.posts, [("/dns-query", b"\0\0")] * 3)

    def test_a_connection_that_was_closed(self):
        self.drop = True
        r = self.resolver()
        for _ in range(3):
            self.assertEqual(resolver.addresses(r.answer(query("example.net"))),
                             ["198.51.100.7"])
            time.sleep(0.05)
        self.assertEqual(len(self.connects), 3)

    def test_the_certificate_is_checked(self):
        import ssl
        for r in (self.resolver("other.example"),
                  self.resolver(context=ssl.create_default_context())):
            self.assertEqual(r.answer(query("example.net"))[3] & 15, resolver.SERVFAIL)
        self.assertEqual(self.posts, [])


# ---------- the DNS setting ----------

class FakeStore:
    """macOS's dynamic store as a dictionary."""

    def __init__(self, values):
        self.values, self.temporary = dict(values), set()

    def get(self, key):
        return self.values.get(key)

    def keys(self, pattern):
        return [k for k in self.values if re.fullmatch(pattern, k)]

    def set(self, key, value):
        self.values[key] = value
        self.temporary.discard(key)
        return True

    def add_temporary(self, key, value):
        if key in self.values:
            return False
        self.values[key] = value
        self.temporary.add(key)
        return True

    def remove(self, key):
        return self.values.pop(key, None) is not None

    def close(self):
        for key in self.temporary:
            self.values.pop(key, None)


def network():
    """Wi-Fi with DHCP's DNS, Ethernet with DNS entered by hand, and a VPN."""
    state, setup = "State:/Network/Service/", "Setup:/Network/Service/"
    return {
        "State:/Network/Global/IPv4": {"PrimaryService": "WIFI", "PrimaryInterface": "en0"},
        state + "WIFI/IPv4": {"InterfaceName": "en0"},
        state + "WIFI/DNS": {"ServerAddresses": ["192.0.2.1"], "DomainName": "lan"},
        state + "ETH/IPv4": {"InterfaceName": "en5"},
        state + "ETH/DNS": {"ServerAddresses": ["192.0.2.2"]},
        setup + "ETH/DNS": {"ServerAddresses": ["198.51.100.53"],
                            "SearchDomains": ["corp.example"]},
        state + "VPN/IPv4": {"InterfaceName": "utun4"},
        state + "VPN/DNS": {"ServerAddresses": ["192.0.2.3"]},
    }


class DnsSettingTest(unittest.TestCase):
    def test_take_and_give_back(self):
        s, record = FakeStore(network()), {}
        self.assertTrue(macos_dns.take(s, record, {}))
        self.assertEqual(s.get(macos_dns.SETUP.format("WIFI")), {"ServerAddresses": ["127.0.0.1"]})
        self.assertEqual(s.get(macos_dns.SETUP.format("ETH")),
                         {"ServerAddresses": ["127.0.0.1"], "SearchDomains": ["corp.example"]})
        self.assertIsNone(s.get(macos_dns.SETUP.format("VPN")))
        self.assertEqual(macos_dns.network_servers(s, record), ["192.0.2.1", "198.51.100.53"])
        self.assertEqual(macos_dns.give_back(s, record, {}), [])
        self.assertEqual(s.values, network())

    def test_after_a_kill(self):
        """configd removes the temporary key; the other one is put back from the preferences."""
        s = FakeStore(network())
        by_hand = macos_dns.by_key({"ETH": network()[macos_dns.SETUP.format("ETH")]})
        macos_dns.take(s, {}, {})
        s.close()
        self.assertEqual(macos_dns.network_servers(s, by_hand), ["192.0.2.1", "198.51.100.53"])
        macos_dns.give_back(s, {}, by_hand)
        self.assertEqual(s.values, network())

    def test_somebodys_own_server_here_stays(self):
        key = macos_dns.SETUP.format("WIFI")
        s = FakeStore({**network(), key: {"ServerAddresses": ["127.0.0.1"]}})
        macos_dns.give_back(s, {}, {key: {"ServerAddresses": ["127.0.0.1"]}})
        self.assertEqual(s.get(key), {"ServerAddresses": ["127.0.0.1"]})

    def test_commands_for_scutil(self):
        text = macos_dns.scutil({"Setup:/a/DNS": None, "Setup:/b/DNS": {
            "ServerAddresses": ["192.0.2.1", "2001:db8::1"], "SearchOrder": 5}})
        self.assertEqual(text.splitlines(), [
            "open", "remove Setup:/a/DNS", "d.init",
            "d.add ServerAddresses * 192.0.2.1 2001:db8::1",
            "d.add SearchOrder # 5", "set Setup:/b/DNS", "quit"])


# ---------- on, off, trials ----------

class GuardBase(test_macos.Base):
    CONFIG = '[guard]\nallow_users = ["root"]\n'

    def setUp(self):
        super().setUp()
        self.ctx = self.context(self.CONFIG)
        self.ctx.store.save(State.from_dict({"version": 1, "kill": ["domain:ai.example"]}))
        ids = {"_proxyctl": 499, mac.DNS_USER: 498, mac.NTP_USER: 266, "root": 0}
        for where, name, fn in ((mac.macos_prefs, "dns_settings", lambda path: {}),
                                (mac.genv, "uid_of", ids.get)):
            patch = mock.patch.object(where, name, fn)
            patch.start()
            self.addCleanup(patch.stop)

    def policy(self, ctx=None):
        ctx = ctx or self.ctx
        return gplan.inputs_from(ctx.settings, ctx.store.load())

    def try_(self, seconds=60, ctx=None):
        ctx = ctx or self.ctx
        return gapply.start_trial(ctx, self.policy(ctx), ctx.store.load(), seconds)


class MacGuardTest(GuardBase):
    def guard_jobs(self):
        return {j for j in self.plat.jobs if j != "proxyctl.logs"}

    def test_trial_and_back(self):
        lines, warnings = self.try_()
        self.assertIn("goes back by itself", lines[0])
        self.assertEqual(warnings, [])
        self.assertTrue(self.plat.pf.on)
        self.assertIn((ANCHOR, "kill"), self.plat.pf.tables)
        self.assertEqual(self.guard_jobs(), {"proxyctl.guard-revert", "proxyctl.dns",
                                             "proxyctl.guard-refresh"})
        # nothing launchd would start after a reboot
        self.assertFalse([f for f in self.files() if "LaunchDaemons" in f])
        first = next(i for i, c in enumerate(self.plat.calls) if "bootstrap" in c)
        self.assertIn("proxyctl.guard-revert.plist", self.plat.calls[first][-1])
        self.assertLess(first, next(i for i, c in enumerate(self.plat.calls)
                                    if "-f" in c and "-n" not in c))
        info = gapply.status(self.ctx)
        self.assertEqual((info["dns"], info["doh"], info["rules_loaded"], info["kill_set"]),
                         (True, None, True, 0))
        token = gapply.trial(self.ctx.paths)["token"]
        self.assertIn("off again", gapply.revert(self.ctx, token=token))
        self.assertEqual((self.plat.pf.anchors, self.plat.pf.tables, self.plat.pf.on),
                         ({}, {}, False))
        self.assertEqual(self.guard_jobs(), set())
        self.assertFalse(gapply.applied(self.ctx.paths))

    def test_the_jobs_do_not_unload_themselves(self):
        self.try_()
        gapply.keep(self.ctx)
        with self.plat.as_job("proxyctl.guard-refresh", self.ctx.paths.guard):
            gapply.refresh(self.ctx, self.ctx.store.load())
        self.try_()
        with self.plat.as_job("proxyctl.guard-revert", self.ctx.paths.run):
            gapply.revert(self.ctx)                     # to the kept rules
        self.assertIsNone(gapply.trial(self.ctx.paths))
        self.assertTrue(gapply.applied(self.ctx.paths))
        gapply.turn_off(self.ctx, disable=True)
        self.try_()
        with self.plat.as_job("proxyctl.guard-revert", self.ctx.paths.run):
            gapply.revert(self.ctx)
        self.assertEqual((self.plat.pf.anchors, self.plat.pf.on), ({}, False))
        self.assertEqual(self.guard_jobs(), {"proxyctl.guard-revert"})  # the script unloads it

    def test_pf_stays_on_for_others(self):
        self.plat.pf.by_hand = True
        self.plat.pf.tokens = ["7"]
        self.plat.pf.anchors["com.example/own"] = ["block all"]
        self.try_()
        self.assertEqual(len(self.plat.pf.tokens), 2)
        gapply.revert(self.ctx)
        self.assertEqual(self.plat.pf.tokens, ["7"])
        self.assertEqual(self.plat.pf.anchors, {"com.example/own": ["block all"]})

    def test_refused_before_anything_changes(self):
        def refused(text):
            with self.assertRaises(gapply.GuardError) as e:
                self.try_()
            self.assertIn(text, str(e.exception))
            self.assertEqual((self.guard_jobs(), self.plat.pf.anchors), (set(), {}))
        self.plat.port_53 = False
        refused("port 53")
        self.plat.port_53, self.plat.pf.refuses = True, True
        refused("pf refuses")

    def test_main_rules_without_apples_anchor(self):
        self.plat.pf.main = "pass all\n"
        with self.assertRaises(gapply.GuardError) as e:
            self.try_()
        self.assertIn("com.apple/*", str(e.exception))
        self.assertIn("off again", str(e.exception))
        self.assertEqual((self.guard_jobs(), self.plat.pf.main, self.plat.pf.on),
                         (set(), "pass all\n", False))

    def test_keep_reboot_and_disable(self):
        self.try_()
        gapply.keep(self.ctx)
        self.assertTrue(os.path.exists(self.path(BOOT_JOB)))
        job = plistlib.loads(self.text(BOOT_JOB).encode())
        self.assertEqual((job["RunAtLoad"], job["ProgramArguments"][-2:]),
                         (True, ["guard", "boot"]))
        self.reboot()
        self.assertIn("kept rules are on", gapply.boot(self.ctx))
        self.assertEqual(self.guard_jobs(), {"proxyctl.dns", "proxyctl.guard-refresh"})
        msg, problems = gapply.turn_off(self.ctx, disable=True)
        self.assertEqual(problems, [])
        self.assertIn("off at boot", gapply.boot(self.ctx))
        self.ctx.platform.guard().teardown(self.ctx)
        self.assertFalse(os.path.exists(self.path(BOOT_JOB)))

    def reboot(self):
        shutil.rmtree(self.ctx.paths.run)
        os.makedirs(self.ctx.paths.run)
        self.plat.jobs, self.plat.pf = {}, type(self.plat.pf)()

    def test_a_new_kill_entry(self):
        self.try_()
        gapply.keep(self.ctx)
        self.plat.pf.tables[(ANCHOR, "kill")].add("198.51.100.7")
        state = self.ctx.store.load()
        state.kill.append("domain:more.example")
        self.plat.calls.clear()
        self.assertEqual(gapply.apply_rules(self.ctx, state), ["guard: applied"])
        self.assertIn(("launchctl", "kill", "SIGHUP", "system/proxyctl.dns"), self.plat.calls)
        self.assertFalse([c for c in self.plat.calls if "bootout" in c])
        self.assertEqual(self.plat.pf.tables[(ANCHOR, "kill")], {"198.51.100.7"})
        self.assertEqual(len(self.plat.pf.tokens), 1)

    def test_off_goes_on_when_the_dns_setting_stays(self):
        self.try_()
        self.plat.left = "the DNS setting could not be put back"
        _msg, problems = gapply.turn_off(self.ctx)
        self.assertEqual(problems, [self.plat.left])
        self.assertEqual((self.guard_jobs(), self.plat.pf.on), (set(), False))

    def test_notes_about_settings_without_effect(self):
        ctx = self.context(self.CONFIG + 'forward_allow_from = ["bridge100"]\n'
                                         '[guard.wireguard]\nconnections = ["x"]\n')
        _, warnings = self.try_(ctx=ctx)
        self.assertEqual(len([n for n in warnings if "on macOS" in n]), 2)

    def test_vpn_names(self):
        self.plat.answers["scutil"] = (0, (
            "Available network connection services in the current set (*=enabled):\n"
            '* (Disconnected)  AAAA PPP --> L2TP  "Home"      [PPP:L2TP]\n'
            '* (Connected)     BBBB VPN (com.example.vpn) "The office"  [VPN:com.example.vpn]\n'
            '* (Connected)     CCCC IPSec  "Lab"\n'))
        self.assertEqual(self.plat.vpn_connections(), ["The office", "Lab"])


class RevertScriptTest(unittest.TestCase):
    """The shell part of the revert timer, run for real."""

    def run_it(self, seconds, end, off, *argv):
        t = time.monotonic()
        subprocess.run(["/bin/sh", "-c", test_macos.macos.REVERT, "sh", str(seconds), str(end),
                        off, *argv], check=False, timeout=20)
        return time.monotonic() - t

    def test_waits_then_runs(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a"), os.path.join(d, "b")
            with open(b, "w") as f:
                f.write(f"#!/bin/sh\ntouch {d}/off\n")
            os.chmod(b, 0o755)
            now = int(time.time())
            self.assertGreaterEqual(self.run_it(2, now + 100, b, "touch", a), 1.9)
            self.assertEqual(sorted(os.listdir(d)), ["a", "b"])
            # the clock says that the time is over (the Mac slept)
            self.assertLess(self.run_it(100, now - 1, b, "false"), 3)
            self.assertIn("off", os.listdir(d))
            os.unlink(os.path.join(d, "off"))
            with mock.patch.dict(os.environ, REVERT_LIMIT="1"):         # it hangs
                self.assertLess(self.run_it(0, now, b, "sleep", "15"), 5)
            self.assertIn("off", os.listdir(d))


# ---------- the DNS job ----------

class DnsJobTest(GuardBase):
    def setUp(self):
        super().setUp()
        self.store = FakeStore(network())
        self.plat.flush_dns = lambda: None
        self.plat.vpn_connections = lambda: []
        os.makedirs(self.ctx.paths.guard)
        os.makedirs(self.ctx.paths.run, exist_ok=True)
        self.config = {"network": ["192.0.2.1", "198.51.100.53"]}
        self.write("var/lib/proxyctl/guard/dns.json", json.dumps(self.config))
        self.sent = []
        self.job = mac.DnsJob(self.plat, self.store, mock.Mock(
            sendall=lambda b: self.sent.append(json.loads(b))))
        self.plat.kicked = 0
        self.plat.kick_job = self.kick
        self.loaded = True          # the refresh job is

    def kick(self, name):
        self.plat.kicked += self.loaded
        return self.loaded

    def ready(self):
        self.job.load()
        self.job.message(json.dumps({"loaded": self.sent[-1]["id"]}))

    def test_takes_dns_only_once_it_runs(self):
        self.job.load()
        self.job.take()
        self.assertEqual(self.store.values, network())
        self.ready()
        self.assertTrue(macos_dns.is_ours(self.store.get(macos_dns.SETUP.format("WIFI"))))
        record = gapply.read_json(mac.record_path(self.ctx.paths))
        self.assertEqual(record["loaded"], self.sent[-1]["id"])
        self.job.end()
        self.assertEqual(self.store.values, network())
        self.assertFalse(os.path.exists(mac.record_path(self.ctx.paths)))

    def test_network_changes(self):
        self.ready()
        self.job.look()
        self.assertEqual(self.plat.kicked, 0)           # as in the config
        # another Wi-Fi, and DNS servers entered by hand meanwhile
        self.store.values["State:/Network/Service/WIFI/DNS"] = {"ServerAddresses": ["203.0.113.1"]}
        self.store.values[macos_dns.SETUP.format("ETH")] = {"ServerAddresses": ["203.0.113.2"]}
        self.loaded = False
        self.job.take()
        self.job.look()
        self.loaded = True
        self.job.look()
        self.job.look()
        self.assertEqual(self.plat.kicked, 1)
        self.assertEqual(self.job.network()[0], ["203.0.113.1", "203.0.113.2"])
        self.job.end()
        self.assertEqual(self.store.get(macos_dns.SETUP.format("ETH")),
                         {"ServerAddresses": ["203.0.113.2"]})

    def test_rules_gone_from_pf(self):
        self.ready()
        self.job.look()
        self.job.checked -= 100
        self.job.look()
        self.assertEqual(self.plat.kicked, 1)

    def test_killed_and_started_again(self):
        self.ready()
        self.store.close()                              # what configd does
        again = mac.DnsJob(self.plat, self.store, self.job.pipe)
        again.loaded = "x"
        again.take()
        again.end()
        self.assertEqual(self.store.values, network())

    def test_closing_addresses(self):
        self.plat.pf.load(ANCHOR, "table <kill> persist\n")
        self.job.message('{"close": ["198.51.100.7", "127.0.0.1"], "id": 4}')
        self.assertEqual(self.sent[-1], {"closed": True, "id": 4})
        self.assertEqual(self.plat.pf.tables[(ANCHOR, "kill")], {"198.51.100.7"})
        with self.assertRaises(ValueError):             # nothing but addresses gets to pfctl
            self.job.message('{"close": ["-F all"], "id": 5}')


if __name__ == "__main__":
    unittest.main()
