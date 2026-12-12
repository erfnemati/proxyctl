import base64
import json
import unittest
from unittest import mock

from proxyctl import cores, subscriptions
from proxyctl.model import Origin, Route, State, Subscription
from proxyctl.platform import Paths
from tests.unit.test_links import fixture_links


class Ctx:
    def __init__(self):
        self.core = cores.get("xray", Paths("/"))


def sub_state():
    s = State(subscriptions={"main": Subscription("https://example.com/sub")})
    return s


class SubscriptionTest(unittest.TestCase):
    def update(self, state, body):
        with mock.patch.object(subscriptions.net, "fetch", return_value=body.encode()):
            return subscriptions.update(Ctx(), state, "main")

    def test_plain_and_base64(self):
        s = sub_state()
        lines = self.update(s, "\n".join(fixture_links()[:3]))
        self.assertEqual(lines[-1], "subscription main: 3 connections")
        self.assertEqual({c.origin.ref for c in s.connections}, {"main"})
        s2 = sub_state()
        self.update(s2, base64.b64encode("\n".join(fixture_links()[:3]).encode()).decode())
        self.assertEqual(s2.names(), s.names())

    def test_json_configs(self):
        cfg = [{"remarks": "json one", "outbounds": [
            {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "x"}]}}]}]
        s = sub_state()
        self.update(s, json.dumps(cfg))
        self.assertEqual(s.names(), ["json-one"])
        self.assertEqual(s.connections[0].raw_core, "xray")

    def test_update_keeps_names_and_reports_gone(self):
        s = sub_state()
        self.update(s, "\n".join(fixture_links()[:3]))
        s.pins = {10810: "grpc-one", 10811: "DE-1"}
        s.active = "grpc-one"
        s.routes = [Route(["domain:example.org"], "NL-reality")]
        lines = self.update(s, "\n".join(fixture_links()[:2]))
        self.assertEqual(s.names(), ["DE-1", "NL-reality"])
        self.assertEqual(s.pins, {10811: "DE-1"})
        self.assertEqual(s.active, "auto")
        self.assertIn("unpinned port 10810 (its connection grpc-one is gone)", lines)
        self.assertEqual(s.dangling_routes(), [])

    def test_empty_answer_keeps_old(self):
        s = sub_state()
        self.update(s, "\n".join(fixture_links()[:2]))
        with self.assertRaises(subscriptions.SubError):
            self.update(s, "hysteria2://x@example.com:1")
        self.assertEqual(len(s.connections), 2)
        with self.assertRaises(subscriptions.SubError):
            self.update(s, "<html>login</html>")

    def test_hand_added_untouched(self):
        s = sub_state()
        from proxyctl import links
        links.add_to_state(s, fixture_links()[5:6], Origin("link"), Ctx().core.supports)
        self.update(s, "\n".join(fixture_links()[:2]))
        self.update(s, "\n".join(fixture_links()[:1]))
        self.assertEqual(s.names(), ["tcp-http", "DE-1"])
