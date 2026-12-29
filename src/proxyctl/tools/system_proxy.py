"""The macOS system proxy, which browsers and most apps use: the HTTP, HTTPS and SOCKS proxy and
the exceptions of every network service in the current location.

What was there before is recorded before anything changes, and `off` puts exactly that back. A
service whose proxy somebody changed in the meantime is left as it is."""
import ipaddress

from proxyctl.platform.base import PlatformError
from proxyctl.tools.base import (
    OFF,
    ON,
    STALE,
    Proof,
    Tool,
    ToolError,
    fetch_with,
    host_port,
    no_proxy,
    proxy_host,
    save_record,
)

SERVERS = ("HTTP", "HTTPS", "SOCKS")
KEYS = tuple(p + k for p in SERVERS for k in ("Enable", "Proxy", "Port", "User")) + (
    "ExceptionsList", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable")


def exceptions(no_proxy_list):
    """NO_PROXY entries as macOS writes them: ".local" is "*.local", and a name does not cover
    the names below it."""
    out = []
    for entry in no_proxy_list.split(","):
        if entry.startswith("."):
            out.append("*" + entry)
            continue
        out.append(entry)
        try:
            ipaddress.ip_network(entry.strip("[]"), strict=False)
        except ValueError:
            if "." in entry and "*" not in entry:
                out.append("*." + entry)
    return out


class SystemProxy(Tool):
    name = "system-proxy"
    summary = ("the proxy of every network service in System Settings, which browsers and most "
               "apps use (macOS only)")
    systems = ("macos",)

    def _services(self):
        try:
            return self.platform.proxy_services()
        except PlatformError as e:
            raise ToolError(str(e)) from None

    def _change(self, changes):
        try:
            self.platform.change_proxies(changes)
        except PlatformError as e:
            raise ToolError(str(e)) from None

    def _address(self):
        return proxy_host(self.ctx.settings), self.ctx.settings.proxy.port

    def _wanted(self, before):
        """The keys for a service. An automatic configuration would win over ours, so it is
        switched off when there is one."""
        host, port = self._address()
        keys = {}
        for p in SERVERS:
            keys.update({p + "Enable": 1, p + "Proxy": host, p + "Port": port, p + "User": None})
        keys["ExceptionsList"] = list(dict.fromkeys(
            list(before.get("ExceptionsList") or []) + exceptions(no_proxy(self.ctx.settings))))
        for k in ("ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"):
            keys[k] = 0 if k in before else None
        return keys

    @staticmethod
    def _points_at(proxies, addresses, on=True):
        return all((proxies.get(p + "Proxy"), proxies.get(p + "Port")) in addresses
                   and (not on or proxies.get(p + "Enable") == 1) for p in SERVERS)

    def _ours(self):
        """Today's address and the one `on` recorded."""
        old = self.record().get("address")
        return [self._address()] + ([tuple(old)] if old else [])

    def state(self):
        current = [(n, p) for n, p, here in self._services().values() if here]
        good = [n for n, p in current if self._points_at(p, [self._address()])]
        if current and len(good) == len(current):
            return ON, ", ".join(good)
        if any(self._points_at(p, self._ours()) for _n, p in current):
            rest = ", ".join(n for n, _p in current if n not in good)
            return STALE, f"not set for today's proxy address: {rest}"
        return OFF, ""

    def turn_on(self):
        if not self.platform.port_open(self._address()[1], self._address()[0]):
            raise ToolError("nothing listens on the proxy port, so browsers would lose the "
                            "network; not turned on (see: proxyctl status)")
        services = {i: (n, p) for i, (n, p, here) in self._services().items() if here}
        if not services:
            raise ToolError("there are no network services")
        record = self.record()
        before = dict(record.get("before") or {})
        for i, (_n, p) in services.items():
            # A service that is ours already keeps the settings recorded the first time.
            if i not in before or not self._points_at(p, self._ours(), on=False):
                before[i] = {k: p[k] for k in KEYS if k in p}
        host, port = self._address()
        # Recorded first: whatever happens next, `off` knows what to put back.
        save_record(self.paths, self.name, {"url": self.url, "address": [host, port],
                                            "before": before})
        self._change({i: self._wanted(before[i]) for i in services})
        return f"on ({', '.join(n for n, _p in services.values())})"

    def remember(self):
        return {}          # turn_on() did it

    def turn_off(self):
        before = self.record().get("before") or {}
        services, changes, left = self._services(), {}, []
        for i, old in before.items():
            if i not in services:
                continue
            name, proxies, _here = services[i]
            if self._points_at(proxies, self._ours(), on=False):
                changes[i] = {k: old.get(k) for k in KEYS}
            elif {k: proxies[k] for k in KEYS if k in proxies} != old:
                left.append(name)
        if changes:
            self._change(changes)
        return OFF + (f" (left as it is, somebody changed it: {', '.join(left)})" if left else "")

    def prove(self):
        url = self.ctx.settings.doctor.shell_url
        host, port = host_port(url)
        # Python takes the system proxy when its environment names none, like an app does.
        status = fetch_with(self.platform, {}, url)
        if not status.startswith(("2", "3")):
            return Proof(False, f"a request with the system proxy to {host} got {status}")
        return Proof(True, f"a request with the system proxy got {status}", host, port)
