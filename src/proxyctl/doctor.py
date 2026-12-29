"""`proxyctl doctor`: real requests that prove each part works.

For the core it checks that the service runs, comes back by itself and listens on this machine
only. For the proxy and every tool that is on it makes one real request the way that program
would; the proof is the core's own log, where the test host must show as sent to a proxy
outbound, or direct when one of the routes says so. In external mode that log belongs to another
app, so a working request is all there is.

Only verdicts, test hosts and connection names are printed: the log can name proxy servers.
Everything that runs or connects goes through the platform, so tests can fake it.
"""
import os
import re
import stat
import sys
import time
from dataclasses import dataclass

from proxyctl import match, tools
from proxyctl.guard import apply as gapply
from proxyctl.guard import checks
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.routing import route_for
from proxyctl.tools.base import (
    FETCH,
    OFF,
    STALE,
    Proof,
    ToolError,
    host_port,
    proxy_host,
    proxy_url,
)

OK, FAIL, NOT_ON, SKIP, NOTE = "ok", "FAIL", "off", "skip", "note"

# One GET through the SOCKS side of the proxy's port: argv: host, port, URL. Prints the status.
SOCKS = """import socket, ssl, sys, urllib.parse
def exact(s, n):
    data = b''
    while len(data) < n:
        more = s.recv(n - len(data))
        if not more:
            raise OSError('closed')
        data += more
    return data
try:
    u = urllib.parse.urlsplit(sys.argv[3])
    port = u.port or (443 if u.scheme == 'https' else 80)
    name = u.hostname.encode('idna')
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=20)
    s.sendall(b'\\x05\\x01\\x00')
    if exact(s, 2) != b'\\x05\\x00':
        raise OSError('no SOCKS5')
    s.sendall(b'\\x05\\x01\\x00\\x03' + bytes([len(name)]) + name + port.to_bytes(2, 'big'))
    head = exact(s, 4)
    if head[1] != 0:
        raise OSError('refused')
    exact(s, {1: 4, 4: 16}.get(head[3]) or exact(s, 1)[0])
    exact(s, 2)
    if u.scheme == 'https':
        s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
    path = (u.path or '/') + ('?' + u.query if u.query else '')
    head = f'GET {path} HTTP/1.1\\r\\nHost: {u.netloc}\\r\\nConnection: close\\r\\n\\r\\n'
    s.sendall(head.encode())
    line = b''
    while not line.endswith(b'\\n'):
        line += exact(s, 1)
    print(line.split()[1].decode())
except Exception as e:
    print('000', type(e).__name__)
"""


@dataclass
class Result:
    status: str      # ok, FAIL, off, skip, note
    part: str
    text: str

    def to_dict(self):
        return {"status": self.status, "part": self.part, "text": self.text}


def _ok(part, ok, good, bad):
    return Result(OK if ok else FAIL, part, good if ok else bad)


# ---------- the core's log ----------

def find_route(log, host, port):
    """The outbound tag of the latest connection to host:port in a core log, or None.

    Xray writes "accepted tcp:HOST:PORT [inbound -> outbound]" (or ">>"); plain HTTP requests
    show as a URL, with the port left out when it is the default one."""
    name = f"[{host}]" if ":" in host else host
    want = f":{port}" if port not in (80, 443) else f"(?::{port})?"
    pattern = re.compile(rf"accepted (?:tcp:|udp:)?(?:[a-z]+:)?(?://)?{re.escape(name)}{want}"
                         r"(?:/\S*)? \[[^\]]*?(?:->|>>) ([^\]\s]+)\]")
    found = pattern.findall(log)
    return found[-1] if found else None


class Doctor:
    def __init__(self, ctx, state, users=()):
        self.ctx, self.state, self.users = ctx, state, list(users)
        self.results = []

    def add(self, status, part, text):
        self.results.append(Result(status, part, text))

    def proved(self, part, proof, since):
        """Turn a Proof into a result, looking for the request in the core's log."""
        if not proof.ok:
            return self.add(FAIL, part, proof.text)
        if not self.ctx.settings.managed:
            return self.add(OK, part, f"{proof.text} (external mode: the other app's log is not "
                                      "read)")
        where = f"{proof.host}:{proof.port}"
        deadline = time.monotonic() + min(self.ctx.wait_seconds, 5)
        while True:
            log = self.ctx.platform.unit_log(self.ctx.core.service, since)
            if log is None:
                return self.add(FAIL, part, f"{proof.text}, but the core's log cannot be read")
            tag = find_route(log, proof.host, proof.port)
            if tag or time.monotonic() >= deadline:
                break
            time.sleep(0.25)
        if tag is None:
            self.add(FAIL, part, f"{proof.text}, but the core's log has no {where} (it went "
                                 "around the proxy)")
        elif tag == "direct" and self.direct_route(proof.host):
            self.add(OK, part, f"{proof.text}; the core sent {where} direct, as route "
                               f"{self.direct_route(proof.host)} says")
        elif tag in ("direct", "block"):
            self.add(FAIL, part, f"{proof.text}, but the core sent {where} to {tag} (a route "
                                 "says so?)")
        else:
            self.add(OK, part, f"{proof.text}; the core sent {where} through "
                               f"{tag.removeprefix('c-')}")

    def direct_route(self, host):
        """The number of the route that sends a host direct, or None."""
        found = route_for(self.state, host, self.ctx.paths.geo)
        return found[0] if found and found[1].via == "direct" else None

    # ----- the core -----

    def core(self):
        ctx = self.ctx
        s, plat = ctx.settings, ctx.platform
        if not s.managed:
            where = f"{s.proxy.address}:{s.proxy.port}"
            up = plat.port_open(s.proxy.port, proxy_host(s))
            self.results.append(_ok("proxy", up, f"another app's proxy listens on {where}",
                                    f"nothing listens on {where} (is v2rayN running?)"))
            return up
        svc = ctx.core.service
        if not ctx.core.installed():
            self.add(FAIL, "core", "not installed (proxyctl core install)")
            return False
        if not plat.is_active(svc):
            self.add(FAIL, "core", f"the service is not running (systemctl status {svc})")
            return False
        self.add(OK, "core", "the service is running")
        unit = genv.read(os.path.join(ctx.paths.units, svc)) or ""
        self.results.append(_ok("core", plat.is_enabled(svc) and "\nRestart=always\n" in unit,
                                "starts at boot and restarts by itself",
                                "is not enabled at boot or does not restart by itself "
                                "(proxyctl apply)"))
        self.listening()
        self.modes()
        return True

    def listening(self):
        s = self.ctx.settings
        ports = sorted({s.proxy.port, *self.state.pins})
        rc, out = self.ctx.platform.run(["ss", "-Hltn"])
        if rc != 0:
            return self.add(NOTE, "core", "ss is not available, so the listening addresses were "
                                          "not checked")
        seen = {}
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 3:
                addr, _, port = parts[3].rpartition(":")
                if port.isdigit() and int(port) in ports:
                    seen.setdefault(int(port), set()).add(addr.strip("[]").split("%")[0])
        silent = [p for p in ports if p not in seen]
        open_ = sorted({f"{a}:{p}" for p, addrs in seen.items() for a in addrs
                        if not (a.startswith("127.") or a == "::1")})
        if open_:
            self.add(FAIL, "core", "listens beyond this machine: " + ", ".join(open_))
        elif silent:
            self.add(FAIL, "core", "nothing listens on port " + ", ".join(map(str, silent)))
        else:
            self.add(OK, "core", "listens on this machine only, port "
                                 + ", ".join(map(str, ports)))

    def modes(self):
        p = self.ctx.paths
        wrong = []
        for path, mask in ((p.state, 0o077), (p.config, 0o077), (p.core_config, 0o027)):
            try:
                mode = stat.S_IMODE(os.stat(path).st_mode)
            except OSError:
                continue
            if mode & mask:
                wrong.append(f"{path} is {mode:o}")
        self.results.append(_ok("core", not wrong, "files with server keys are closed to others",
                                "; ".join(wrong)))

    # ----- the proxy -----

    def proxy(self):
        """One request through the HTTP side and one through the SOCKS side of the port."""
        s, plat = self.ctx.settings, self.ctx.platform
        url = s.core.probe_url
        host, port = host_port(url)
        for part, cmd in (
                ("http", ["env", "-i", "PATH=/usr/bin:/bin", f"http_proxy={proxy_url(s)}",
                          f"https_proxy={proxy_url(s)}", sys.executable, "-I", "-c",
                          FETCH, url]),
                ("socks", [sys.executable, "-I", "-c", SOCKS, proxy_host(s), str(s.proxy.port),
                           url])):
            since = time.time()
            rc, out = plat.run(cmd, timeout=60)
            status = out.strip() if rc == 0 and out.strip() else "000"
            what = f"a request through the {part.upper()} proxy"
            ok = status.startswith(("2", "3"))
            self.proved(part, Proof(ok, f"{what} got {status}", host, port), since)
        if s.managed and self.direct_route(host):
            self.connection(host)

    def connection(self, host):
        """The requests above went direct, so they say nothing about the connections. With the
        balancer the core probes them itself; ask it."""
        ctx = self.ctx
        why = f"route {self.direct_route(host)} sends {host} direct"
        if not ctx.core.balances(self.state):
            return self.add(NOTE, "connection", f"{why}, so no connection was tried here "
                                                "(try them with: proxyctl test)")
        deadline = time.monotonic() + min(ctx.wait_seconds, 5)
        while True:
            pick = ctx.core.auto_pick(ctx.settings)
            if pick or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        self.results.append(_ok("connection", pick is not None,
                                f"{pick} answers the core's own probes ({why})",
                                "no connection answers the core's own probes (try them with: "
                                "proxyctl test)"))

    # ----- tools -----

    def tools(self):
        for name in tools.NAMES:
            tool = tools.get(self.ctx, name, self.users)
            try:
                if not tool.installed():
                    self.add(SKIP, name, tool.missing())
                    continue
                state, detail = tool.state()
                if state == OFF:
                    self.add(NOT_ON, name, f"off (turn on: proxyctl tools on {name})")
                elif state == STALE:
                    self.add(FAIL, name, f"{detail} (run: proxyctl tools on {name})")
                else:
                    since = time.time()
                    self.proved(name, tool.prove(), since)
            except ToolError as e:
                self.add(FAIL, name, str(e))

    # ----- guard -----

    def guard(self):
        ctx = self.ctx
        a = gapply.applied(ctx.paths)
        if not a:
            self.add(NOT_ON, "guard", "off (try it: proxyctl guard try)")
            for text in genv.full_tunnel_warnings(ctx.paths, ctx.platform):
                self.add(NOTE, "guard", text)
            return
        policy = a.get("policy") or gplan.inputs_from(ctx.settings, self.state)
        try:
            p = gplan.build(policy, genv.gather(ctx.paths, ctx.platform, policy, self.state))
        except gplan.PlanError as e:
            return self.add(FAIL, "guard", str(e))
        if ctx.settings.managed:
            self.kill_routes(policy)
        words = {None: NOTE, True: OK, False: FAIL}
        for ok, text in checks.run(ctx, policy, p):
            self.add(words[ok], "guard", text)

    def kill_routes(self, policy):
        """Guard lets the core out, so a direct route takes a kill-list name out directly."""
        names = [m.value for m in map(match.parse, policy["kill"])
                 if m.kind in (match.DOMAIN, match.FULL) and self.direct_route(m.value)]
        if names:
            more = f" and {len(names) - 3} more" if len(names) > 3 else ""
            self.add(NOTE, "guard", "on the kill list, but a route sends them direct: "
                                    + ", ".join(names[:3]) + more)


def run(ctx, state, tools_only=False, guard_only=False, users=()):
    """[Result] of the asked parts (both flags: tools and guard)."""
    d = Doctor(ctx, state, users)
    everything = not (tools_only or guard_only)
    if everything:
        if d.core():
            d.proxy()
    if everything or tools_only:
        d.tools()
    if everything or guard_only:
        d.guard()
    return d.results
