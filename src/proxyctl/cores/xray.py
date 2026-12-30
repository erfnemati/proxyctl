"""Xray: rendering endpoints and the state into an Xray config, and running Xray.

Tags in the generated config: `c-NAME` for a connection (helpers of a chained raw connection get
`h-NAME-TAG`), `direct`, `block`, `local` for the main inbound, `pin-PORT` for a pinned port,
`auto` for the balancer and `api` for the API. They match what the earlier private script wrote,
so the configs compare one to one.
"""
import copy
import io
import json
import os
import re
import subprocess
import zipfile

from proxyctl import geo, match
from proxyctl.cores.base import Core, CoreError, register
from proxyctl.model import ROUTE_TARGETS, slug

ARCH = {"x86_64": "64", "amd64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a",
        "armv7l": "arm32-v7a", "i686": "32", "i386": "32", "riscv64": "riscv64"}
MAC_ARCH = {k: ARCH[k] for k in ("x86_64", "arm64")}
# What a bare binary starts with: ELF, Mach-O (64 bit), Mach-O for several CPUs.
BINARY = (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
WINDOWS_BINARY = b"MZ"


class Unsupported(CoreError):
    pass


# ---------- endpoint -> outbound ----------

def stream(net, sec, p):
    """streamSettings from share-link parameters."""
    net = (net or "tcp").lower()
    host, path = p.get("host", ""), p.get("path", "")
    if net in ("tcp", "raw"):
        ss = {"network": "raw"}
        if p.get("headerType") == "http":
            ss["rawSettings"] = {"header": {"type": "http", "request": {
                "path": [path or "/"], "headers": {"Host": [h for h in host.split(",") if h]}}}}
    elif net == "ws":
        ss = {"network": "ws", "wsSettings": {"path": path or "/", "host": host}}
    elif net == "httpupgrade":
        ss = {"network": "httpupgrade", "httpupgradeSettings": {"path": path or "/", "host": host}}
    elif net in ("xhttp", "splithttp"):
        x = {"path": path or "/", "host": host, "mode": p.get("mode") or "auto"}
        if p.get("extra"):
            try:
                x["extra"] = json.loads(p["extra"])
            except ValueError:
                raise Unsupported("an xhttp 'extra' that is not JSON") from None
        ss = {"network": "xhttp", "xhttpSettings": x}
    elif net == "grpc":
        g = {"serviceName": p.get("serviceName", ""), "multiMode": p.get("mode") == "multi"}
        if p.get("authority"):
            g["authority"] = p["authority"]
        ss = {"network": "grpc", "grpcSettings": g}
    elif net in ("kcp", "mkcp"):
        k = {"header": {"type": p.get("headerType") or "none"}}
        if p.get("seed"):
            k["seed"] = p["seed"]
        ss = {"network": "kcp", "kcpSettings": k}
    else:
        raise Unsupported(f"transport '{net}' is not supported by Xray")

    sec = (sec or "none").lower()
    sni, fp = p.get("sni") or p.get("peer", ""), p.get("fp", "")
    if sec == "tls":
        t = {}
        if sni or host:
            t["serverName"] = sni or host.split(",")[0]
        if fp:
            t["fingerprint"] = fp
        if p.get("alpn"):
            t["alpn"] = [a for a in p["alpn"].split(",") if a]
        ss["tlsSettings"] = t
    elif sec == "reality":
        r = {"serverName": sni, "fingerprint": fp or "chrome", "publicKey": p.get("pbk", ""),
             "shortId": p.get("sid", ""), "spiderX": p.get("spx", "")}
        if p.get("pqv"):
            r["mldsa65Verify"] = p["pqv"]
        ss["realitySettings"] = r
    elif sec != "none":
        raise Unsupported(f"security '{sec}' is not supported")
    ss["security"] = sec
    return ss


def outbound(e):
    """An Xray outbound (without tag) for an Endpoint. The server and its user are written flat
    in `settings`: Xray 26.12 refuses the nested `vnext` and `servers` lists."""
    p = e.params
    server = {"address": e.address, "port": e.port}
    if e.protocol == "shadowsocks":
        if not p.get("method"):
            raise Unsupported("a shadowsocks connection has no method")
        return {"protocol": "shadowsocks",
                "settings": dict(server, method=p["method"], password=e.secret)}
    if e.protocol in ("socks", "http"):
        if p.get("user"):
            server.update({"user": p["user"], "pass": e.secret})
        return {"protocol": e.protocol, "settings": server}
    default_sec = "tls" if e.protocol == "trojan" else "none"
    if e.protocol == "vless":
        server.update(id=e.secret, encryption=p.get("encryption") or "none")
        if p.get("flow"):
            server["flow"] = p["flow"]
    elif e.protocol == "vmess":
        server.update(id=e.secret, security=p.get("scy") or "auto")
    elif e.protocol == "trojan":
        server["password"] = e.secret
    else:
        raise Unsupported(f"{e.protocol} is not supported by Xray")
    return {"protocol": e.protocol, "settings": server,
            "streamSettings": stream(p.get("type"), p.get("security") or default_sec, p)}


# Which list a protocol's settings used to nest its server in.
NESTED = {"vless": "vnext", "vmess": "vnext", "trojan": "servers", "shadowsocks": "servers",
          "socks": "servers", "http": "servers"}


def flat(o):
    """An outbound with its settings in the flat form. Outbounds kept as they came (imports,
    migrated configs) may still nest the server. A list with more than one server or user has no
    flat form and stays as it is."""
    st, key = o.get("settings"), NESTED.get(o.get("protocol"))
    servers = st.get(key) if isinstance(st, dict) and key else None
    if not (isinstance(servers, list) and len(servers) == 1 and isinstance(servers[0], dict)):
        return o
    server = dict(servers[0])
    users = server.pop("users", None) or []
    if len(users) > 1:
        return o
    for user in users:
        server.update(user)
    rest = {k: v for k, v in st.items() if k != key}
    return dict(o, settings=dict(rest, **server))


def outbounds(conn):
    """The outbounds of one connection, untagged-first-is-main, as the core config needs."""
    if conn.endpoint is not None:
        return [outbound(conn.endpoint)]
    if conn.raw_core != "xray":
        raise Unsupported(f"it was imported for {conn.raw_core}")
    return [flat(o) for o in copy.deepcopy(conn.raw)]


def tagged(conns):
    """Outbounds for connections, tagged c-NAME (main) and h-NAME-TAG (chained helpers)."""
    outs = []
    for c in conns:
        obs = outbounds(c)
        rename = {}
        for i, o in enumerate(obs):
            new = "c-" + c.name if i == 0 else f"h-{c.name}-{slug(str(o.get('tag') or i))}"
            if o.get("tag"):
                rename[o["tag"]] = new
            o["tag"] = new
        for o in obs:
            ps = o.get("proxySettings") or {}
            if ps.get("tag") in rename:
                ps["tag"] = rename[ps["tag"]]
            so = (o.get("streamSettings") or {}).get("sockopt") or {}
            if so.get("dialerProxy") in rename:
                so["dialerProxy"] = rename[so["dialerProxy"]]
        outs += obs
    return outs


# ---------- matchers ----------

def matcher(text):
    """A matcher in Xray's routing syntax; other geo sources are ext: files in the geo dir."""
    m = match.parse(text)
    if m.kind in (match.GEOSITE, match.GEOIP) and m.source:
        return f"ext:{m.kind}-{m.source}.dat:{m.value}"
    return str(m)


# ---------- the core ----------

@register
class Xray(Core):
    kind = "xray"
    binary_name = "xray"
    geo_urls = {
        "geosite": "https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geosite/"
                   "geosite.dat",
        "geoip": "https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geoip/"
                 "geoip-lite.dat"}

    def version(self, binary=None):
        try:
            out = subprocess.run([binary or self.binary(), "version"], capture_output=True,
                                 text=True, timeout=15).stdout
        except (OSError, subprocess.TimeoutExpired):
            return None
        m = re.match(r"Xray\s+v?(\S+)", out)
        return m.group(1) if m else None

    def supports(self, endpoint):
        try:
            outbound(endpoint)
        except CoreError as e:
            return False, str(e)
        return True, None

    def usable(self, state):
        """Connections this core can run, in state order, and the reasons for the rest."""
        ok, skipped = [], {}
        for c in state.connections:
            try:
                outbounds(c)
                ok.append(c)
            except CoreError as e:
                skipped[c.name] = str(e)
        return ok, skipped

    def balances(self, state):
        conns, _ = self.usable(state)
        return len(conns) > 1 and (state.active not in {c.name for c in conns}
                                   or state.auto_routes())

    def env(self, assets=None):
        return dict(os.environ, XRAY_LOCATION_ASSET=assets or self.paths.geo)

    def render(self, state, settings):
        conns, _ = self.usable(state)
        if not conns:
            raise CoreError("no usable connections yet; add one with: proxyctl add LINK")
        names = [c.name for c in conns]
        active = state.active if state.active in names else "auto"
        first = "c-" + (names[0] if active == "auto" else active)
        outs = tagged(conns)
        outs.sort(key=lambda o: o["tag"] != first)   # the first outbound is Xray's default
        rules = [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
            {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
        ]
        listen = settings.proxy.address

        def inbound(tag, port):
            return {"tag": tag, "listen": listen, "port": port, "protocol": "mixed",
                    "settings": {"auth": "noauth", "udp": False},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls"],
                                 "routeOnly": True}}

        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [inbound("local", settings.proxy.port)],
            "outbounds": outs + [{"tag": "direct", "protocol": "freedom"},
                                 {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "AsIs", "rules": rules},
        }
        rules += self._route_rules([r for r in state.routes if r.always], names)
        # A pinned port always goes through its connection; one whose connection is gone
        # stays open and blocks, so the tool behind it fails instead of leaking.
        for port, name in sorted(state.pins.items()):
            cfg["inbounds"].append(inbound(f"pin-{port}", port))
            rules.append({"type": "field", "inboundTag": [f"pin-{port}"],
                          "outboundTag": "c-" + name if name in names else "block"})
        rules += self._route_rules([r for r in state.routes if not r.always], names)
        if active == "auto" and len(conns) > 1:
            rules.append({"type": "field", "network": "tcp,udp", "balancerTag": "auto"})
        else:
            rules.append({"type": "field", "network": "tcp,udp", "outboundTag": first})
        if self.balances(state):
            cfg["routing"]["balancers"] = [{"tag": "auto", "selector": ["c-"],
                                            "fallbackTag": first,
                                            "strategy": {"type": "leastPing"}}]
            # Only the routing service: it tells which connection the balancer picked and
            # cannot show outbound settings, so no secret can come out of it.
            cfg["api"] = {"tag": "api", "listen": f"127.0.0.1:{settings.proxy.api_port}",
                          "services": ["RoutingService"]}
            cfg["observatory"] = {"subjectSelector": ["c-"], "probeUrl": settings.core.probe_url,
                                  "probeInterval": settings.core.probe_interval,
                                  "enableConcurrency": True}
        return cfg

    @staticmethod
    def _route_rules(routes, names):
        """One rule per route and kind (names first, then addresses), in order. A route whose
        connection is gone blocks instead of leaking (fail closed). `auto` is the balancer,
        or the connection itself when there is only one."""
        out = []
        for r in routes:
            if r.via == "auto":
                to = ({"balancerTag": "auto"} if len(names) > 1
                      else {"outboundTag": "c-" + names[0]})
            elif r.via in ROUTE_TARGETS:
                to = {"outboundTag": r.via}
            else:
                to = {"outboundTag": "c-" + r.via if r.via in names else "block"}
            doms, ips = match.split(r.match)
            if doms:
                out.append({"type": "field", "domain": [matcher(str(m)) for m in doms],
                            **to})
            if ips:
                out.append({"type": "field", "ip": [matcher(str(m)) for m in ips],
                            **to})
        return out

    def geo_files_needed(self, state):
        """Geo files the rendered config reads: always the default pair, plus added sources."""
        need = {geo.file_name("geosite", None), geo.file_name("geoip", None)}
        for r in state.routes:
            for m in r.match:
                pm = match.parse(m)
                if pm.kind in (match.GEOSITE, match.GEOIP):
                    need.add(geo.file_name(pm.kind, pm.source))
        return need

    def check(self, config_path, binary=None, assets=None):
        rc = self.run_quiet([binary or self.binary(), "run", "-test", "-c", config_path],
                            env=self.env(assets))
        return rc == 0

    def unit(self, settings):
        user = settings.core.user
        return f"""[Unit]
Description=proxyctl proxy core (Xray) on {settings.proxy.address}
Documentation=man:proxyctl(8)
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User={user}
Group={user}
Environment=XRAY_LOCATION_ASSET={self.paths.geo}
ExecStart={self.binary()} run -c {self.paths.core_config}
# Always running: started at boot, and brought back however it stops except by systemctl stop.
Restart=always
RestartSec=5s
LimitNOFILE=1048576
# The core only needs outgoing connections and ports above 1024.
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"""

    def auto_pick(self, settings):
        try:
            r = subprocess.run([self.binary(), "api", "bi", "-s",
                                f"127.0.0.1:{settings.proxy.api_port}", "-t", "3", "auto"],
                               capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        m = re.search(r"Selects:\s*\n\s*\d+\s+c-(\S+)", r.stdout)
        return m.group(1) if m else None

    def test_config(self, connections, ports):
        return {
            "log": {"loglevel": "none"},
            "inbounds": [{"tag": "t-" + n, "listen": "127.0.0.1", "port": p, "protocol": "http"}
                         for n, p in ports.items()],
            "outbounds": tagged(connections) + [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "inboundTag": ["t-" + n],
                                   "outboundTag": "c-" + n} for n in ports]},
        }

    def release_asset(self, machine, system="linux"):
        if system == "windows":
            machine = machine.lower()          # AMD64, ARM64
        arch = (MAC_ARCH if system == "macos" else ARCH).get(machine)
        return f"Xray-{system}-{arch}.zip" if arch else None

    def unpack(self, data, dest):
        """The binary and the geo files bundled with it, from a release zip or a bare binary."""
        os.makedirs(dest, exist_ok=True)
        if data[:4] == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    names = set(z.namelist())
                    if self.binary_name not in names:
                        raise CoreError("the zip has no xray binary in it")
                    for n in (self.binary_name, "geoip.dat", "geosite.dat"):
                        if n in names:
                            with open(os.path.join(dest, n), "wb") as f:
                                f.write(z.read(n))
            except zipfile.BadZipFile:
                raise CoreError("the release file is not a valid zip") from None
        elif data[:4] in BINARY or (
                data[:2] == WINDOWS_BINARY and self.binary_name.endswith(".exe")):
            with open(os.path.join(dest, self.binary_name), "wb") as f:
                f.write(data)
        else:
            raise CoreError("that is neither an Xray zip nor an Xray binary")
        os.chmod(os.path.join(dest, self.binary_name), 0o755)
