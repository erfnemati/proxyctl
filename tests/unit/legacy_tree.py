"""A synthetic install of the earlier private scripts under a root, for the migrate tests.

Everything is made up (documentation addresses, example.com names, patterned keys). The Xray
config is one the earlier script really wrote for these inputs (tests/fixtures/xray/legacy-*),
so the comparison in `migrate plan` is checked against the old renderer, not against itself.
The guard is the stand-in in tests/fixtures/legacy/. Tool files carry neutral names
("old-proxy"): migrate finds them by what they contain.
"""
import json
import os
import shutil

from proxyctl import geo, links
from proxyctl.cores import xray

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(os.path.dirname(HERE), "fixtures")
LEGACY = os.path.join(FIXTURES, "legacy")

FAKE_XRAY = """#!/bin/sh
case "$1" in
  version) echo "Xray 1.8.24 (fake)";;
  run) exit 0;;
esac
"""

GUARD_CONF = """# synthetic guard settings for tests
PROXY=127.0.0.1:{port}
KILL_SWITCH={kill_switch}
ALLOW_USERS="{allow_users}"
ALLOW_GROUPS=""
INTERNAL_DNS="corp.example=192.0.2.53@Office-VPN"
DIRECT_DOMAINS="ir lan home.arpa"
DIRECT_GEOSITE="{direct_geosite}"
IRAN_DNS={iran_dns}
REMOTE_DNS="{remote_dns}"
PROXY_CONFIGS="/usr/local/etc/xray/config.json"
DIRECT_ALLOW="{direct_allow}"
BLOCK_FORWARD=yes
"""

UNITS = {
    "xray.service": """[Unit]
Description=Xray (old setup, test stand-in)
After=network-online.target

[Service]
User={user}
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=/usr/local/bin/xray run -c /usr/local/etc/xray/config.json
Restart=always

[Install]
WantedBy=multi-user.target
""",
    "netguard.service": """[Unit]
Description=guard at boot (old setup, test stand-in)

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/netguard boot

[Install]
WantedBy=multi-user.target
""",
    "netguard-dns.service": """[Unit]
Description=guard DNS (old setup, test stand-in)

[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/var/lib/netguard/dnsmasq.conf
User=dnsmasq
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
""",
    "netguard-doh.service": """[Unit]
Description=guard DoH (old setup, test stand-in)

[Service]
ExecStart=/usr/sbin/dnscrypt-proxy -config /var/lib/netguard/dnscrypt-proxy.toml
User=_dnscrypt-proxy
""",
}

DUMMY = "#!/bin/sh\necho 'the old {name} (test stand-in)'\n"


def _put(root, rel, text, mode=0o644, binary=False):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if binary else "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def proxy_state_from_golden(scenario="auto", n=13, sources=None):
    """proxy.json for the links in links.txt whose rendered config is legacy-<scenario>.json:
    the outbounds come from that file. `sources` maps a connection's position to its old
    `source` ("link", "import", "sub:NAME", "v2rayn:GROUP"); import and v2rayn rows get no
    link, as the old script stored them."""
    from tests.unit.test_xray import scenario_state
    with open(os.path.join(FIXTURES, "xray", "scenarios.json")) as f:
        spec = json.load(f)[scenario]
    with open(os.path.join(FIXTURES, "xray", f"legacy-{scenario}.json")) as f:
        cfg = json.load(f)
    by_tag = {o["tag"]: o for o in cfg["outbounds"]}
    s = scenario_state(spec)
    with open(os.path.join(FIXTURES, "links.txt")) as f:
        all_links = f.read().split()
    conns, subs = [], {}
    for i, c in enumerate(s.connections):
        source = (sources or {}).get(i, "link")
        ob = dict(by_tag[f"c-{c.name}"])
        ob["tag"] = "proxy"
        row = {"name": c.name, "remark": c.remark, "source": source, "outbounds": [ob]}
        if source in ("link",) or source.startswith("sub:"):
            row["link"] = all_links[i]
        if source.startswith("sub:"):
            subs[source[4:]] = f"https://sub.example.com/{source[4:]}?token=xxxx"
        if i == 0:
            row["test"] = {"at": "2026-11-01T10:00:00", "ok": True, "ms": 120, "mbs": None}
        conns.append(row)
    return {"active": spec["active"], "subscriptions": subs, "connections": conns,
            "routes": spec["routes"], "pins": spec["pins"]}


def proxy_state_from_links(link_list, active="auto"):
    """proxy.json for links (as the old script stored `add LINK`)."""
    conns = []
    for link in link_list:
        remark, e = links.parse(link)
        ob = xray.outbound(e)
        ob["tag"] = "proxy"
        conns.append({"name": remark, "remark": remark, "source": "link", "link": link,
                      "outbounds": [ob]})
    return {"active": active, "subscriptions": {}, "connections": conns, "routes": [],
            "pins": {}}


def build(root, proxy_state=None, config=None, port=10808, guard=True, guard_vars=None,
          xray_binary=None, core_user="xray", tools=True, applied=False, mode="off",
          network_dns="192.0.2.1",
          no_proxy="localhost,127.0.0.1,::1,.local,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"):
    """Write the old setup under root. Returns the paths written (relative)."""
    if proxy_state is not None:
        _put(root, "usr/local/etc/xray/proxy.json", json.dumps(proxy_state, indent=2), 0o600)
        _put(root, "usr/local/etc/xray/proxy.env",
             f"PROXY_PORT={port}\nAPI_PORT={port + 1}\nNO_PROXY_LIST='{no_proxy}'\n", 0o644)
        if config is not None:
            _put(root, "usr/local/etc/xray/config.json", json.dumps(config, indent=2), 0o640)
        if xray_binary:
            os.makedirs(os.path.join(root, "usr/local/bin"), exist_ok=True)
            shutil.copy2(xray_binary, os.path.join(root, "usr/local/bin/xray"))
        else:
            _put(root, "usr/local/bin/xray", FAKE_XRAY, 0o755)
        _put(root, "usr/local/share/xray/geosite.dat", geo.build_geosite({
            "private": [("full", "localhost")], "ir": [("domain", "example.ir"),
                                                       ("full", "www.example.ir")],
            "openai": [("domain", "openai.example")], "category-ads": [("domain", "ads.example")],
            "de": [("domain", "example.de")]}), binary=True)
        _put(root, "usr/local/share/xray/geoip.dat", geo.build_geoip({
            "private": ["10.0.0.0/8"], "ir": ["192.0.2.0/25"], "de": ["198.51.100.0/25"]}),
            binary=True)
        _put(root, "usr/local/share/xray/geo-version", "202611010000\n")
        _put(root, "usr/local/sbin/proxyctl", DUMMY.format(name="proxyctl"), 0o755)
        _put(root, "etc/systemd/system/xray.service", UNITS["xray.service"].format(user=core_user))
    _put(root, "usr/local/sbin/use-proxy", DUMMY.format(name="use-proxy"), 0o755)
    _put(root, "usr/local/bin/check-proxy", DUMMY.format(name="check-proxy"), 0o755)
    if guard:
        v = {"port": port, "kill_switch": "domains", "allow_users": core_user, "iran_dns": "auto",
             "direct_geosite": "ir", "direct_allow": "",
             "remote_dns": "1.1.1.1=cloudflare-dns.com 8.8.8.8=dns.google"}
        v.update(guard_vars or {})
        _put(root, "etc/netguard/netguard.conf", GUARD_CONF.format(**v))
        with open(os.path.join(LEGACY, "netguard")) as f:
            _put(root, "usr/local/sbin/netguard", f.read(), 0o755)
        with open(os.path.join(LEGACY, "netguard_standin.py")) as f:
            _put(root, "usr/local/lib/netguard-standin.py", f.read(), 0o644)
        for name in ("netguard.service", "netguard-dns.service", "netguard-doh.service"):
            _put(root, f"etc/systemd/system/{name}", UNITS[name])
        _put(root, "var/lib/netguard/resolv.conf.orig",
             f"search example.lan\nnameserver {network_dns}\n")
        _put(root, "var/lib/netguard/mode", mode + "\n")
        _put(root, "etc/NetworkManager/conf.d/90-netguard.conf", "[main]\nrc-manager=unmanaged\n")
        if applied:
            _put(root, "run/netguard/applied", "")
    if tools:
        url = f"http://127.0.0.1:{port}"
        _put(root, "etc/apt/apt.conf.d/95old-proxy",
             f'// old proxy: apt goes through the local proxy\nAcquire::http::Proxy "{url}";\n'
             f'Acquire::https::Proxy "{url}";\n')
        _put(root, "etc/profile.d/old-proxy.sh",
             "# old proxy\n" + "".join(f"export {v}='{url}'\n" for v in
                                         ("http_proxy", "https_proxy", "HTTP_PROXY",
                                          "HTTPS_PROXY"))
             + f"export no_proxy='{no_proxy}'\nexport NO_PROXY='{no_proxy}'\n")
        _put(root, "etc/sudoers.d/old-proxy", '# old proxy\nDefaults env_keep += "http_proxy '
             'https_proxy no_proxy HTTP_PROXY HTTPS_PROXY NO_PROXY"\n', 0o440)
        env = os.path.join(root, "etc/environment")
        before = ""
        if os.path.exists(env):
            with open(env) as f:
                before = f.read()
        _put(root, "etc/environment", before + "# BEGIN old proxy\n"
             + "".join(f"{v}={url}\n" for v in ("http_proxy", "https_proxy", "HTTP_PROXY",
                                                 "HTTPS_PROXY"))
             + f"no_proxy={no_proxy}\nNO_PROXY={no_proxy}\n# END old proxy\n")
        _put(root, "etc/ssh/ssh_config.d/old-proxy.conf",
             "# old proxy\nHost github.com gitlab.com\n"
             f"  ProxyCommand /bin/nc.openbsd -X 5 -x 127.0.0.1:{port} %h %p\n")
        _put(root, "etc/systemd/system/docker.service.d/old-proxy.conf",
             "# old proxy\n[Service]\n"
             f'Environment="HTTP_PROXY={url}" "HTTPS_PROXY={url}" "NO_PROXY={no_proxy}"\n')
