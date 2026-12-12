"""systemd units guard installs. Pure: text only.

- proxyctl-guard.service   at boot, before the network: puts the kept rules back (or nothing)
- proxyctl-dns.service     dnsmasq on 127.0.0.1:53, as its own user with the capabilities for
                           port 53 and for filling the kill sets
- proxyctl-doh.service     dnscrypt-proxy on 127.0.0.1:5300: DoH through the proxy
- proxyctl-guard-refresh.service and .path   a refresh when a watched file changes
The trial's revert timer is a transient unit (systemd-run), so it needs no file.
"""
BOOT = "proxyctl-guard.service"
DNS = "proxyctl-dns.service"
DOH = "proxyctl-doh.service"
REFRESH = "proxyctl-guard-refresh.service"
REFRESH_PATH = "proxyctl-guard-refresh.path"
REVERT = "proxyctl-guard-revert"

SANDBOX = """NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
"""


def boot(cmd):
    return f"""[Unit]
Description=proxyctl guard: the kept kill switch and DNS rules at boot
Documentation=man:proxyctl(8)
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={cmd} guard boot

[Install]
WantedBy=multi-user.target
"""


def dns(conf, user):
    return f"""[Unit]
Description=proxyctl guard DNS: dnsmasq on 127.0.0.1:53 (split DNS; fills the kill sets)
Documentation=man:proxyctl(8)
After=network.target {DOH}
Wants={DOH}
Before=nss-lookup.target
Wants=nss-lookup.target

# Started and stopped by proxyctl guard, never enabled on its own.
[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file={conf}
ExecReload=/bin/kill -HUP $MAINPID
User={user}
Restart=always
RestartSec=2s
# Port 53, and writing the addresses it hands out into guard's nftables sets.
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
{SANDBOX}RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
"""


def doh(conf, user):
    return f"""[Unit]
Description=proxyctl guard DoH: dnscrypt-proxy on 127.0.0.1:5300 (DNS over HTTPS through the proxy)
Documentation=man:proxyctl(8)
After=network.target

# Started and stopped by proxyctl guard, never enabled on its own. Only its dnsmasq asks it.
[Service]
ExecStart=/usr/sbin/dnscrypt-proxy -config {conf}
User={user}
Restart=always
RestartSec=2s
CacheDirectory=proxyctl-doh
CapabilityBoundingSet=
{SANDBOX}RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
"""


def refresh(cmd):
    return f"""[Unit]
Description=proxyctl guard: rebuild the DNS rules after a watched file changed
Documentation=man:proxyctl(8)

[Service]
Type=oneshot
ExecStart={cmd} guard refresh
"""


def refresh_path(files):
    lines = "".join(f"PathChanged={f}\n" for f in files)
    return f"""[Unit]
Description=proxyctl guard: watch the proxy configs and geo files

[Path]
{lines}
[Install]
WantedBy=multi-user.target
"""
