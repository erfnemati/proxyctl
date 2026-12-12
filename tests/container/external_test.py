#!/usr/bin/env python3
"""Setup C end to end, inside the client container, last in the run: v2rayN stays in charge
(`mode = "external"`), stood in for by Xray started from a desktop entry the way v2rayN would
be. `guard wrap` makes it start under the allowed group; guard in "all" mode then lets that
group out and nothing else. Every check prints PASS or FAIL; the exit status is the number of
failures."""
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_test import FAILED, UP, check, px, sh, via  # noqa: E402

CONFIG = "/etc/proxyctl/config.toml"
HOME = "/home/desk"
V2_CONFIG = f"{HOME}/.local/share/v2rayN/binConfigs/config.json"
GROUP = "proxyctl-out"


def direct(user, sg=False):
    """True if `user` (under the group with sg) reaches the upstream without the proxy."""
    curl = f"curl -sS -f --noproxy '*' --max-time 5 -o /dev/null {UP}/ip"
    if sg:
        return sh(f'runuser -u {user} -- sg {GROUP} -c "{curl}"')[0] == 0
    return sh(f"runuser -u {user} -- {curl}")[0] == 0


def main():
    with open(CONFIG) as f:
        base = f.read().split("\n[guard]")[0]
    sh("systemctl stop proxyctl-core")
    with open(CONFIG, "w") as f:
        f.write('mode = "external"\n' + base + f"""
[guard]
kill_switch = "all"
allow_groups = ["{GROUP}"]
external_configs = ["{V2_CONFIG}"]
trial_seconds = 60

[dns]
doh = [{{ ip = "198.51.100.10", name = "doh.test" }}]
""")
    out = px("status")
    check("status: external mode", "mode: external" in out, out)

    print("== the stand-in v2rayN")
    sh("id desk || useradd -m -s /bin/sh desk")
    os.makedirs("/opt/v2rayN", exist_ok=True)
    with open("/opt/v2rayN/v2rayN", "w") as f:
        f.write(f"#!/bin/sh\nexec /opt/proxyctl-test/xray run -c {V2_CONFIG}\n")
    os.chmod("/opt/v2rayN/v2rayN", 0o755)
    os.makedirs("/usr/share/applications", exist_ok=True)
    with open("/usr/share/applications/v2rayN.desktop", "w") as f:
        f.write("[Desktop Entry]\nName=v2rayN\nExec=/opt/v2rayN/v2rayN %U\n"
                "Icon=/opt/v2rayN/v2rayN.png\nType=Application\n")
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808,
                         "protocol": "mixed", "settings": {"udp": False}}],
           "outbounds": [{"tag": "proxy", "protocol": "trojan", "settings": {"servers": [
               {"address": "up.test", "port": 10003, "password": "example-trojan"}]},
               "streamSettings": {"network": "raw", "security": "none"}},
               {"tag": "direct", "protocol": "freedom"}]}
    sh(f"runuser -u desk -- mkdir -p {os.path.dirname(V2_CONFIG)}")
    sh(f"runuser -u desk -- tee {V2_CONFIG} >/dev/null", input=json.dumps(cfg))

    print("== guard wrap")
    out = px("guard wrap v2rayn --user desk")
    check("wrap reports", "sg proxyctl-out -c /opt/v2rayN/v2rayN" in out, out)
    auto = f"{HOME}/.config/autostart/proxyctl-v2rayn.desktop"
    menu = f"{HOME}/.local/share/applications/v2rayN.desktop"
    code, owners = sh(f"stat -c %U {auto} {menu}")
    check("entries written as the user", owners.split() == ["desk", "desk"], owners)
    with open(auto) as f:
        text = f.read()
    check("autostart starts it under the group",
          'Exec=sg proxyctl-out -c "/opt/v2rayN/v2rayN"' in text, text)
    check("desk is in the group", GROUP in sh("id -nG desk")[1].split())
    exec_line = [ln for ln in text.splitlines() if ln.startswith("Exec=")][0][5:]
    # Start it the way the desktop would: the Exec line, as the user (sg wants the quotes gone).
    argv = ["sg", GROUP, "-c", exec_line.split('"')[1]]
    v2 = subprocess.Popen(["runuser", "-u", "desk", "--", *argv], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True)
    time.sleep(2)
    code, out = sh("ps -o group= -C xray")
    check("the stand-in runs under the group", GROUP in out.split(), out)
    check("through it works", via() == "198.51.100.10")

    print("== guard, all mode")
    out = px("guard try 60")
    check("try", "trial" in out and "ok    direct connections to the internet are blocked"
          in out and "ok    the proxy works" in out, out)
    with open("/var/lib/proxyctl/guard/dnsmasq.conf") as f:
        conf = f.read()
    check("the external config's server name goes to the network's DNS",
          "server=/up.test/127.0.0.11" in conf, conf)
    check("nobody is rejected", not direct("nobody"))
    check("desk without the group is rejected", not direct("desk"))
    check("desk under the group passes", direct("desk", sg=True))
    check("through v2rayN works", via() == "198.51.100.10")
    code, out = sh("getent hosts api.ai.test")
    check("DoH through v2rayN", code == 0 and "198.51.100.10" in out, out)
    px("guard keep")
    out = px("guard off")
    check("off", "guard is off" in out and sh("nft list table inet proxyctl")[0] != 0, out)
    px("guard disable")

    print("== guard unwrap")
    out = px("guard unwrap")
    check("unwrap", not os.path.exists(auto) and not os.path.exists(menu)
          and GROUP not in sh("id -nG desk")[1].split(), out)
    os.killpg(v2.pid, 15)

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
