#!/usr/bin/env python3
"""init, config and presets inside the client container, after client_test.py (it needs the core
and its connections): the real Xray takes a preset's routes and DNS rules, guard takes its kill
list, and the generated man pages and names file work. Config and state are put back at the end.
Every check prints PASS or FAIL; the exit status is the number of failures."""
import glob
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, "/src/src")
from client_test import FAILED, ME, check, px, sh, up, via  # noqa: E402

from proxyctl import geo, presets  # noqa: E402

CONFIG = "/etc/proxyctl/config.toml"
STATE = "/var/lib/proxyctl/state.json"
ROUTED = "http://route.test:8080/ip"
PROXIED = "198.51.100.10"


def main():
    for path in (CONFIG, STATE):
        shutil.copy2(path, path + ".init-test")
    with open("/usr/local/share/ca-certificates/proxyctl-test.crt", "w") as f:
        f.write(up("/ca.pem"))
    sh("update-ca-certificates")
    with open("/tmp/geosite.dat", "wb") as f:
        f.write(geo.build_geosite({"ir": [("full", "route.test")]}))
    with open("/tmp/geoip.dat", "wb") as f:
        f.write(geo.build_geoip({"ir": ["203.0.113.0/24"]}))
    original = open(CONFIG).read()

    print("== init")
    os.unlink(CONFIG)
    out = px("init --preset ai-services")
    check("init writes config.toml", f"wrote {CONFIG}" in out
          and "applied preset ai-services" in out, out)
    check("config.toml is closed", sh(f"stat -c %a {CONFIG}")[1].strip() == "600")
    check("config check", "is fine" in px("config check"))
    check("config show", json.loads(px("config show --json"))["mode"] == "managed")
    check("init keeps a config that is there", f"keeping {CONFIG}" in px("init"))
    with open(CONFIG, "w") as f:
        f.write(original)

    print("== preset iran on the real core")
    check("before: the test host goes through the proxy", via(url=ROUTED) == PROXIED)
    out = px("preset apply iran --geosite /tmp/geosite.dat --geoip /tmp/geoip.dat")
    check("apply", "applied preset iran" in out and "route added" in out, out)
    check("after: it goes direct", via(url=ROUTED) == ME, str(via(url=ROUTED)))
    check("other hosts still go through the proxy", via() == PROXIED)
    out = px("preset apply iran --geosite /tmp/geosite.dat --geoip /tmp/geoip.dat")
    check("apply again adds nothing", "there already" in out, out)
    out = px("dns which shop.example.ir")
    check("its DNS rule", "network" in out, out)

    print("== names for completion")
    code, out = sh("runuser -u nobody -- cat /run/proxyctl/names")
    check("anyone can read the connection names", code == 0 and out.strip(), out)

    print("== guard takes the preset's kill list and lists")
    out = px("guard try 60")
    check("guard on", "goes back by itself" in out, out)
    code, out = sh("nft list set inet proxyctl killnet4")
    ranges = [k for k in presets.load("ai-services").kill if k.endswith(("/22", "/23"))]
    check("the address ranges are in the kill set",
          len(ranges) == 2 and all(r in out for r in ranges), out)
    px("guard off")

    print("== man pages")
    pages = sorted(glob.glob("/src/docs/man/*.8"))
    code, out = sh("groff -man -Tutf8 -ww -z " + " ".join(pages))
    check(f"{len(pages)} man pages format without warnings", code == 0 and not out.strip(), out)

    for path in (CONFIG, STATE):
        os.replace(path + ".init-test", path)
    px("apply")
    check("put back", via(url=ROUTED) == PROXIED)
    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
