#!/usr/bin/env python3
"""Setup A end to end, inside the client container, against the fake upstream (upstream.py).

Runs as root with proxyctl from /src (read-only). Every check prints PASS or FAIL; the exit
status is the number of failures (capped at 100)."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

UP = "http://198.51.100.10:8080"
ME = "198.51.100.20"
FAILED = []
XRAY = subprocess.run(["/opt/proxyctl-test/xray", "version"], capture_output=True,
                      text=True).stdout.split()[1]    # the image's Xray


def sh(cmd, input=None, timeout=180):
    r = subprocess.run(cmd, shell=True, input=input, capture_output=True, text=True,
                       timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def px(args, rc=0, input=None):
    """Run proxyctl; check its exit status; return its output."""
    code, out = sh(f"proxyctl --no-color {args}", input=input)
    if code != rc:
        check(f"proxyctl {args} -> exit {rc}", False, out)
    return out


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        FAILED.append(name)
        if detail:
            print("     " + detail.strip().replace("\n", "\n     ")[:3000], flush=True)
    return ok


def up(path):
    """Ask the upstream directly (no proxy)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(UP + path, timeout=10) as r:
        return r.read().decode()


def via(port=10808, url=f"{UP}/ip", socks=False):
    # A blocked request gets no answer: curl fails, or Xray closes with an empty reply.
    flag = f"--socks5-hostname 127.0.0.1:{port}" if socks else f"-x http://127.0.0.1:{port}"
    code, out = sh(f"curl -sS -f --max-time 10 {flag} {url}")
    return out.strip() if code == 0 else None


def inbound_count(tag):
    return up("/log").count(f"email: {tag}@test")


def carried_by(fn):
    """Which upstream inbound carried the requests fn makes."""
    tags = ["in-vless", "in-vmess", "in-trojan", "in-ss", "in-sub1", "in-sub2"]
    before = {t: inbound_count(t) for t in tags}
    fn()
    time.sleep(0.5)
    return [t for t in tags if inbound_count(t) > before[t]]


def running():
    return json.loads(px("status --json"))["core"]["running"] is True


def wait_for(fn, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(1)
    return fn()


def main():
    os.makedirs("/etc/proxyctl", exist_ok=True)
    with open("/etc/proxyctl/config.toml", "w") as f:
        f.write(f"""[core]
probe_url = "{UP}/generate_204"
probe_interval = "10s"
speed_url = "{UP}/speed"
releases = "{UP}/repos/XTLS/Xray-core/releases"
""")
    os.chmod("/etc/proxyctl/config.toml", 0o600)

    print("== install")
    check("version", "proxyctl" in px("version"))
    out = px("core install")
    check("core install from the release server", f"none -> {XRAY}" in out, out)
    check("bundled geo files taken", "bundled" in px("geo list"))
    check("core user exists", sh("id -u _proxyctl")[0] == 0)
    code, out = sh("systemd-analyze verify /etc/systemd/system/proxyctl-core.service")
    print(f"note: systemd-analyze verify exit {code}: {out.strip()[:300]}")

    print("== connections")
    links = up("/links.txt")
    out = px("add -", input=links)
    check("five links added", "added: up-vless, up-vmess, up-trojan, up-ss, dead" in out, out)
    check("core runs after the first add", running())
    check("HTTP through the proxy", via() == "198.51.100.10", str(via()))
    check("SOCKS through the proxy", via(socks=True) == "198.51.100.10")
    code, direct = sh(f"curl -sS --noproxy '*' --max-time 5 {UP}/ip")
    check("direct requests still show the client", direct.strip() == ME, direct)
    code, out = sh("ss -Hltn")
    check("listens on 127.0.0.1 only", "127.0.0.1:10808" in out and "0.0.0.0:10808" not in out
          and "*:10808" not in out, out)
    code, out = sh("ps -o user= -C xray")
    check("core runs as _proxyctl", out.split() and set(out.split()) == {"_proxyctl"}, out)
    code, out = sh("stat -c '%a %U %G' /var/lib/proxyctl/core/config.json "
                   "/var/lib/proxyctl/state.json")
    check("file modes", out.split("\n")[:2] == ["640 root _proxyctl", "600 root root"], out)
    listing = px("list")
    check("list shows no address or key", not any(
        x in listing for x in ("198.51.100.10", "up.test", "11111111", "example-trojan")), listing)
    rows = json.loads(px("list --json"))
    check("list --json", [r["name"] for r in rows][:2] == ["up-vless", "up-vmess"])

    print("== auto")
    pick = wait_for(lambda: (re.search(r"active: auto -> (\S+)", px("status")) or [None, None])[1],
                    60)
    check("auto picked a working connection", pick in ("up-vless", "up-vmess", "up-trojan",
                                                       "up-ss"), str(pick))

    print("== use, routes, pins")
    px("use up-vmess")
    check("use up-vmess carries traffic", carried_by(lambda: via()) == ["in-vmess"])
    px("route add 198.51.100.10/32 --via up-trojan")
    check("CIDR route", carried_by(lambda: via()) == ["in-trojan"])
    px("route add full:route.test --via up-ss --at 1")
    check("domain route (sniffed)", carried_by(lambda: via(url="http://route.test:8080/ip"))
          == ["in-ss"])
    px("route add 198.51.100.10/32 --via direct --at 1")
    check("direct route from the client", carried_by(lambda: via()) == []
          and via() == ME, str(via()))
    px("route remove 1")
    px("route add keyword:blocked --via block")
    got = via(url="http://blocked.test:8080/ip")
    check("block route", not got, str(got) + "\n" + px("route list"))
    px("pin add 10810 up-vless")
    check("pinned port", carried_by(lambda: via(port=10810)) == ["in-vless"])
    px("pin add 10808 up-vless", rc=1)
    px("remove up-ss")
    got = via(url="http://route.test:8080/ip")
    check("route of a removed connection blocks", not got, str(got) + "\n" + px("route list"))
    check("status says so", "gone, so blocked" in px("status"))
    px("route remove 1")
    px("conn rename up-vless first")
    check("rename keeps the pin", carried_by(lambda: via(port=10810)) == ["in-vless"])

    print("== auto routes, everything else direct")
    px("route add full:stream.test --via auto --at 1")
    px("route add 'regexp:.*' 0.0.0.0/0 ::/0 --via direct --at 2")
    pick = wait_for(lambda: json.loads(px("status --json"))["auto_routes_use"], 60)
    check("the balancer runs while a connection is chosen", pick in (
        "first", "up-vmess", "up-trojan") and "auto routes: " + pick in px("status"), str(pick))
    tag = {"first": "in-vless"}.get(pick, "in-" + str(pick)[3:])
    check("the auto route uses its pick", carried_by(
        lambda: via(url="http://stream.test:8080/ip")) == [tag], str(pick))
    check("the rest goes direct", via() == ME and via(url="http://route.test:8080/ip") == ME)
    results = json.loads(sh("proxyctl doctor --json")[1].split("\nproxyctl:")[0])
    texts = {r["part"]: (r["status"], r["text"]) for r in results}
    check("doctor: direct as the route says", all(
        texts[p][0] == "ok" and "direct, as route 2 says" in texts[p][1]
        for p in ("http", "socks")), str(texts))
    check("doctor: a connection answers", texts["connection"][0] == "ok", str(texts))
    px("route remove 1 2")

    print("== a core that does not start is rolled back")
    blocker = subprocess.Popen(["python3", "-m", "http.server", "10809", "--bind", "127.0.0.1"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    out = px("use auto", rc=1)
    check("failed start reported", "old one is back" in out and "runs again" in out, out)
    check("old config still carries traffic", carried_by(lambda: via()) == ["in-trojan"])
    st = json.loads(px("status --json"))
    check("state not changed", st["active"] == "up-vmess", str(st))
    blocker.terminate()
    blocker.wait()
    time.sleep(1)
    px("use auto")
    px("apply")

    print("== test")
    out = px("test")
    check("latency test", "3 of 4 work" in out and "FAIL" in out, out)
    out = px("test --speed 2 --timeout 10")
    check("speed test", "MB/s" in out, out)
    t = json.loads(px("list --json"))[0]["test"]
    check("results kept", t and t.get("ok") and t.get("mbs"), str(t))

    print("== subscriptions")
    out = px(f"sub add {UP}/sub/main --name main")
    check("sub add", "subscription main: 2 connections" in out, out)
    check("sub URL never printed", "/sub/main" not in out + px("sub list") + px("list"))
    px("pin add 10811 sub-b")
    up("/control/sub?v=1")
    out = px("sub update main")
    check("sub update drops gone ones and their pins", "unpinned port 10811" in out
          and "subscription main: 1 connections" in out, out)
    out = px(f"sub add {UP}/sub/empty --name empty", rc=1)
    check("a subscription that answers nothing is not added", "no share links" in out, out)
    px(f"sub add {UP}/sub/json --name js")
    check("json subscription", "json-a" in px("list"))
    px("sub remove js")
    up("/control/sub?v=0")
    out = px("sub update main", rc=1)
    check("empty answer keeps the old connections", "kept the 1" in out, out)
    up("/control/sub?v=2")

    print("== geo")
    seen = len(json.loads(up("/seen")))
    out = px(f"geo add default --geosite {UP}/geo/current/geosite.dat "
             f"--geoip {UP}/geo/current/geoip.dat")
    check("geo add default", "geo default geosite" in out, out)
    fetched = json.loads(up("/seen"))[seen:]
    check("downloads went through the proxy", fetched and all(c == "198.51.100.10"
                                                             for c, _ in fetched), str(fetched))
    check("geo update: nothing new", "up to date" in px("geo update"))
    up("/control/geo?v=v2")
    out = px("geo update")
    check("geo update installs v2", "geo default geosite" in out, out)
    check("geo search", "geosite:streaming" in px("geo search stream"))
    px(f"geo add extra --geosite {UP}/geo/extra/geosite.dat")
    px("route add geosite:extra:streaming --via first")
    check("route with an added geo source", carried_by(
        lambda: via(url="http://stream.test:8080/ip")) == ["in-vless"])
    out = px(f"geo add bad --geosite {UP}/geo/bad/geosite.dat", rc=1)
    check("bad geo checksum refused", "checksum mismatch" in out, out)
    px("geo remove extra", rc=1)
    check("core still running", running())

    print("== core updates")
    up("/control/release?v=new")
    out = px("core update")
    check("core update", f"{XRAY} -> 99.0.0" in out, out)
    check("traffic after update", via() == "198.51.100.10")
    out = px("core rollback")
    check("core rollback", f"99.0.0 -> {XRAY}" in out, out)
    check("traffic after rollback", via() == "198.51.100.10")
    up("/control/release?v=broken")
    out = px("core update", rc=1)
    check("core that fails to start is rolled back", "old files are back" in out
          and "runs again" in out, out)
    check("still on the old core", "(current)" in px("core list")
          and f"{XRAY} (current)" in px("core list"))
    up("/control/release?v=badsum")
    out = px("core update", rc=1)
    check("bad core checksum refused", "checksum mismatch" in out, out)
    up("/control/release?v=good")
    out = px("update")
    check("update all", "is the latest" in out, out)

    print("== automatic updates")
    px("update auto on")
    check("the timer is set up", sh("systemctl is-enabled --quiet proxyctl-update.timer")[0] == 0
          and "daily (geo, subs)" in px("update auto"))
    code, out = sh("systemd-analyze verify /etc/systemd/system/proxyctl-update.timer "
                   "/etc/systemd/system/proxyctl-update.service")
    # this image has no man pages, which verify complains about too
    wrong = [ln for ln in out.splitlines() if "proxyctl-update" in ln and "Command 'man " not in ln]
    check("systemd reads both units", not wrong, out)
    up("/control/geo?v=v1")
    up("/control/release?v=new")
    out = px("update --scheduled")
    check("a scheduled run: geo and subscriptions, not the core", "geo default geosite" in out
          and "subscription main" in out and f"{XRAY} (current)" in px("core list"), out)
    up("/control/release?v=good")
    sh("systemctl stop proxyctl-core")
    check("it does not start a stopped core", "not running" in px("update --scheduled")
          and not running())
    px("apply")
    px("update auto off")
    check("the switch", sh("systemctl is-enabled --quiet proxyctl-update.timer")[0] != 0
          and "off" in px("update --scheduled"))
    check("traffic at the end", via() == "198.51.100.10")

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
