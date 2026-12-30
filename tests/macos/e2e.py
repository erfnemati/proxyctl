#!/usr/bin/env python3
"""proxyctl on a real macOS, end to end: install, launchd, a real Xray against the fake upstream
of the container tests, the system proxy, guard with real pf rules, updates, uninstall.

It changes the machine it runs on (users, launchd, /etc/hosts, network settings), so it is for a
throwaway one: the GitHub runner of .github/workflows/macos.yml. Runs as root, from the
repository:

    sudo CI=true python3 tests/macos/e2e.py XRAY_ZIP

E2E_PYTHON=/path/to/python3 installs with that Python instead of the one the script finds.
XRAY_ZIP is Xray's release for this Mac; the upstream uses its binary and serves it as the
release that proxyctl installs. The upstream runs on this machine too, on an address from a
documentation range added to lo0. Its Xray may reach the internet, so `doctor` can use the real
test sites. Every check prints PASS or FAIL; the exit status is the number of failures."""
import json
import os
import plistlib
import pwd
import re
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HOST = "198.51.100.10"
UP = f"http://{HOST}:8080"
NAMES = "up.test route.test blocked.test stream.test"
PREFS = "/Library/Preferences/SystemConfiguration/preferences.plist"
CONFIG = "/etc/proxyctl/config.toml"
CORE_LOG = "/var/log/proxyctl/core.log"
UNINSTALL = "/usr/local/lib/proxyctl/uninstall.sh"
USER = os.environ.get("SUDO_USER") or "root"
FAILED = []


def sh(cmd, input=None, timeout=180):
    r = subprocess.run(cmd, shell=True, input=input, capture_output=True, text=True,
                       timeout=timeout)
    return r.returncode, r.stdout + r.stderr


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        FAILED.append(name)
        if detail:
            print("     " + str(detail).strip().replace("\n", "\n     ")[:3000], flush=True)
    return ok


def px(args, rc=0, input=None):
    code, out = sh(f"/usr/local/bin/proxyctl --no-color {args}", input=input)
    if code != rc:
        check(f"proxyctl {args} -> exit {rc}", False, out)
    return out


def up(path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(UP + path, timeout=10) as r:
        return r.read().decode()


def via(port=10808, url=f"{UP}/ip", socks=False):
    flag = f"--socks5-hostname 127.0.0.1:{port}" if socks else f"-x http://127.0.0.1:{port}"
    code, out = sh(f"curl -sS -f --max-time 10 {flag} {url}")
    return out.strip() if code == 0 else None


def carried_by(fn):
    """Which upstream inbound carried the requests fn makes."""
    tags = ["in-vless", "in-vmess", "in-trojan", "in-ss", "in-sub1", "in-sub2"]

    def counts():
        log = up("/log")
        return {t: log.count(f"email: {t}@test") for t in tags}
    before = counts()
    fn()
    time.sleep(0.5)
    after = counts()
    return [t for t in tags if after[t] > before[t]]


def wait_for(fn, seconds):
    end = time.time() + seconds
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(1)
    return fn()


def running():
    return json.loads(px("status --json"))["core"]["running"] is True


def loaded(job):
    return sh(f"launchctl print system/{job}")[0] == 0


def pid(job="core"):
    m = re.search(r"^\s*pid = (\d+)", sh(f"launchctl print system/proxyctl.{job}")[1], re.M)
    return int(m.group(1)) if m else None


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def networks():
    """Every network service with all its settings, as macOS stores them."""
    return plistlib.loads(read(PREFS))["NetworkServices"]


TOUCHED = ["/etc/zshenv", "/etc/profile", "/etc/gitconfig", "/opt/homebrew/etc/gitconfig",
           "/usr/local/etc/gitconfig", "/etc/sudoers.d/proxyctl",
           "/etc/ssh/ssh_config.d/proxyctl.conf"]


def touched():
    return {p: (read(p), os.stat(p).st_mode if os.path.exists(p) else None) for p in TOUCHED}


def same(name, got, want):
    diff = [k for k in set(got) | set(want) if got.get(k) != want.get(k)]
    return check(name, not diff, f"different: {diff}\n" + "\n".join(
        f"{k}: {want.get(k)!r}\n -> {got.get(k)!r}" for k in diff))


def start_upstream(archive):
    os.makedirs("/opt/proxyctl-test", exist_ok=True)
    with zipfile.ZipFile(archive) as z, open("/opt/proxyctl-test/xray", "wb") as f:
        f.write(z.read("xray"))
    os.chmod("/opt/proxyctl-test/xray", 0o755)
    sh(f"ifconfig lo0 alias {HOST} netmask 255.255.255.255")
    with open("/etc/hosts", "a") as f:
        f.write(f"\n{HOST} {NAMES}\n")
    sh("dscacheutil -flushcache; killall -HUP mDNSResponder")
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    server = subprocess.Popen([sys.executable, os.path.join(ROOT, "tests/container/upstream.py")],
                              env=env, stdout=subprocess.PIPE, text=True)
    assert "ready" in server.stdout.readline()
    return server


def install(expect=0, **env):
    if os.environ.get("E2E_PYTHON"):
        env.setdefault("PYTHON", os.environ["E2E_PYTHON"])
    words = " ".join(f"{k}={v}" for k, v in env.items())
    code, out = sh(f"env {words} {ROOT}/install-macos.sh")
    check(f"install script {words}".strip() + f" -> exit {expect}", code == expect, out)
    return out


def test_install():
    print("== install", flush=True)
    out = install(1, PYTHON="/usr/bin/python3")
    check("Apple's Python is refused", "not Python 3.11" in out, out)
    print("     " + install().strip().replace("\n", "\n     "))
    check("version", "proxyctl" in px("version"))
    check("man page", "proxyctl" in sh("man -w proxyctl")[1])
    names = "/usr/local/share/zsh/site-functions/_proxyctl"
    check("zsh completion loads", sh(f"/bin/zsh -n {names}")[0] == 0
          and b"/var/run/proxyctl/names" in read(names))
    out = px("init")
    check("init", "automatic updates: daily (geo, subs)" in out, out)
    check("the update job is loaded", loaded("proxyctl.update"))
    ids = pwd.getpwnam("_proxyctl")
    check("the core's user", 450 <= ids.pw_uid <= 499 and ids.pw_shell == "/usr/bin/false", ids)
    code, out = sh("/usr/local/bin/proxyctl core install", timeout=400)
    if code and "HTTP 403" in out:
        print("note: GitHub's API limit is used up for this runner's address; the core comes from "
              "the test release only")
    else:
        check("core install from GitHub's latest release", code == 0 and "xray: none -> " in out,
              out)


def test_core():
    print("== core and connections", flush=True)
    with open(CONFIG, "w") as f:
        f.write(f"""[core]
probe_url = "{UP}/generate_204"
probe_interval = "10s"
speed_url = "{UP}/speed"
releases = "{UP}/repos/XTLS/Xray-core/releases"

[doctor]
claude_url = "http://up.test:8080/v1/models"
""")
    out = px("core install --force")
    check("core install from the test release", " -> " in out, out)
    px(f"geo add default --geosite {UP}/geo/current/geosite.dat --geoip "
       f"{UP}/geo/current/geoip.dat")
    out = px("add -", input=up("/links.txt"))
    check("five links added", "added: up-vless, up-vmess, up-trojan, up-ss, dead" in out, out)
    check("core runs after the first add", running(), sh("launchctl print "
                                                         "system/proxyctl.core")[1])
    check("HTTP through the proxy", carried_by(lambda: via()) != [], str(via()))
    check("SOCKS through the proxy", carried_by(lambda: via(socks=True)) != [])
    code, out = sh("ps -axo user=,comm= | grep '/var/lib/proxyctl/cores/xray/current/xray'")
    check("core runs as _proxyctl", out.split()[:1] == ["_proxyctl"], out)
    code, out = sh("netstat -anW -p tcp | grep LISTEN | grep 10808")
    check("listens on 127.0.0.1 only", "127.0.0.1.10808" in out and "*.10808" not in out, out)
    code, out = sh(f"stat -f '%Lp %Su %Sg' /var/lib/proxyctl/core/config.json "
                   f"/var/lib/proxyctl/state.json {CORE_LOG}")
    check("file modes", out.split("\n")[:3] == ["640 root _proxyctl", "600 root wheel",
                                                "640 _proxyctl _proxyctl"], out)
    pick = wait_for(lambda: (re.search(r"active: auto -> (\S+)", px("status")) or [None, None])[1],
                    60)
    check("auto picked a working connection", pick in ("up-vless", "up-vmess", "up-trojan",
                                                       "up-ss"), pick)
    old = pid()
    os.kill(old, 9)
    check("launchd brings a killed core back", wait_for(
        lambda: pid() not in (None, old) and via() is not None, 30))


def test_routes():
    print("== use, routes, pins", flush=True)
    px("use up-vmess")
    check("use up-vmess", carried_by(lambda: via()) == ["in-vmess"])
    px("route add full:route.test --via up-ss")
    check("domain route", carried_by(lambda: via(url="http://route.test:8080/ip")) == ["in-ss"])
    px("route add full:blocked.test --via block")
    check("block route", not via(url="http://blocked.test:8080/ip"))
    px("route add full:stream.test --via auto")
    pick = wait_for(lambda: json.loads(px("status --json"))["auto_routes_use"], 60)
    tag = {"up-vless": "in-vless", "up-trojan": "in-trojan"}.get(pick, "in-" + str(pick)[3:])
    check("a route through auto", carried_by(
        lambda: via(url="http://stream.test:8080/ip")) == [tag], pick)
    px("pin add 10810 up-trojan")
    check("pinned port", carried_by(lambda: via(port=10810)) == ["in-trojan"])
    out = px("test --speed 2")
    check("latency and speed test", "4 of 5 work" in out and "MB/s" in out, out)
    px("route remove 1 2 3")
    # The balancer needs its API port, which nothing holds while one connection is chosen.
    blocker = subprocess.Popen([sys.executable, "-m", "http.server", "10809", "--bind",
                                "127.0.0.1"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    time.sleep(2)
    out = px("use auto", rc=1)
    check("a core that does not start is rolled back", "old one is back and the core runs again"
          in out and carried_by(lambda: via()) == ["in-vmess"], out)
    blocker.terminate()
    blocker.wait()
    time.sleep(1)
    px("use auto")
    out = px(f"sub add {UP}/sub/main --name main")
    check("subscription", "subscription main: 2 connections" in out, out)


def test_updates():
    print("== updates", flush=True)
    up("/control/release?v=new")
    out = px("core update")
    check("core update", " -> 99.0.0" in out and via() is not None, out)
    check("core rollback", "99.0.0 -> " in px("core rollback") and via() is not None)
    up("/control/release?v=broken")
    out = px("core update", rc=1)
    check("a broken core is rolled back", "old files are back and the core runs again" in out, out)
    up("/control/release?v=good")
    up("/control/geo?v=v2")
    before = pid()
    sh("launchctl kickstart system/proxyctl.update")
    done = wait_for(lambda: os.path.exists("/var/lib/proxyctl/update-last"), 60)
    log = (read("/var/log/proxyctl/update.log") or b"").decode()
    check("the update job updates geo files and subscriptions", done and "geo default geosite"
          in log and "subscription main" in log, log)
    check("the core was restarted once more and runs", pid() not in (None, before)
          and via() is not None and loaded("proxyctl.update"))
    os.unlink("/var/log/proxyctl/update.log")
    sh("launchctl kickstart system/proxyctl.update")
    time.sleep(3)
    check("the next hourly run finds nothing due", not read("/var/log/proxyctl/update.log"),
          read("/var/log/proxyctl/update.log"))
    px("update auto off")
    check("update auto off unloads the job", not loaded("proxyctl.update")
          and not os.path.exists("/Library/LaunchDaemons/proxyctl.update.plist"))
    px("update auto on")
    check("update auto on loads it", loaded("proxyctl.update"))

    with open(CORE_LOG, "ab") as f:
        f.write(b"x" * 99 + b"\n" + b"0123456789\n" * 1_100_000)
    sh("launchctl kickstart system/proxyctl.logs")
    small = wait_for(lambda: os.path.getsize(CORE_LOG) < 100_000, 20)
    via()
    time.sleep(1)
    log = read(CORE_LOG)
    check("a long log is cut and still written to", small and b"accepted" in log
          and b"\0" not in log and os.path.getsize(CORE_LOG + ".old") == 1_000_000, log[:300])


GUARD_JOBS = ("proxyctl.dns", "proxyctl.guard-refresh", "proxyctl.guard-revert", "proxyctl.guard")
KILL, OTHER = "example.com", "www.python.org"     # only opened and closed, never asked anything


def direct(user, host, port=443):
    """True if this user can open a TCP connection without the proxy."""
    return sh(f"sudo -n -u {user} /usr/bin/nc -z -G 5 -w 5 {host} {port}")[0] == 0


def udp(user, server="8.8.8.8"):
    """True if this user gets an answer from a DNS server."""
    code = ("import socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.settimeout(4)\ns.connect((" + repr(server) + ", 53))\n"
            "s.send(bytes.fromhex('123401000001000000000000076578616d706c6503636f6d0000010001'))\n"
            "s.recv(512)")
    return sh(f"cd / && sudo -n -u {user} /usr/bin/python3 -I -", input=code)[0] == 0


def lan():
    """What nobody reaches on the local network: the router by ping, its DNS server by UDP, TCP."""
    router = re.search(r"gateway: (\S+)", sh("route -n get default")[1]).group(1)
    return {"ping": sh(f"cd /tmp && sudo -n -u nobody ping -c 1 -t 4 {router}")[0] == 0,
            "udp": udp("nobody", router), "tcp": direct("nobody", router, 53)}


def dns_server():
    """Who answers programs that read resolv.conf."""
    m = re.search(r"SERVER: ([\d.a-f:]+)#", sh(f"dig +tries=1 +time=8 {OTHER}")[1])
    return m.group(1) if m else None


def resolves(name):
    return "ip_address" in sh(f"dscacheutil -q host -a name {name}")[1]


def dns_keys():
    keys = re.findall(r"= (\S+/DNS)$", sh("echo list | scutil")[1], re.M)
    return {k: sh("scutil", input=f"show {k}\n")[1] for k in keys}


def net_state():
    """Everything guard changes: pf and the DNS settings, kept and in use."""
    code, info = sh("pfctl -s info 2>/dev/null")
    return {"pf": " ".join(info.split()[:2]),
            "pf rules": sh("pfctl -s rules 2>/dev/null; pfctl -s nat 2>/dev/null")[1],
            # The name of guard's anchor stays in the list, empty, until a restart.
            "pf anchors": [x for x in sh("pfctl -v -s Anchors 2>/dev/null")[1].split()
                           if x != "com.apple/proxyctl"],
            "guard's anchor": sh("pfctl -a com.apple/proxyctl -s rules 2>/dev/null; "
                                 "pfctl -a com.apple/proxyctl -s Tables 2>/dev/null")[1],
            "pf references": sh("pfctl -s References 2>/dev/null")[1],
            "pf.conf": read("/etc/pf.conf"), "resolv.conf": read("/etc/resolv.conf"),
            "networks": networks(), **dns_keys(),
            # what docs/setup-macos.md compares
            "scutil --dns": sh("scutil --dns")[1], "pf, first line": sh(
                "pfctl -s info 2>/dev/null | head -1 | cut -c1-16")[1]}


def back(name, before):
    """macOS needs a moment to work out its DNS settings again."""
    wait_for(lambda: before.items() <= net_state().items(), 15)
    # The trial's timer unloads itself a moment after it has put things back.
    wait_for(lambda: not any(loaded(j) for j in GUARD_JOBS), 10)
    left = [j for j in GUARD_JOBS if loaded(j)]
    check(name + ": no job is left", not left, left)
    return same(name + ": pf and DNS are as before",
                {k: v for k, v in net_state().items() if k != "networks" or k in before}, before)


def guard_config(text):
    with open(CONFIG) as f:
        base = f.read().split("# guard", 1)[0]
    with open(CONFIG, "w") as f:
        f.write(base + "# guard\n[guard]\nallow_users = [\"root\", \"" + USER + "\"]\n" + text)


def is_on():
    return json.loads(px("guard status --json"))


def closed(name, on=True):
    """The kill list is closed for nobody, open for others, and the rest is open."""
    got = {f"{KILL} for nobody": direct("nobody", KILL), f"{KILL} for {USER}": direct(USER, KILL),
           f"{OTHER} for nobody": direct("nobody", OTHER)}
    want = [not on, True, True]
    return check(name, list(got.values()) == want, got)


def guard_logs():
    for f in ("dns.log", "guard.log"):
        print(f"--- {f}\n{(read('/var/log/proxyctl/' + f) or b'').decode()[-3000:]}")


def test_guard():
    print("== guard: the kill list", flush=True)
    before = net_state()
    print(f"     pf is {before['pf']!r}; rules: {before['pf rules'].split(chr(10))}")
    closed("before: everything is open", on=False)
    guard_config("trial_seconds = 60\n")
    out = px(f"guard kill add domain:{KILL}")
    out = px("guard setup")
    check("guard setup", "boot job installed" in out and "warning" not in out, out)
    px("guard teardown")
    lan_before = lan()
    check("before: the local network is open", lan_before["udp"], lan_before)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 53))
        code, out = sh("/usr/local/bin/proxyctl guard try 60")
    check("port 53 in use: guard refuses", code != 0 and "port 53" in out, out)
    back("port 53 in use", before)

    out = px("guard try 70")
    started = time.time()
    print("     " + out.strip().replace("\n", "\n     "))
    check("guard try: its own checks pass", "FAIL" not in out and "are blocked" in out
          and "did not start" not in out, out)
    closed("try: the kill list is closed")
    check("try: the core gets there", via(url=f"https://{KILL}/") is not None)
    check("try: programs that read resolv.conf ask guard", dns_server() == "127.0.0.1",
          read("/etc/resolv.conf"))
    st = is_on()
    check("try: status", st["on"] and st["trial"]["timer"] and st["dns"] and st["rules_loaded"]
          and st["kill_set"] > 0, st)
    code, out = sh(f"cd /tmp && sudo -n -u nobody env HOME=/tmp nscurl https://{KILL}/")
    code2, out2 = sh(f"cd /tmp && sudo -n -u nobody env HOME=/tmp nscurl https://{OTHER}/")
    check("try: closed for macOS's own networking too (nscurl)", "Example Domain" not in out
          and code2 == 0 and "ython" in out2, (code, out[:300], code2, out2[:300]))
    check("try: nothing would start at boot", not [
        f for f in os.listdir("/Library/LaunchDaemons") if "guard" in f or "dns" in f])
    check("try: the network preferences are not touched", networks() == before["networks"])
    check("try: ends by itself", wait_for(lambda: not is_on()["on"],
                                          90 - (time.time() - started)), is_on())
    check("try: not before its time", time.time() - started > 60, time.time() - started)
    back("after the trial", before)
    closed("after the trial: everything is open", on=False)

    print("== guard: when things break", flush=True)
    px("guard try 100")
    os.kill(pid("dns"), 9)
    t = time.time()
    ok = wait_for(lambda: resolves(OTHER), 5)
    check("a killed DNS job: names still resolve", ok, f"{time.time() - t:.1f} s")
    check("a killed DNS job: it comes back", wait_for(
        lambda: is_on()["dns"] and dns_server() == "127.0.0.1", 30), is_on())
    closed("a killed DNS job: the kill list stays closed")
    sh("pfctl -f /etc/pf.conf")         # what macOS does at boot, and people by hand
    closed("the main pf rules loaded again: the kill list stays closed")
    px("guard revert")
    back("after guard revert", before)

    px("guard try 20")
    os.rename("/usr/local/bin/proxyctl", "/usr/local/bin/proxyctl.away")
    gone_by_itself = wait_for(lambda: not loaded("proxyctl.dns"), 60)
    time.sleep(2)
    os.rename("/usr/local/bin/proxyctl.away", "/usr/local/bin/proxyctl")
    check("a trial ends also when proxyctl is broken", gone_by_itself)
    back("after a trial with a broken proxyctl", before)
    check("status knows that it is off", not is_on()["on"], is_on())

    print("== guard: DNS servers entered by hand", flush=True)
    service = sh("networksetup -listallnetworkservices")[1].splitlines()[1]
    sh(f"networksetup -setdnsservers '{service}' 8.8.8.8 1.1.1.1")
    time.sleep(2)
    by_hand = net_state()
    px("guard try 200")
    check("by hand: programs ask guard", dns_server() == "127.0.0.1", read("/etc/resolv.conf"))
    check("by hand: System Settings still shows them", "8.8.8.8" in sh(
        f"networksetup -getdnsservers '{service}'")[1])
    conf = json.loads(read("/var/lib/proxyctl/guard/dns.json"))
    check("by hand: guard asks them", conf["network"] == ["8.8.8.8", "1.1.1.1"], conf["network"])
    # The network changes while guard is on.
    sh(f"networksetup -setdnsservers '{service}' 1.0.0.1")
    check("a change is picked up", wait_for(lambda: json.loads(read(
        "/var/lib/proxyctl/guard/dns.json"))["network"] == ["1.0.0.1"], 20)
        and wait_for(lambda: dns_server() == "127.0.0.1", 10))
    sh(f"networksetup -setdnsservers '{service}' 8.8.8.8 1.1.1.1")
    wait_for(lambda: json.loads(read("/var/lib/proxyctl/guard/dns.json"))["network"][0]
             == "8.8.8.8", 20)
    code, out = sh("/usr/local/lib/proxyctl/guard-off.sh")
    check("guard-off.sh", code == 0 and "guard is off" in out, out)
    back("after guard-off.sh", by_hand)
    px("guard try 200")
    sh("launchctl kill SIGKILL system/proxyctl.dns")
    time.sleep(8)
    px("guard off")
    back("by hand, a killed DNS job, guard off", by_hand)
    sh(f"networksetup -setdnsservers '{service}' Empty")
    time.sleep(2)
    now = net_state()
    # networksetup leaves an empty setting where there was none
    before["networks"] = now["networks"]
    before.update({k: v for k, v in now.items() if k.startswith("Setup:")})

    print("== guard: kept, and after a restart", flush=True)
    px("guard try 200")
    out = px("guard keep")
    check("keep", "stays on" in out and is_on()["boot"] == "on"
          and not loaded("proxyctl.guard-revert"), out)
    out = px("guard kill add domain:example.org")
    check("a new kill entry applies at once", "guard: applied" in out
          and not direct("nobody", "example.org"), out)
    px("guard kill remove 2")
    px("dns add domain:example.net --via proxy")
    check("a DNS rule applies at once", wait_for(lambda: resolves("example.net"), 10)
          and "DoH" in px("dns which example.net"))
    px("dns remove 1")
    # What a restart leaves: no jobs, no anchor, no DNS setting, an empty /var/run.
    for job in ("proxyctl.guard-refresh", "proxyctl.dns"):
        sh(f"launchctl bootout system/{job}")
    wait_for(lambda: not loaded("proxyctl.dns"), 10)
    sh("pfctl -a com.apple/proxyctl -F rules; pfctl -a com.apple/proxyctl -F Tables; "
       "pfctl -X $(cat /var/run/proxyctl/guard-pf-token); rm -f /var/run/proxyctl/guard*")
    closed("restart: open until the boot job runs", on=False)
    sh("launchctl bootstrap system /Library/LaunchDaemons/proxyctl.guard.plist")
    check("restart: the boot job turns guard on", wait_for(
        lambda: is_on()["on"] and is_on()["dns"], 40), is_on())
    closed("restart: the kill list is closed")
    out = px("doctor --guard --json")
    doc = json.loads(out[:out.rindex("]") + 1])
    check("doctor --guard", doc and all(r["status"] in ("ok", "note") for r in doc), doc)

    print("== guard: everything", flush=True)
    guard_config("kill_switch = \"all\"\n")
    out = px("guard try 90")
    print("     " + out.strip().replace("\n", "\n     "))
    check("all: its own checks pass", "FAIL" not in out and "the internet are blocked" in out, out)
    got = {"tcp, nobody": direct("nobody", OTHER), "tcp, allowed": direct(USER, OTHER),
           "udp, nobody": udp("nobody"), "udp, allowed": udp(USER)}
    check("all: only allowed users get out", list(got.values()) == [False, True, False, True], got)
    code, out = sh("cd /tmp && sudo -n -u nobody ping -c 1 -t 4 8.8.8.8")
    check("all: no ping", code != 0, out)
    code, out = sh(f"cd /tmp && sudo -n -u nobody curl -sS -m 15 -o /dev/null -w '%{{http_code}}' "
                   f"-x http://127.0.0.1:10808 https://{OTHER}/")
    check("all: everybody gets out through the proxy", out.strip() == "200", out)
    check("all: the local network is open as before", lan() == lan_before, (lan_before, lan()))
    check("all: names go over HTTPS through the proxy", dns_server() == "127.0.0.1"
          and "DoH" in px(f"dns which {OTHER}") and resolves("example.edu"))
    px("guard revert")
    check("all: back to the kept rules", is_on()["on"] and is_on()["kill_switch"] == "domains",
          is_on())
    closed("all: back to the kill list")
    px("guard disable")
    check("disable: the kill list is open", direct("nobody", KILL))
    px("guard teardown")
    back("after guard disable and teardown", before)
    guard_config("")
    if any("guard" in f or "try" in f or "trial" in f or "restart" in f for f in FAILED):
        guard_logs()


def doctor(rc=0):
    out = px(f"doctor --json --user {USER}", rc=rc)
    results = json.loads(out[:out.rindex("]") + 1])
    for r in results:
        print(f"     {r['status']:<5} {r['part']:<12} {r['text']}", flush=True)
    return results


def test_tools(files):
    print("== tools", flush=True)
    names = [n for n in sh("networksetup -listallnetworkservices")[1].splitlines()[1:]
             if not n.startswith("*")]
    # One service that has been used with other proxies before.
    first = names[0]
    for cmd in (f"-setwebproxy '{first}' proxy.example.com 3128",
                f"-setsecurewebproxy '{first}' proxy.example.com 3129",
                f"-setsecurewebproxystate '{first}' off",
                f"-setproxybypassdomains '{first}' '*.local' example.org",
                f"-setautoproxyurl '{first}' http://proxy.example.com/x.pac",
                f"-setautoproxystate '{first}' off", f"-setwebproxystate '{first}' off"):
        code, out = sh("networksetup " + cmd)
        check(f"networksetup {cmd.split()[0]}", code == 0, out)
    before = networks()
    sh(f"sudo -u {USER} mkdir -p ~{USER}/.claude")

    out = px(f"tools on --user {USER}")
    check("tools on", all(re.search(rf"^{n} +on", out, re.M) for n in (
        "system-proxy", "shell", "git", "ssh", "claude-code"))
          and not re.search(r"^(apt|docker) ", out, re.M), out)
    states = {r["name"]: r["state"] for r in json.loads(px(f"tools status --user {USER} --json"))}
    check("tools status", set(states.values()) == {"on"} and "docker" not in states, states)
    for flag in ("-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy"):
        got = [sh(f"networksetup {flag} '{n}'")[1] for n in names]
        check(f"networksetup {flag}: every service", all(
            "Enabled: Yes\nServer: 127.0.0.1\nPort: 10808" in x for x in got), "\n".join(got))
    out = wait_for(lambda: (lambda t: t if "HTTPPort : 10808" in t else "")(
        sh("scutil --proxy")[1]), 10)
    check("the system uses it", "HTTPSPort : 10808" in out and "SOCKSPort : 10808" in out
          and "*.local" in out, out or sh("scutil --proxy")[1])
    code, out = sh(f"sudo -u {USER} env -i HOME=/tmp /bin/zsh -c 'echo $https_proxy'")
    check("a new zsh has the variables", out.strip() == "http://127.0.0.1:10808", out)
    code, out = sh(f"sudo -u {USER} env -i HOME=/tmp /bin/bash -lc 'echo $https_proxy'")
    check("a bash login has the variables", out.strip() == "http://127.0.0.1:10808", out)
    check("sudoers is valid", sh("visudo -c")[0] == 0)
    code, out = sh("https_proxy=http://kept.test sudo env")
    check("sudo keeps the variables", "https_proxy=http://kept.test" in out)
    for git in ("/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git"):
        if os.path.exists(git):
            code, out = sh(f"{git} config --show-origin --get http.https://github.com/.proxy")
            check(f"{git} reads the setting", "http://127.0.0.1:10808" in out, out + sh(
                f"{git} --version; {git} config --system --list --show-origin")[1])
    out = sh("ssh -G github.com")[1]
    check("ssh reads the setting", "/usr/bin/nc -X 5 -x 127.0.0.1:10808" in out, out)

    print("== doctor", flush=True)
    results = doctor()
    parts = {r["part"]: r for r in results if r["status"] == "ok"}
    for n in ("http", "socks", "system-proxy", "shell", "git", "ssh", "claude-code"):
        check(f"doctor proves {n} by the core's log", n in parts and "the core sent"
              in parts[n]["text"], [r for r in results if r["part"] == n])
    check("doctor: nothing fails", not [r for r in results if r["status"] == "FAIL"])

    px(f"tools off --user {USER}")
    same("tools off: the network services are as before", networks(), before)
    same("tools off: the files are as before", touched(), files)
    check("the system uses no proxy", wait_for(
        lambda: "HTTPPort : 10808" not in sh("scutil --proxy")[1], 10))
    px("tools on system-proxy shell git ssh")
    return before


def gone():
    left = [p for p in ("/etc/proxyctl", "/var/lib/proxyctl", "/var/run/proxyctl",
                        "/var/log/proxyctl", "/usr/local/lib/proxyctl", "/usr/local/bin/proxyctl",
                        "/usr/local/share/zsh/site-functions/_proxyctl",
                        "/usr/local/share/man/man8/proxyctl.8") if os.path.exists(p)]
    left += [f for f in os.listdir("/Library/LaunchDaemons") if f.startswith("proxyctl")]
    left += [j for j in ("proxyctl.core", "proxyctl.update", "proxyctl.logs", *GUARD_JOBS)
             if loaded(j)]
    return left


def test_upgrade_and_uninstall(before, files):
    print("== upgrade and uninstall", flush=True)
    def names():
        return [r["name"] for r in json.loads(px("list --json"))]
    listing = names()
    net = net_state()
    net.pop("networks")         # compared by itself: the system proxy is on
    px("guard on --no-trial")
    old, old_dns = pid(), pid("dns")
    install()
    check("upgrade: guard stays on, with the new code", is_on()["on"] and wait_for(
        lambda: is_on()["dns"], 15) and pid("dns") not in (None, old_dns), is_on())
    closed("upgrade: the kill list is closed")
    check("upgrade: the core was restarted", pid() not in (None, old), (old, pid()))
    check("upgrade: the connections are kept and traffic flows", names() == listing
          and via() is not None, (listing, names(), via()))
    code, out = sh(f"{UNINSTALL} --keep-settings")
    check("uninstall --keep-settings", code == 0 and os.path.exists(
        "/var/lib/proxyctl/state.json") and not loaded("proxyctl.core")
        and not os.path.exists("/usr/local/bin/proxyctl"), out)
    same("the network services are as before", networks(), before)
    same("the files are as before", touched(), files)
    back("uninstall with guard on", net)
    install()
    px("apply")
    check("installed again with the kept settings", running() and via() is not None)
    px("tools on system-proxy shell git ssh")
    px("guard try 300")
    closed("guard with the kept settings")
    code, out = sh(UNINSTALL)
    check("uninstall", code == 0, out)
    print("     " + out.strip().replace("\n", "\n     "))
    same("the network services are as before the first install", networks(), before)
    same("the files are as before the first install", touched(), files)
    check("nothing is left", gone() == [], gone())
    back("uninstall during a trial", net)
    check("the system users are gone", not re.search(
        "_proxyctl", sh("dscl . -list /Users; dscl . -list /Groups")[1]))
    check("nothing listens any more", via() is None
          and "10808" not in sh("netstat -anW -p tcp | grep LISTEN")[1])


def main():
    if sys.platform != "darwin" or os.geteuid() != 0 or os.environ.get("CI") != "true":
        print("only for root on a throwaway macOS (see the top of this file)", file=sys.stderr)
        return 2
    print(sh("sw_vers; uname -m")[1])
    files = touched()
    server = start_upstream(sys.argv[1])
    try:
        test_install()
        test_core()
        test_routes()
        test_updates()
        test_guard()
        before = test_tools(files)
        test_upgrade_and_uninstall(before, files)
    except Exception as e:
        FAILED.append(f"stopped by {type(e).__name__}")
        import traceback
        traceback.print_exc()
    finally:
        if FAILED:
            guard_logs()
            for cmd in ("launchctl print system/proxyctl.core | head -60",
                        f"tail -40 {CORE_LOG}", "tail -20 /tmp/up/xray.out"):
                print(f"--- {cmd}\n{sh(cmd)[1]}")
        server.terminate()
    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
