#!/usr/bin/env python3
"""proxyctl on a real macOS, end to end: install, launchd, a real Xray against the fake upstream
of the container tests, the system proxy, updates, uninstall.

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


def pid():
    m = re.search(r"^\s*pid = (\d+)", sh("launchctl print system/proxyctl.core")[1], re.M)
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
    check("init", "automatic updates: daily (geo, subs)" in out and "guard" not in out, out)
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


def test_guard():
    print("== guard", flush=True)

    def files():
        return {p: read(p) for p in ("/var/lib/proxyctl/state.json", CONFIG, "/etc/resolv.conf",
                                     "/etc/pf.conf")}
    before, rules = files(), sh("pfctl -s info -s rules")[1].split("Debug")[0][:20]
    for args in ("guard on", "guard try", "guard status", "guard off", "guard kill add "
                 "example.org", "dns add example.org --via network"):
        out = px(args, rc=1)
        check(f"{args}: not available", "not available on macOS yet; nothing was changed" in out,
              out)
    same("guard changed nothing", files(), before)
    check("pf is as it was", sh("pfctl -s info -s rules")[1].split("Debug")[0][:20] == rules)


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
    left += [j for j in ("proxyctl.core", "proxyctl.update", "proxyctl.logs") if loaded(j)]
    return left


def test_upgrade_and_uninstall(before, files):
    print("== upgrade and uninstall", flush=True)
    def names():
        return [r["name"] for r in json.loads(px("list --json"))]
    listing = names()
    old = pid()
    install()
    check("upgrade: the core was restarted", pid() not in (None, old), (old, pid()))
    check("upgrade: the connections are kept and traffic flows", names() == listing
          and via() is not None, (listing, names(), via()))
    code, out = sh(f"{UNINSTALL} --keep-settings")
    check("uninstall --keep-settings", code == 0 and os.path.exists(
        "/var/lib/proxyctl/state.json") and not loaded("proxyctl.core")
        and not os.path.exists("/usr/local/bin/proxyctl"), out)
    same("the network services are as before", networks(), before)
    same("the files are as before", touched(), files)
    install()
    px("apply")
    check("installed again with the kept settings", running() and via() is not None)
    px("tools on system-proxy shell git ssh")
    code, out = sh(UNINSTALL)
    check("uninstall", code == 0, out)
    print("     " + out.strip().replace("\n", "\n     "))
    same("the network services are as before the first install", networks(), before)
    same("the files are as before the first install", touched(), files)
    check("nothing is left", gone() == [], gone())
    check("the core's user is gone", sh("dscl . -read /Users/_proxyctl")[0] != 0
          and sh("dscl . -read /Groups/_proxyctl")[0] != 0)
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
            for cmd in ("launchctl print system/proxyctl.core | head -60",
                        f"tail -40 {CORE_LOG}", "tail -20 /tmp/up/xray.out"):
                print(f"--- {cmd}\n{sh(cmd)[1]}")
        server.terminate()
    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
