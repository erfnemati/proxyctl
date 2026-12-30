#!/usr/bin/env python3
"""proxyctl on a real Windows, end to end: install, services, a real Xray against the fake upstream
of the container tests, the system proxy, guard with real filters and DNS rules, updates, uninstall.

It changes the machine it runs on (services, hosts file, registry, network rules), so it is for a
throwaway one: the GitHub runner of .github/workflows/windows.yml. Runs as administrator, from the
repository, with CI=true in the environment:

    python tests\\windows\\e2e.py XRAY_ZIP

XRAY_ZIP is Xray's release for this machine; the upstream uses its binary and serves it as the
release that proxyctl installs. The upstream runs on this machine too, on an address from a
documentation range added to the loopback interface. Its Xray may reach the internet, so `doctor`
can use the real test sites. Every check prints PASS or FAIL; the exit status is the number of
failures.

This program runs as an administrator that guard does not let out, so what it can reach itself is
what guard leaves open. The runner's own programs are allowed, or the job would lose GitHub. So is
the upstream's Xray, which stands for a server elsewhere."""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request
import winreg
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [ROOT, os.path.join(ROOT, "src")]
from tests.unit import v2rayn_db  # noqa: E402

from proxyctl.platform import win_api, win_services, win_wfp  # noqa: E402

HOST = "198.51.100.10"
UP = f"http://{HOST}:8080"
NAMES = "up.test route.test blocked.test stream.test"
WORK = r"C:\proxyctl-test"
PROGRAM = r"C:\Program Files\proxyctl"
DATA = r"C:\ProgramData\proxyctl"
PROXYCTL = PROGRAM + r"\bin\proxyctl.exe"
CONFIG = DATA + r"\config.toml"
CORE_LOG = DATA + r"\logs\core\core.log"
HOSTS = r"C:\Windows\System32\drivers\etc\hosts"
CURL = r"C:\Windows\System32\curl.exe"
SHELL = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass"]
SERVICES = win_services.Services()
FAILED = []


def sh(cmd, input=None, timeout=180, env=None):
    r = subprocess.run(cmd, input=input, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, env=env)
    return r.returncode, r.stdout + r.stderr


def ps(command, **kw):
    return sh([*SHELL, "-Command", command], **kw)[1].strip()


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name, flush=True)
    if not ok:
        FAILED.append(name)
        if detail != "":
            print("     " + str(detail).strip().replace("\n", "\n     ")[:3000], flush=True)
    return ok


def show(text):
    print("     " + text.strip().replace("\n", "\n     "), flush=True)


def px(args, rc=0, input=None, env=None):
    code, out = sh([PROXYCTL, "--no-color", *(args.split() if isinstance(args, str) else args)],
                   input=input, env=env)
    if code != rc:
        check(f"proxyctl {args} -> exit {rc}", False, out)
    return out


def up(path):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(UP + path, timeout=10) as r:
        return r.read().decode()


def via(port=10808, url=f"{UP}/ip", socks=False):
    flag = ["--socks5-hostname", f"127.0.0.1:{port}"] if socks else ["-x",
                                                                     f"http://127.0.0.1:{port}"]
    code, out = sh([CURL, "-sS", "-f", "--max-time", "10", *flag, url])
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


def there(service):
    return SERVICES.start_type(service) is not None


def pid(service="proxyctl-core"):
    got = SERVICES.status(service)
    return got[2] if got else None


def kill(process):
    sh(["taskkill", "/F", "/PID", str(process)])


def read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def values(root, path):
    """All values of a registry key: {name: (value, type)}."""
    out = {}
    with winreg.OpenKey(root, path) as key:
        while True:
            try:
                name, value, kind = winreg.EnumValue(key, len(out))
            except OSError:
                return out
            out[name] = (value, kind)


def user_proxy():
    return {k: v for k, v in values(winreg.HKEY_CURRENT_USER, win_api.PROXY).items()
            if k in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")}


def environment():
    return values(winreg.HKEY_LOCAL_MACHINE, win_api.ENVIRONMENT)


def ssh_files():
    git = shutil.which("git")
    top = os.path.dirname(os.path.dirname(git))
    return {"windows": r"C:\ProgramData\ssh\ssh_config", "git": top + r"\etc\ssh\ssh_config",
            "gitconfig": top + r"\etc\gitconfig"}


def touched():
    """Everything the tools change."""
    return {**{f: read(p) for f, p in ssh_files().items()}, "system proxy": user_proxy(),
            **{f"variable {k}": v for k, v in environment().items()}}


def same(name, got, want):
    diff = [k for k in set(got) | set(want) if got.get(k) != want.get(k)]
    return check(name, not diff, f"different: {diff}\n" + "\n".join(
        f"{k}: {want.get(k)!r}\n -> {got.get(k)!r}"[:900] for k in diff))


def start_upstream(archive):
    os.makedirs(WORK, exist_ok=True)
    with zipfile.ZipFile(archive) as z, open(WORK + r"\xray.exe", "wb") as f:
        f.write(z.read("xray.exe"))
    code, out = sh(["netsh", "interface", "ipv4", "add", "address",
                    "Loopback Pseudo-Interface 1", HOST, "255.255.255.255"])
    check("the test address", code == 0, out)
    with open(HOSTS, "a") as f:
        f.write(f"\n{HOST} {NAMES}\n")
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    script = os.path.join(ROOT, "tests", "container", "upstream.py")
    with open(WORK + r"\upstream.err", "w") as err:
        server = subprocess.Popen([sys.executable, script], env=env,
                                  stdout=subprocess.PIPE, stderr=err, text=True)
    if "ready" not in server.stdout.readline():
        raise RuntimeError("the upstream did not start: " + read(
            WORK + r"\upstream.err").decode(errors="replace")[-2000:])
    return server


def install(expect=0, *args):
    code, out = sh([*SHELL, "-File", ROOT + r"\install-windows.ps1", *args], timeout=400)
    check("install script " + " ".join(args) + f" -> exit {expect}", code == expect, out)
    return out


def test_install():
    print("== install", flush=True)
    wrong = WORK + r"\wrong.zip"
    with open(wrong, "wb") as f:
        f.write(b"not Python")
    out = install(1, "-PythonZip", wrong)
    check("a wrong Python is refused", "SHA-256" in out and not os.path.exists(PROGRAM), out)
    show(install())
    check("version", "proxyctl" in px("version"))
    path = environment()["Path"][0]
    check("the command is in PATH", path.split(";").count(PROGRAM + r"\bin") == 1, path)
    out = px("init")
    check("init", "automatic updates: daily (geo, subs)" in out, out)
    check("the update service runs", SERVICES.status("proxyctl-update")[0] == win_services.RUNNING)
    code, out = sh([PROXYCTL, "core", "install"], timeout=400)
    if code and "HTTP 403" in out:
        print("note: GitHub's API limit is used up for this runner's address; the core comes from "
              "the test release only")
    else:
        check("core install from GitHub's latest release", code == 0 and "xray: none -> " in out,
              out)
    acl = sh(["icacls", DATA])[1]
    check("only administrators and Windows get into the data folder",
          "Users" not in acl and "Everyone" not in acl and "(I)" not in acl
          and "BUILTIN\\Administrators:(OI)(CI)(F)" in acl, acl)


def write_config(text=""):
    with open(CONFIG, "w") as f:
        f.write(f"""[core]
probe_url = "{UP}/generate_204"
probe_interval = "10s"
speed_url = "{UP}/speed"
releases = "{UP}/repos/XTLS/Xray-core/releases"
{text}""")


def test_core():
    print("== core and connections", flush=True)
    write_config()
    out = px("core install --force")
    check("core install from the test release", " -> " in out, out)
    px(f"geo add default --geosite {UP}/geo/current/geosite.dat --geoip "
       f"{UP}/geo/current/geoip.dat")
    out = px("add -", input=up("/links.txt"))
    check("five links added", "added: up-vless, up-vmess, up-trojan, up-ss, dead" in out, out)
    check("core runs after the first add", running(), SERVICES.status("proxyctl-core"))
    check("HTTP through the proxy", carried_by(lambda: via()) != [], str(via()))
    check("SOCKS through the proxy", carried_by(lambda: via(socks=True)) != [])
    link = up("/links.txt").splitlines()[0].replace(
        "#up-vless", "#amp").replace(":10001", ":10098")
    check("a link with & as an argument", "added: amp" in px(["add", link]))
    px("remove amp")
    out = ps("Get-CimInstance Win32_Process | Where-Object Name -eq xray.exe "
             "| ForEach-Object { "
             "$_.ExecutablePath + ' ' + (Invoke-CimMethod -InputObject $_ -MethodName GetOwner)"
             ".User }")
    check("core runs as its own account", re.search(
        r"proxyctl\\lib\\cores\\.*proxyctl-core$", out, re.M | re.I), out)
    out = [x for x in sh(["netstat", "-an", "-p", "tcp"])[1].splitlines()
           if ":10808 " in x and "LISTENING" in x]
    check("listens on 127.0.0.1 only", len(out) == 1 and " 127.0.0.1:10808" in out[0], out)
    pick = wait_for(lambda: (re.search(r"active: auto -> (\S+)", px("status")) or [None, None])[1],
                    60)
    check("auto picked a working connection", pick in ("up-vless", "up-vmess", "up-trojan",
                                                       "up-ss"), pick)
    sh(["taskkill", "/F", "/T", "/PID", str(pid())])
    check("Windows brings a killed core back", wait_for(lambda: running() and via(), 30))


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
    blocker = subprocess.Popen([sys.executable, "-m", "http.server", "10809", "--bind",
                                "127.0.0.1"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    time.sleep(2)
    out = px("use auto", rc=1)
    check("a core that does not start is rolled back", "old one is back and the core runs again"
          in out and carried_by(lambda: via()) == ["in-vmess"], out)
    blocker.kill()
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
    check("a broken core is rolled back", "old files are back and the core runs again" in out
          and via() is not None, out)
    up("/control/release?v=good")
    up("/control/geo?v=v2")
    unit = DATA + r"\services\proxyctl-update.timer"
    with open(unit) as f:
        text = f.read()
    with open(unit, "w") as f:                 # the same service, without the wait at the start
        json.dump({**json.loads(text), "first": 0}, f)
    SERVICES.stop("proxyctl-update")
    SERVICES.start("proxyctl-update")
    done = wait_for(lambda: os.path.exists(DATA + r"\lib\update-last"), 60)
    log = (read(DATA + r"\logs\update.log") or b"").decode()
    check("the update service updates geo files and subscriptions", done and "geo default geosite"
          in log and "subscription main" in log, log)
    check("the core runs after it", wait_for(via, 10))
    px("update auto off")
    check("update auto off removes the service", wait_for(lambda: not there("proxyctl-update"), 5)
          and not os.path.exists(unit))
    px("update auto on")
    check("update auto on makes it again", there("proxyctl-update"))


def test_v2rayn():
    print("== v2rayN", flush=True)
    folder = os.path.join(os.environ["LOCALAPPDATA"], "v2rayN", "guiConfigs")
    os.makedirs(folder)
    db = os.path.join(folder, "guiNDB.db")
    one = v2rayn_db.profile("1", 3, "from-v2rayn", HOST, 10004, "example-ss",
                            Security="aes-128-gcm")
    v2rayn_db.build(db, [one])
    out = px("source add v2rayn --sync")
    check("v2rayN's database is found and mirrored", '"from-v2rayn"' in px("list --json"), out)
    px("use from-v2rayn")
    check("a mirrored connection works", carried_by(lambda: via()) == ["in-ss"])
    v2rayn_db.build(db, [one, {**one, "IndexId": "2", "Remarks": "second",
                                  "Address": "route.test"}])
    check("a change in v2rayN is followed", wait_for(
        lambda: '"second"' in px("list --json"), 20), read(DATA + r"\logs\source.log"))
    px("use auto")
    px("source remove v2rayn")
    check("source remove", "from-v2rayn" not in px("list --json") and wait_for(
        lambda: not there("proxyctl-source-v2rayn"), 5))
    shutil.rmtree(os.path.dirname(folder))


GUARD = ("proxyctl-dns", "proxyctl-guard-revert", "proxyctl-guard")
KILL, OTHER = "example.com", "www.python.org"     # only opened and closed, never asked anything
ALLOWED = WORK + r"\allowed\curl.exe"             # a copy in a folder that guard lets out


def reach(host, port=443):
    """True if this program can open a TCP connection without the proxy."""
    try:
        socket.create_connection((host, port), timeout=6).close()
    except OSError:
        return False
    return True


def reach_allowed(host):
    code, _ = sh([ALLOWED, "-sS", "-o", "NUL", "--noproxy", "*", "-m", "15", f"https://{host}/"])
    return code == 0


def reach_as(account, host):
    """The same for another account, from a service made for it."""
    name, unit = "proxyctl-e2e", WORK + r"\as.json"
    log = WORK + r"\as.log"
    with open(log, "w"):
        pass
    sh(["icacls", WORK, "/grant", "*S-1-1-0:(OI)(CI)M"])
    code = (f"import socket; s = socket.create_connection(('{host}', 443), timeout=6); "
            "print('reached'); import subprocess; print(subprocess.run(['whoami', '/all'], "
            "capture_output=True, text=True).stdout, s.getpeername())")
    with open(unit, "w") as f:
        json.dump({"name": name, "kind": "once", "log": log, "argv": [
            PROGRAM + r"\python\python.exe", "-c", code]}, f)
    SERVICES.install(name, name, subprocess.list2cmdline([
        PROGRAM + r"\python\python.exe", "-m", "proxyctl.platform.win_services", unit]), account,
        win_services.DEMAND, [])
    try:
        SERVICES.start(name)
        wait_for(lambda: SERVICES.status(name)[0] == win_services.STOPPED, 20)
        return b"reached" in (read(log) or b"")
    finally:
        SERVICES.delete(name)


def udp(server="8.8.8.8"):
    """True if this program gets an answer from a DNS server."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        try:
            s.sendto(bytes.fromhex("123401000001000000000000076578616d706c6503636f6d0000010001"),
                     (server, 53))
            s.recv(512)
        except OSError:
            return False
    return True


def resolves(name):
    try:
        return bool(socket.getaddrinfo(name, 443, socket.AF_INET))
    except OSError:
        return False


def wfp_text():
    """Windows's own list of every filter, sublayer and provider."""
    out = b""
    for what in ("filters", "state"):
        path = os.path.join(tempfile.gettempdir(), f"wfp-{what}.xml")
        sh(["netsh", "wfp", "show", what, "file=" + path])
        out += read(path) or b""
        os.unlink(path)
    return out.decode("utf-8", "replace")


def net_state():
    """What guard could change."""
    return {
        "firewall profiles": ps("Get-NetFirewallProfile | Format-List | Out-String"),
        "firewall rules": ps("(Get-NetFirewallRule | Sort-Object Name | ForEach-Object { $_.Name + "
                             "$_.Enabled + $_.Action }) -join ' '"),
        "adapters' DNS": ps("Get-DnsClientServerAddress | Out-String"),
        "DNS rules": ps("Get-DnsClientNrptRule | Out-String"),
        "effective DNS rules": ps("Get-DnsClientNrptPolicy -Effective | Out-String"),
        "DNS key": sh(["reg", "query", "HKLM\\" + win_api.RESOLVER, "/s"]),
        "proxyctl in the filter platform": "proxyctl" in wfp_text(),
    }


def back(name, before):
    wait_for(lambda: SERVICES.status("proxyctl-dns") is None, 10)
    left = [j for j in ("proxyctl-dns",) if there(j)] + [
        j for j in GUARD if (SERVICES.status(j) or [win_services.STOPPED])[0]
        != win_services.STOPPED]
    check(name + ": no service is left", not left, left)
    return same(name + ": filters and DNS are as before", net_state(), before)


def runner():
    """The folders of the programs that keep this job alive."""
    out = ps("Get-Process | Where-Object { $_.Name -match '^(Runner|provjobd|hosted-compute)' } | "
             "ForEach-Object { $_.Path } | Sort-Object -Unique")
    return [x.strip() for x in out.splitlines() if x.strip()]


def guard_config(text=""):
    programs = json.dumps([*RUNNER, os.path.dirname(ALLOWED), WORK + r"\xray.exe"])
    write_config("[guard]\nallow_users = [\"NT AUTHORITY\\\\NETWORK SERVICE\"]\n"
                 f"allow_programs = {programs}\n{text}")


RUNNER = []


def is_on():
    return json.loads(px("guard status --json"))


def closed(name, on=True):
    """The kill list is closed for this program, open for others, and the rest is open."""
    got = {f"{KILL} here": reach(KILL), f"{KILL} for an allowed program": reach_allowed(KILL),
           f"{OTHER} here": reach(OTHER)}
    return check(name, list(got.values()) == [not on, True, True], got)


def guard_logs():
    for f in ("dns.log", "guard.log", "update.log"):
        print(f"--- {f}\n{(read(DATA + chr(92) + 'logs' + chr(92) + f) or b'').decode()[-3000:]}")


def dns_rule():
    return ps("(Get-DnsClientNrptPolicy -Effective | Where-Object Namespace -eq '.')"
              ".NameServers.IPAddressToString")


def diagnose():
    """Which filters Windows finds for a process of SYSTEM."""
    import xml.etree.ElementTree as ET
    print(read(WORK + r"\as.log").decode(errors="replace")[:6000])
    ip = socket.getaddrinfo(KILL, 443, socket.AF_INET)[0][4][0]
    path = WORK + r"\m.xml"
    print(sh(["netsh", "wfp", "show", "filters", "file=" + path, "protocol=6", "remoteaddr=" + ip,
              "remoteport=443", r"appid=C:\Program Files\proxyctl\python\python.exe",
              "userid=S-1-5-18", "dir=out", "verbose=on"]))
    for i in ET.parse(path).iter("item"):
        if i.find("filterKey") is not None and "CONNECT" in (i.findtext("layerKey") or ""):
            print(i.findtext("displayData/name"), "|", i.findtext("subLayerKey"), "|",
                  i.findtext("action/type"), "|", i.findtext("effectiveWeight/uint64"), "|",
                  "".join(x.text or "" for x in i.findall("flags/item")), "|",
                  ET.tostring(i.find("filterCondition"), "unicode")[:700].replace("\n", "")
                  if "proxyctl" in (i.findtext("displayData/name") or "") else "")
    sh(["netsh", "wfp", "show", "state", "file=" + path])
    subs = {i.findtext("subLayerKey"): (i.findtext("displayData/name"), i.findtext("weight"))
            for i in ET.parse(path).iter("item") if i.find("weight") is not None
            and i.find("subLayerKey") is not None and i.find("filterKey") is None}
    print(sorted(subs.items(), key=lambda x: -int(x[1][1] or 0))[:12])


def test_guard():
    print("== guard: the kill list", flush=True)
    os.makedirs(os.path.dirname(ALLOWED), exist_ok=True)
    shutil.copy(CURL, ALLOWED)
    RUNNER[:] = runner()
    print("     the runner's programs:", RUNNER)
    before = net_state()
    closed("before: everything is open", on=False)
    guard_config("trial_seconds = 60\n")
    px(f"guard kill add domain:{KILL}")
    out = px("guard setup")
    check("guard setup", "boot service installed" in out and "warning" not in out, out)
    px("guard teardown")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind(("127.0.0.1", 53))
        code, out = sh([PROXYCTL, "guard", "try", "60"])
    check("port 53 in use: guard refuses", code != 0 and "port 53" in out, out)
    back("port 53 in use", before)

    out = px("guard try 90")
    started = time.time()
    show(out)
    check("guard try: its own checks pass", "FAIL" not in out and "are blocked" in out
          and "did not start" not in out, out)
    closed("try: the kill list is closed")
    check("try: an allowed account gets there", reach_as(r"NT AUTHORITY\NetworkService", KILL))
    check("try: another account does not", not reach_as("LocalSystem", KILL))
    diagnose()
    check("try: the core gets there", via(url=f"https://{KILL}/") is not None)
    check("try: Windows asks guard for names", dns_rule() == "127.0.0.1", dns_rule())
    st = is_on()
    check("try: status", st["on"] and st["trial"]["timer"] and st["dns"] and st["rules_loaded"]
          and st["kill_set"] > 0, st)
    text = wfp_text()
    ours = [x for x in text.split("<item>") if "<name>proxyctl " in x]
    check("try: Windows lists the filters, none is persistent", ours and not [
        x for x in ours if "PERSISTENT" in x.split("<providerData>")[0]], ours[:1])
    try:
        winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, win_api.RESOLVER + "\\" + win_api.RULE + r"\x")
        volatile = False
    except OSError as e:
        volatile = e.winerror == 1021             # only volatile keys may be under it
    check("try: the DNS rule is gone after a restart", volatile)
    check("try: nothing would start at boot", SERVICES.start_type("proxyctl-dns")
          == win_services.DEMAND and SERVICES.start_type("proxyctl-guard-revert")
          == win_services.DEMAND and not there("proxyctl-guard"))
    owner = ps("Get-CimInstance Win32_Process | Where-Object CommandLine -like "
               "'*proxyctl.guard.windows' | ForEach-Object { "
               "(Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User }")
    check("try: what answers names runs as LOCAL SERVICE", owner == "LOCAL SERVICE", owner)
    check("try: ends by itself", wait_for(lambda: not is_on()["on"],
                                          110 - (time.time() - started)), is_on())
    check("try: not before its time", time.time() - started > 75, time.time() - started)
    back("after the trial", before)
    closed("after the trial: everything is open", on=False)

    print("== guard: when things break", flush=True)
    px("guard try 100")
    kill(pid("proxyctl-dns"))
    check("a killed DNS service: names resolve again", wait_for(lambda: resolves(OTHER), 10))
    check("a killed DNS service: it comes back", wait_for(lambda: is_on()["dns"], 30), is_on())
    closed("a killed DNS service: the kill list stays closed")
    px("guard revert")
    back("after guard revert", before)

    px("guard try 20")
    os.rename(PROGRAM + r"\lib\proxyctl\cli", PROGRAM + r"\lib\proxyctl\cli.away")
    ended = wait_for(lambda: "proxyctl" not in wfp_text(), 60)
    time.sleep(3)
    os.rename(PROGRAM + r"\lib\proxyctl\cli.away", PROGRAM + r"\lib\proxyctl\cli")
    check("a trial ends also when proxyctl is broken", ended)
    check("status knows that it is off", not is_on()["on"], is_on())
    px("guard off")
    back("after a trial with a broken proxyctl", before)

    px("guard try 200")
    code, out = sh([*SHELL, "-File", PROGRAM + r"\guard-off.ps1"])
    check("guard-off.ps1", code == 0 and "guard is off" in out, out)
    back("after guard-off.ps1", before)
    closed("after guard-off.ps1: everything is open", on=False)

    print("== guard: a second DNS rule and another network", flush=True)
    ps("Add-DnsClientNrptRule -Namespace '.corp.example' -NameServers 192.0.2.53")
    with_rule = net_state()
    px("guard try 200")
    sh(["netsh", "interface", "ipv4", "add", "dnsservers", "Loopback Pseudo-Interface 1",
        "192.0.2.54", "validate=no"])
    px("guard off")
    sh(["netsh", "interface", "ipv4", "delete", "dnsservers", "Loopback Pseudo-Interface 1",
        "192.0.2.54"])
    back("somebody else's DNS rule stays", with_rule)
    ps("Get-DnsClientNrptRule | Remove-DnsClientNrptRule -Force")

    print("== guard: kept, and after a restart", flush=True)
    before = net_state()
    px("guard try 200")
    out = px("guard keep")
    check("keep", "stays on" in out and is_on()["boot"] == "on"
          and SERVICES.start_type("proxyctl-guard") == win_services.AUTO, out)
    out = px("guard kill add domain:example.org")
    check("a new kill entry applies at once", "guard: applied" in out
          and not reach("example.org"), out)
    px("guard kill remove 2")
    px("dns add domain:example.net --via proxy")
    check("a DNS rule applies at once", wait_for(lambda: resolves("example.net"), 10)
          and "DoH" in px("dns which example.net"))
    px("dns remove 1")
    # What a restart leaves: no running service, no filters, no volatile keys.
    SERVICES.stop("proxyctl-dns")
    win_wfp.remove()
    for key in (win_api.RESOLVER + "\\" + win_api.RULE, win_api.RUNNING):
        try:
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, key)
        except FileNotFoundError:
            pass
    closed("restart: open until the boot service runs", on=False)
    SERVICES.start("proxyctl-guard")
    check("restart: the boot service turns guard on", wait_for(
        lambda: is_on()["on"] and is_on()["dns"], 40), is_on())
    closed("restart: the kill list is closed")
    out = px("doctor --guard --json")
    doc = json.loads(out[:out.rindex("]") + 1])
    check("doctor --guard", doc and all(r["status"] in ("ok", "note") for r in doc), doc)

    print("== guard: everything", flush=True)
    guard_config("kill_switch = \"all\"\n")
    out = px("guard try 90")
    show(out)
    check("all: its own checks pass", "FAIL" not in out and "the internet are blocked" in out, out)
    got = {"tcp here": reach(OTHER), "tcp, allowed program": reach_allowed(OTHER),
           "tcp, allowed account": reach_as(r"NT AUTHORITY\NetworkService", OTHER),
           "tcp, SYSTEM": reach_as("LocalSystem", OTHER), "udp here": udp()}
    check("all: only who is allowed gets out", list(got.values())
          == [False, True, True, False, False], got)
    code, out = sh(["ping", "-n", "1", "-w", "3000", "8.8.8.8"])
    check("all: no ping", "TTL=" not in out, out)
    check("all: everybody gets out through the proxy", via(url=f"https://{OTHER}/") is not None)
    check("all: names go over HTTPS through the proxy", dns_rule() == "127.0.0.1"
          and "DoH" in px(f"dns which {OTHER}") and resolves("example.edu"))
    px("guard revert")
    check("all: back to the kept rules", is_on()["on"] and is_on()["kill_switch"] == "domains",
          is_on())
    closed("all: back to the kill list")
    px("guard disable")
    check("disable: the kill list is open", reach(KILL))
    px("guard teardown")
    guard_config()
    back("after guard disable and teardown", before)
    if any(w in f for f in FAILED for w in ("guard", "try", "trial", "restart", "all:")):
        guard_logs()
    return before


def doctor(rc=0):
    out = px("doctor --json", rc=rc)
    results = json.loads(out[:out.rindex("]") + 1])
    for r in results:
        print(f"     {r['status']:<5} {r['part']:<12} {r['text']}", flush=True)
    return results


def test_tools():
    print("== tools", flush=True)
    # A PC that has been used with other proxies before.
    win_api.change_values(winreg.HKEY_CURRENT_USER, win_api.PROXY, {
        "ProxyEnable": (0, winreg.REG_DWORD), "ProxyServer": ("proxy.example.com:3128", 1),
        "ProxyOverride": ("*.example.org;<local>", 1),
        "AutoConfigURL": ("http://proxy.example.com/x.pac", 1)})
    win_api.change_values(winreg.HKEY_LOCAL_MACHINE, win_api.ENVIRONMENT, {
        "NO_PROXY": ("example.org", 1)})
    before = touched()
    out = px("tools on")
    names = ("system-proxy", "shell", "git", "ssh")
    check("tools on", all(re.search(rf"^{n} +on", out, re.M) for n in names)
          and not re.search(r"^(apt|docker|claude-code) ", out, re.M), out)
    states = {r["name"]: r["state"] for r in json.loads(px("tools status --json"))}
    check("tools status", states == dict.fromkeys(names, "on"), states)
    got = ps("[Net.WebRequest]::GetSystemWebProxy().GetProxy('https://example.com').AbsoluteUri; "
             "[Net.WebRequest]::GetSystemWebProxy().IsBypassed('http://127.0.0.2/')")
    check("Windows uses the system proxy", got.split() == ["http://127.0.0.1:10808/", "True"], got)
    check("the variables are the system's", ps(
        "[Environment]::GetEnvironmentVariable('HTTPS_PROXY', 'Machine')")
        == "http://127.0.0.1:10808")
    out = sh(["git", "config", "--show-origin", "--get", "http.https://github.com/.proxy"])[1]
    check("git reads the setting", "http://127.0.0.1:10808" in out, out)
    for ssh in (r"C:\Windows\System32\OpenSSH\ssh.exe",
                ssh_files()["git"].replace(r"\etc\ssh\ssh_config", r"\usr\bin\ssh.exe")):
        out = sh([ssh, "-G", "github.com"])[1]
        check(f"{ssh} reads the setting", "proxyctl.sshproxy 127.0.0.1 10808" in out, out)
    px("tools on")
    check("tools on twice is the same", json.loads(px("tools status --json"))[0]["state"] == "on")

    print("== doctor", flush=True)
    results = doctor()
    parts = {r["part"]: r for r in results if r["status"] == "ok"}
    for n in ("http", "socks", *names):
        check(f"doctor proves {n} by the core's log", n in parts and "the core sent"
              in parts[n]["text"], [r for r in results if r["part"] == n])
    check("doctor: nothing fails", not [r for r in results if r["status"] == "FAIL"])

    px("tools off")
    same("tools off: everything is as before", touched(), before)
    px("tools on")
    return before


def gone():
    left = [p for p in (PROGRAM, DATA) if os.path.exists(p)]
    left += [s for s in ps("(Get-Service proxyctl-*).Name").split()]
    if "proxyctl" in environment()["Path"][0]:
        left.append("PATH")
    if win_api.read_value(winreg.HKEY_LOCAL_MACHINE, win_api.RUNNING, "") is not None:
        left.append("registry")
    return left


def uninstall(*args):
    # A copy of the script's folder is not needed: Windows reads the script before it runs it.
    return sh([*SHELL, "-File", PROGRAM + r"\uninstall.ps1", *args], timeout=400)


def without_path(state):
    return {k: v for k, v in state.items() if k != "variable Path"}


def test_upgrade_and_uninstall(before, net, path):
    print("== upgrade and uninstall", flush=True)

    def names():
        return [r["name"] for r in json.loads(px("list --json"))]
    listing = names()
    px("guard on --no-trial")
    old, old_dns = pid(), pid("proxyctl-dns")
    install()
    check("upgrade: guard stays on, with the new code", is_on()["on"] and wait_for(
        lambda: is_on()["dns"], 15) and pid("proxyctl-dns") not in (None, old_dns), is_on())
    closed("upgrade: the kill list is closed")
    check("upgrade: the core was restarted", pid() not in (None, old), (old, pid()))
    check("upgrade: the connections are kept and traffic flows", names() == listing
          and wait_for(via, 10) is not None, (listing, names(), via()))
    code, out = uninstall("-KeepSettings")
    check("uninstall -KeepSettings", code == 0 and os.path.exists(DATA + r"\lib\state.json")
          and not there("proxyctl-core") and not os.path.exists(PROGRAM), out)
    same("the tools' settings are as before", without_path(touched()), without_path(before))
    back("uninstall with guard on", net)
    install()
    px("apply")
    check("installed again with the kept settings", running() and wait_for(via, 10) is not None)
    px("tools on")
    px("guard try 300")
    closed("guard with the kept settings")
    code, out = uninstall()
    check("uninstall", code == 0, out)
    show(out)
    same("the tools' settings are as before the first install", without_path(touched()),
         without_path(before))
    check("PATH is as before the first install", environment()["Path"] == path,
          (environment()["Path"], path))
    check("nothing is left", gone() == [], gone())
    back("uninstall during a trial", net)
    check("nothing listens any more", via() is None)


def main():
    # Started by PowerShell 7, whose modules Windows PowerShell cannot use.
    os.environ["PSModulePath"] = environment()["PSModulePath"][0]
    if os.name != "nt" or not win_api.is_admin() or os.environ.get("CI") != "true":
        print("only for an administrator on a throwaway Windows (see the top of this file)",
              file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(sh(["cmd", "/c", "ver"])[1].strip(), os.environ.get("PROCESSOR_ARCHITECTURE"))
    path = environment()["Path"]
    server = None
    try:
        server = start_upstream(sys.argv[1])
        test_install()
        test_core()
        test_routes()
        test_updates()
        test_v2rayn()
        net = test_guard()
        before = test_tools()
        test_upgrade_and_uninstall(before, net, path)
    except Exception as e:   # noqa: BLE001 - the logs below say why
        FAILED.append(f"stopped by {type(e).__name__}")
        traceback.print_exc()
    finally:
        sys.stderr.flush()
        if FAILED:
            guard_logs()
            print("--- services\n" + ps("Get-Service proxyctl-* | Out-String"))
            for f in (CORE_LOG, WORK + r"\up\xray.out"):
                print(f"--- {f}\n{(read(f) or b'').decode(errors='replace')[-2500:]}")
        if server:
            server.kill()
    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
