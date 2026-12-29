#!/usr/bin/env python3
"""The Debian package end to end, in a fresh client container: build two versions with
tools/build_deb.py, install, set up the core, connections, guard and tools, upgrade (guard
stays on, the core restarts only when it ran), bundle, remove (tools and guard off, DNS back,
config kept), purge (everything gone), and a clean machine set up from the bundle alone.

The image's /usr/local/bin/proxyctl (proxyctl from /src) is removed first, so only the
packaged one runs. Every check prints PASS or FAIL; the exit status is the number of failures."""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_test import FAILED, UP, XRAY, check, px, sh, up, via  # noqa: E402

DIST = "/tmp/dist"
CONFIG = "/etc/proxyctl/config.toml"


def build(version=None):
    code, out = sh(f"python3 /src/tools/build_deb.py --out {DIST}"
                   + (f" --version {version}" if version else ""))
    if not check(f"build {version or 'current'}", code == 0, out):
        sys.exit(1)
    return out.strip().splitlines()[-1]


def apt(args):
    # apt gives maintainer scripts PATH=/usr/sbin:/usr/bin:/sbin:/bin; the image's stand-in
    # systemctl and systemd-run are in /usr/local/bin.
    return sh("DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Path="
              f"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin {args}", timeout=300)


def installed_version():
    code, out = sh("dpkg-query -W -f '${Version} ${db:Status-Status}' proxyctl")
    return out.strip() if code == 0 else ""


def core_pid():
    try:
        with open("/run/fake-systemd/proxyctl-core.service.pid") as f:
            pid = f.read().strip()
    except FileNotFoundError:
        return None
    return pid if os.path.exists(f"/proc/{pid}") else None


def timer():
    return sh("systemctl is-enabled --quiet proxyctl-update.timer")[0] == 0


def table():
    return sh("nft list table inet proxyctl")[0] == 0


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return None


def direct(user):
    return sh(f"runuser -u {user} -- curl -sS -f --noproxy '*' --max-time 5 -o /dev/null "
              f"{UP}/ip")[0] == 0


def write_config(guard=True):
    os.makedirs("/etc/proxyctl", exist_ok=True)
    text = f"""[core]
probe_url = "{UP}/generate_204"
probe_interval = "10s"
speed_url = "{UP}/speed"
releases = "{UP}/repos/XTLS/Xray-core/releases"

[update]
self_releases = "{UP}/repos/example/proxyctl/releases"
"""
    if guard:
        text += """
[guard]
trial_seconds = 60

[dns]
doh = [{ ip = "198.51.100.10", name = "doh.test" }]
"""
    with open(CONFIG, "w") as f:
        f.write(text)
    os.chmod(CONFIG, 0o600)


def main():
    sh("rm -f /usr/local/bin/proxyctl")
    # The slim image tells dpkg to leave out man pages and docs; a normal system installs them.
    sh("sed -i '/usr\\/share\\/man/d; /path-exclude \\/usr\\/share\\/doc\\/\\*$/d' "
       "/etc/dpkg/dpkg.cfg.d/docker")
    orig_resolv = read("/etc/resolv.conf")
    orig_env = read("/etc/environment")
    v1 = build()
    v2 = build("9.9.9")    # newer than whatever the current version is

    print("== install")
    code, out = apt(f"install {v1}")
    check("apt install", code == 0, out)
    check("installed", installed_version().endswith(" installed"), installed_version())
    check("proxyctl from the package", sh("command -v proxyctl")[1].strip() == "/usr/bin/proxyctl")
    check("version", px("version").startswith("proxyctl "))
    check("man pages", all(sh(f"man -w {p}")[0] == 0 for p in
                           ("proxyctl", "proxyctl-guard", "proxyctl-bundle", "proxyctl-migrate")))
    doc = "/usr/share/doc/proxyctl"
    check("the guides, next to README", all(os.path.exists(f"{doc}/{p}") for p in (
        "README.md", "CHANGELOG.md", "copyright", "docs/guard.md", "docs/install.md",
        "docs/troubleshooting.md")))
    readme = read(f"{doc}/README.md") or ""
    links = [x.split("#")[0] for x in re.findall(r"\]\((docs/[^)\s]+)\)", readme)]
    check("README's links to docs/ work offline", links and all(
        os.path.exists(f"{doc}/{x}") for x in links), str(links))
    check("completions", all(os.path.exists(p) for p in (
        "/usr/share/bash-completion/completions/proxyctl",
        "/usr/share/zsh/vendor-completions/_proxyctl",
        "/usr/share/fish/vendor_completions.d/proxyctl.fish")))
    code, out = sh("bash -c 'source /usr/share/bash-completion/bash_completion; "
                   "source /usr/share/bash-completion/completions/proxyctl; "
                   "COMP_WORDS=(proxyctl gu); COMP_CWORD=1; _proxyctl 2>/dev/null || "
                   "true; echo ${COMPREPLY[@]}'")
    check("bash completion from the package", "guard" in out, out)
    check("system user", sh("id -u _proxyctl")[0] == 0)
    check("directories", os.path.isdir("/etc/proxyctl") and os.path.isdir("/var/lib/proxyctl"))
    check("nothing turned on", not table() and core_pid() is None
          and read("/etc/resolv.conf") == orig_resolv)
    check("help hides the package hook", "package-hook" not in px("--help"))
    check("byte-compiled", sh("find /usr/share/proxyctl -name '*.pyc' | head -1")[1].strip() != "")

    print("== set up on the package")
    write_config()
    out = px("core install")
    check("core install", f"none -> {XRAY}" in out, out)
    px("add -", input=up("/links.txt"))
    px("use up-vless")
    check("traffic through the core", via() == "198.51.100.10")
    code, out = sh("systemd-analyze verify /etc/systemd/system/proxyctl-core.service")
    print(f"note: systemd-analyze verify exit {code}: {out.strip()[:300]}")
    check("the unit's man page is found", "proxyctl(8)" not in out, out)
    with open("/usr/local/share/ca-certificates/proxyctl-test.crt", "w") as f:
        f.write(up("/ca.pem"))
    sh("update-ca-certificates")
    px("guard kill add domain:ai.test")
    px("dns add domain:proxyctl-test-net --via network")
    out = px("guard on --no-trial")
    check("guard on", table() and json.loads(px("guard status --json"))["on"], out)
    out = px("tools on apt shell")
    check("tools on", "proxyctl" in (read("/etc/environment") or "")
          and os.path.exists("/etc/apt/apt.conf.d/95proxyctl"), out)

    print("== upgrade while everything runs")
    before_state = json.loads(read("/var/lib/proxyctl/state.json"))
    pid = core_pid()
    code, out = apt(f"install {v2}")
    check("apt install the new version", code == 0 and installed_version().startswith("9.9.9 "),
          out)
    check("postinst said what it did", "core: core restarted" in out
          and "guard: guard refreshed" in out, out)
    check("core restarted (it ran)", core_pid() not in (None, pid), f"{pid} -> {core_pid()}")
    check("guard stayed on", table() and json.loads(px("guard status --json"))["on"])
    check("guard's DNS runs", sh("systemctl is-active --quiet proxyctl-dns")[0] == 0)
    check("traffic after the upgrade", via() == "198.51.100.10")
    after = json.loads(read("/var/lib/proxyctl/state.json"))
    check("state kept", after["connections"] == before_state["connections"])
    check("the timer for automatic updates", "automatic updates: daily (geo, subs)" in out
          and timer(), out)
    check("tools still on", "proxyctl" in (read("/etc/environment") or ""))

    print("== an upgrade does not start a stopped core")
    sh("systemctl stop proxyctl-core")
    code, out = apt(f"install --reinstall {v2}")
    check("reinstall", code == 0, out)
    check("stopped core stays stopped", core_pid() is None)
    px("apply")
    check("apply starts it again", core_pid() is not None and via() == "198.51.100.10")

    print("== proxyctl updates itself")
    # apt that proxyctl runs needs the stand-ins as well
    with open("/etc/apt/apt.conf.d/99test", "w") as f:
        f.write('DPkg::Path "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";\n')
    check("no release yet", "there is no release yet" in px("update self"))
    up("/control/self?v=badsum")
    out = px("update self", rc=1)
    check("a bad checksum is refused", "checksum mismatch" in out
          and installed_version().startswith("9.9.9 "), out)
    up("/control/self?v=good")
    px("update auto off")
    pid = core_pid()
    out = px("update self")
    check("update self", "9.9.9 -> 9.9.10" in out and installed_version().startswith("9.9.10 "),
          out)
    check("the core restarted and carries traffic", core_pid() not in (None, pid)
          and via() == "198.51.100.10")
    check("guard stayed on", table() and json.loads(px("guard status --json"))["on"])
    check("automatic updates stay off", not timer())
    check("nothing newer", "9.9.10 is the latest" in px("update self"))
    px("update auto on")
    check("and on again", timer())
    os.unlink("/etc/apt/apt.conf.d/99test")
    code, out = apt(f"install --allow-downgrades {v2}")
    check("back to the version before by hand", installed_version().startswith("9.9.9 "), out)

    print("== bundle")
    out = px(f"bundle create /tmp/b.tar --deb {v2} --with-connections")
    check("bundle create", "bundle written" in out and "connections: 5" in out, out)
    check("bundle is 0600", oct(os.stat("/tmp/b.tar").st_mode & 0o777) == "0o600")
    code, out = sh("tar -tf /tmp/b.tar")
    check("bundle holds the deb, core and geo files", os.path.basename(v2) in out
          and "core/Xray-linux-64.zip" in out and "geo/geosite.dat" in out, out)

    print("== remove")
    code, out = apt("remove proxyctl")
    check("apt remove", code == 0 and "config-files" in installed_version(),
          out + installed_version())
    check("tools off: /etc/environment as before", read("/etc/environment") == orig_env,
          read("/etc/environment"))
    check("tools off: apt", not os.path.exists("/etc/apt/apt.conf.d/95proxyctl"))
    check("guard off: table gone", not table())
    check("guard off: resolv.conf back", read("/etc/resolv.conf") == orig_resolv)
    check("guard's DNS stopped", sh("systemctl is-active --quiet proxyctl-dns")[0] != 0)
    check("core stopped", core_pid() is None)
    check("no automatic updates", not timer())
    check("nobody goes out directly", direct("nobody"))
    check("config and state kept", os.path.exists(CONFIG)
          and os.path.exists("/var/lib/proxyctl/state.json"))
    check("program gone", not os.path.exists("/usr/bin/proxyctl"))

    print("== purge")
    code, out = apt("purge proxyctl")
    check("apt purge", code == 0, out)
    check("settings and state gone", not os.path.exists("/etc/proxyctl")
          and not os.path.exists("/var/lib/proxyctl"))
    check("units gone", sh("ls /etc/systemd/system/proxyctl-* 2>/dev/null")[1].strip() == "")
    check("system user gone", sh("id -u _proxyctl")[0] != 0)
    check("package gone", installed_version() in ("", " not-installed"), installed_version())

    print("== a clean machine from the bundle")
    code, out = sh("cd /tmp && rm -rf fromb && mkdir fromb && cd fromb && tar -xf /tmp/b.tar "
                   f"{os.path.basename(v2)} && ls")
    check("the deb comes out of the bundle", code == 0, out)
    code, out = apt(f"install /tmp/fromb/{os.path.basename(v2)}")
    check("install from the bundle's deb", code == 0, out)
    write_config(guard=False)
    out = px("bundle apply /tmp/b.tar")
    check("bundle apply", "connections: 5 taken" in out and XRAY in out, out)
    time.sleep(1)
    check("traffic after bundle apply", via() == "198.51.100.10", px("status"))
    names = [r["name"] for r in json.loads(px("list --json"))]
    check("same connections", names[:4] == ["up-vless", "up-vmess", "up-trojan", "up-ss"],
          str(names))
    apt("purge proxyctl")

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
