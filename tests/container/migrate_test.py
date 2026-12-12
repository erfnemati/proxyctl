#!/usr/bin/env python3
"""migrate end to end, in a fresh client container: a synthetic install of the earlier scripts
(the old Xray manager's files and xray.service with the real Xray, the guard stand-in from
tests/fixtures/legacy with its table, DNS and DoH running, the old tools' files), then the
package, `migrate plan` (must find no unknown difference and change nothing), `run` and
`rollback` by hand, `run` and the trial running out, a new core that does not start (the old
setup must come back by itself), and `run`, `keep`, `finish`.

proxyctl is called as /usr/bin/proxyctl: the old manager's stand-in is /usr/local/sbin/proxyctl
until the run moves it aside. Every check prints PASS or FAIL; the exit status is the number
of failures."""
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, "/src")
sys.path.insert(0, "/src/src")
from client_test import FAILED, UP, check, sh, up, via  # noqa: E402
from tests.unit import legacy_tree  # noqa: E402

from proxyctl import cores, settings  # noqa: E402
from proxyctl.migrate import convert, legacy  # noqa: E402
from proxyctl.platform.base import Paths  # noqa: E402

P = "/usr/bin/proxyctl --no-color"
DIST = "/tmp/dist"
WATCH = ["/etc/environment", "/etc/apt/apt.conf.d/95old-proxy", "/etc/profile.d/old-proxy.sh",
         "/etc/sudoers.d/old-proxy", "/etc/ssh/ssh_config.d/old-proxy.conf",
         "/etc/systemd/system/docker.service.d/old-proxy.conf", "/etc/gitconfig",
         "/usr/local/sbin/proxyctl", "/usr/local/sbin/netguard", "/usr/local/sbin/use-proxy",
         "/usr/local/bin/check-proxy", "/usr/local/etc/xray/proxy.json",
         "/usr/local/etc/xray/config.json", "/etc/NetworkManager/conf.d/90-netguard.conf",
         "/etc/netguard/netguard.conf", "/etc/resolv.conf"]


def pc(args, rc=0, timeout=300):
    code, out = sh(f"{P} {args}", timeout=timeout)
    if code != rc:
        check(f"proxyctl {args} -> exit {rc}", False, out)
    return out


def digest(paths):
    out = {}
    for p in paths:
        try:
            with open(p, "rb") as f:
                out[p] = hashlib.sha256(f.read()).hexdigest()[:12]
        except FileNotFoundError:
            out[p] = None
    return out


def active(unit):
    return sh(f"systemctl is-active --quiet {unit}")[0] == 0


def table(name):
    return sh(f"nft list table inet {name}")[0] == 0


def direct(user):
    return sh(f"runuser -u {user} -- curl -sS -f --noproxy '*' --max-time 5 -o /dev/null "
              f"{UP}/ip")[0] == 0


def wait_for(fn, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(1)
    return fn()


def install_package():
    sh("rm -f /usr/local/bin/proxyctl")
    code, out = sh(f"python3 /src/tools/build_deb.py --out {DIST}")
    deb = out.strip().splitlines()[-1]
    code, out = sh("DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Path=/usr/local/sbin:"
                   f"/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin install {deb}", timeout=300)
    return check("package installed", code == 0, out)


def old_setup():
    """The earlier scripts' install, running."""
    sh("useradd --system --no-create-home --shell /usr/sbin/nologin xray")
    link_list = [x for x in up("/links.txt").split() if not x.endswith("#dead")][:4]
    state = legacy_tree.proxy_state_from_links(link_list)
    state["connections"][0]["name"] = "up-vless"
    with open("/etc/resolv.conf") as f:
        resolv = f.read()
    legacy_tree.build("/", state, config={}, xray_binary="/opt/proxyctl-test/xray",
                      applied=False, mode="off",
                      guard_vars={"iran_dns": "auto", "remote_dns": "198.51.100.10=doh.test",
                                  "direct_geosite": "ir"})
    with open("/var/lib/netguard/resolv.conf.orig", "w") as f:
        f.write(resolv)
    with open("/etc/netguard/netguard.conf", "a") as f:
        f.write('KILL_DOMAINS="$KILL_DOMAINS ai.test"\nDIRECT_DOMAINS="$DIRECT_DOMAINS '
                'proxyctl-test-net"\n')
    # the old manager rendered config.json; its output equals proxyctl's for the same inputs
    lg = legacy.find(Paths("/"))
    res = convert.convert(lg)
    cfg = cores.get("xray", Paths("/")).render(res.state, settings.Settings())
    with open("/usr/local/etc/xray/config.json", "w") as f:
        json.dump(cfg, f, indent=2)
    sh("chown root:xray /usr/local/etc/xray/config.json; chmod 640 /usr/local/etc/xray/config.json")
    sh("git config --system http.https://github.com/.proxy http://127.0.0.1:10808")
    sh("git config --system http.https://gitlab.com/.proxy http://127.0.0.1:10808")
    with open("/usr/local/share/ca-certificates/proxyctl-test.crt", "w") as f:
        f.write(up("/ca.pem"))
    sh("update-ca-certificates")
    sh("systemctl daemon-reload; systemctl enable xray.service netguard.service; "
       "systemctl start xray.service")
    check("old core up", wait_for(lambda: via() == "198.51.100.10", 15))
    code, out = sh("netguard on")
    check("old guard on", code == 0 and table("netguard") and active("netguard-dns"), out)
    check("old guard: kill name closed for nobody", wait_for(
        lambda: sh("getent hosts ai.test")[0] == 0 and not direct("nobody"), 15))
    check("old guard: xray's user passes", direct("xray"))


def old_is_back(label, before):
    check(f"{label}: old core active", active("xray.service"))
    check(f"{label}: traffic through the old core",
          wait_for(lambda: via() == "198.51.100.10", 15))
    check(f"{label}: new core stopped", not active("proxyctl-core.service"))
    check(f"{label}: old guard table back, new one gone",
          table("netguard") and not table("proxyctl"))
    check(f"{label}: old guard DNS runs", wait_for(lambda: active("netguard-dns"), 10))
    check(f"{label}: new guard DNS stopped", not active("proxyctl-dns"))
    after = digest(WATCH)
    diff = [p for p in WATCH if before[p] != after[p]]
    check(f"{label}: old files back byte for byte", not diff, str(diff))
    check(f"{label}: nobody still blocked from the kill name", not direct("nobody"))
    check(f"{label}: xray enabled again", sh("systemctl is-enabled xray.service")[0] == 0)
    check(f"{label}: old proxyctl first in PATH again",
          sh("command -v proxyctl")[1].strip() == "/usr/local/sbin/proxyctl")


def main():
    if not install_package():
        return 1
    old_setup()
    before = digest(WATCH)

    print("== plan")
    out = pc("migrate plan")
    check("plan: nothing blocks", "nothing blocks the run" in out, out)
    check("plan: no unknown difference", "unknown differences" not in out, out)
    check("plan: changed nothing", digest(WATCH) == before and active("xray.service")
          and table("netguard") and not table("proxyctl"))
    rep = json.loads(pc("migrate plan --json"))
    check("plan report names no server or key", "example-trojan" not in json.dumps(rep)
          and "up.test" not in json.dumps(rep), json.dumps(rep)[:400])
    check("staging is 0700", oct(os.stat("/var/lib/proxyctl/migrate/plan").st_mode & 0o777)
          == "0o700")

    print("== run, then rollback by hand")
    out = pc("migrate run --trial 600")
    check("run: a trial", "this is a trial" in out, out)
    check("run: new core active, old one stopped", active("proxyctl-core.service")
          and not active("xray.service"))
    check("run: traffic through the new core", wait_for(lambda: via() == "198.51.100.10", 15))
    check("run: tables swapped", table("proxyctl") and not table("netguard"))
    check("run: new guard DNS", active("proxyctl-dns") and not active("netguard-dns"))
    check("run: kill name still closed for nobody", wait_for(
        lambda: sh("getent hosts ai.test")[0] == 0 and not direct("nobody"), 15))
    check("run: the new core's user passes", direct("_proxyctl"))
    check("run: tools moved", os.path.exists("/etc/apt/apt.conf.d/95proxyctl")
          and not os.path.exists("/etc/apt/apt.conf.d/95old-proxy")
          and "# BEGIN proxyctl" in open("/etc/environment").read()
          and "# BEGIN old proxy" not in open("/etc/environment").read())
    check("run: proxyctl is the new one in PATH",
          sh("command -v proxyctl")[1].strip() == "/usr/bin/proxyctl")
    code, out = sh("netguard status")
    check("run: netguard is a shim", "proxyctl guard" in out, out)
    st = json.loads(pc("migrate status --json"))
    check("run: status trial", st["phase"] == "trial" and st["seconds_left"] > 500, str(st))
    out = pc("migrate rollback")
    check("rollback by hand", "rolled back" in out, out)
    old_is_back("rollback", before)

    print("== run, and the trial runs out")
    out = pc("migrate run --trial 60")
    check("run 2: a trial", "this is a trial" in out, out)
    check("run 2: new core", active("proxyctl-core.service"))
    check("trial ran out: rolled back by itself", wait_for(
        lambda: json.loads(pc("migrate status --json"))["phase"] == "rolled-back", 100))
    old_is_back("timer", before)

    print("== a new core that does not start")
    real = "/usr/local/bin/xray"
    sh(f"mv {real} {real}.real")
    with open(real, "w") as f:
        f.write('#!/bin/sh\n# test: the copy proxyctl makes does not run, the old one does\n'
                'case "$0" in /var/lib/proxyctl/*) [ "$1" = run ] && [ "$2" = -c ] && exit 1;; '
                'esac\nexec /usr/local/bin/xray.real "$@"\n')
    os.chmod(real, 0o755)
    sh("cp -p /usr/local/bin/xray.real /tmp/xray.real")
    before_fail = digest(WATCH)
    pc("migrate plan")
    out = pc("migrate run --trial 600", rc=1)
    check("failed run says so", "moving the core failed" in out and "put back" in out, out)
    old_is_back("failed run", before_fail)
    st = json.loads(pc("migrate status --json"))
    check("failed run: status rolled back", st["phase"] == "rolled-back", str(st))
    sh(f"mv {real}.real {real}")

    print("== run, keep, finish")
    pc("migrate plan")
    out = pc("migrate run --trial 600")
    check("run 3", "this is a trial" in out, out)
    out = pc("migrate keep")
    check("keep", "kept" in out, out)
    check("keep: no timer",
          not os.path.exists("/run/fake-systemd/proxyctl-migrate-revert.timer.pid"))
    st = json.loads(pc("guard status --json"))
    check("guard on and kept as the old one was", st["on"] and not st["trial"], str(st))
    out = pc("migrate finish")
    check("finish", "removed" in out, out)
    gone = [p for p in ("/usr/local/etc/xray", "/usr/local/bin/xray", "/usr/local/share/xray",
                        "/etc/netguard", "/var/lib/netguard", "/usr/local/sbin/netguard",
                        "/usr/local/sbin/proxyctl.legacy", "/usr/local/sbin/use-proxy",
                        "/usr/local/bin/check-proxy", "/etc/systemd/system/xray.service")
            if os.path.lexists(p)]
    check("finish: old files gone", not gone, str(gone))
    check("finish: traffic", via() == "198.51.100.10")
    check("finish: no copies with keys left", not any(
        os.path.isdir(os.path.join("/var/lib/proxyctl/migrate", d, "files"))
        for d in os.listdir("/var/lib/proxyctl/migrate")))
    names = [c["name"] for c in json.loads(pc("list --json"))]
    check("finish: connections", names[:1] == ["up-vless"] and len(names) == 4, str(names))
    out = pc("migrate rollback", rc=1)
    check("no rollback after finish", "nothing to roll back" in out, out)

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
