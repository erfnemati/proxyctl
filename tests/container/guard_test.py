#!/usr/bin/env python3
"""Guard end to end, inside the client container, after client_test.py (it needs the core and
the connections that test leaves). Covers: a trial that runs out (back to off, then back to the
kept rules), keep, `on` with new settings starting a trial, revert, both kill-switch modes (a
normal user is rejected, the core's user passes, the kill set fills on lookup through DoH over
the proxy), DNS rules and kill entries applying directly, `off` with a broken config and state,
and boot. Every check prints PASS or FAIL; the exit status is the number of failures."""
import json
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_test import FAILED, UP, check, px, sh, up, via  # noqa: E402

CONFIG = "/etc/proxyctl/config.toml"
STATE = "/var/lib/proxyctl/state.json"
GUARD = "/var/lib/proxyctl/guard"
BASE = None


def write_config(extra_guard=""):
    with open(CONFIG, "w") as f:
        f.write(BASE + f"""
[guard]
trial_seconds = 60
{extra_guard}
[dns]
doh = [{{ ip = "198.51.100.10", name = "doh.test" }}]
""")


def up_proxy(path):
    """Ask the upstream through the proxy (its address may be in the kill set)."""
    return via(url=UP + path)


def direct(user, url=f"{UP}/ip"):
    """True if `user` reaches url without the proxy."""
    code, _ = sh(f"runuser -u {user} -- curl -sS -f --noproxy '*' --max-time 5 -o /dev/null {url}")
    return code == 0


def status():
    return json.loads(px("guard status --json"))


def table():
    return sh("nft list table inet proxyctl")[0] == 0


def resolv():
    with open("/etc/resolv.conf") as f:
        return f.read()


def kill_set():
    return sh("nft list set inet proxyctl kill4")[1]


def wait_for(fn, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(1)
    return fn()


def main():
    global BASE
    with open(CONFIG) as f:
        BASE = f.read().split("\n[guard]")[0]    # what client_test wrote (also on a rerun)
    orig_resolv = resolv()
    with open("/usr/local/share/ca-certificates/proxyctl-test.crt", "w") as f:
        f.write(up("/ca.pem"))
    sh("update-ca-certificates")
    write_config()
    px("use first")
    if "ai.test" not in px("guard kill list"):
        px("guard kill add domain:ai.test")
    if "proxyctl-test-net" not in px("dns list"):
        px("dns add domain:proxyctl-test-net --via network")   # Docker's DNS knows these
    check("kill add while off only saves", not table() and "ai.test" in px("guard kill list"))
    check("off: nobody goes out directly", direct("nobody"))

    print("== a trial that runs out goes back to off")
    out = px("guard try 20")
    check("try says trial", "goes back by itself in 20 s" in out, out)
    check("try ends with checks", "ok    ai.test resolves" in out
          and "ok    direct connections to ai.test are blocked" in out
          and "ok    the proxy works" in out, out)
    st = status()
    check("status: on, trial", st["on"] and st["trial"] and st["trial"]["timer"], str(st))
    check("the kill set filled on lookup", "198.51.100.10" in kill_set(), kill_set())
    seen = json.loads(up_proxy("/seen") or "[]")
    check("DoH went through the proxy", ["198.51.100.10", "doh ai.test"] in seen, str(seen[-5:]))
    check("domains: nobody is rejected for a kill address", not direct("nobody"))
    check("domains: root too", not direct("root"))
    check("domains: the core's user passes", direct("_proxyctl"))
    check("domains: through the proxy works", via() == "198.51.100.10")
    check("resolv.conf points at guard", "nameserver 127.0.0.1" in resolv(), resolv())
    code, out = sh("getent hosts proxyctl-test-upstream.proxyctl-test-net")
    check("network names resolve on the network's DNS", code == 0 and "198.51.100.10" in out, out)
    out = px("dns which x.ai.test")
    check("dns which: kill list", "DoH through the proxy" in out and "kill list" in out, out)
    check("trial ran out: off again", wait_for(lambda: not status()["on"], 30), str(status()))
    check("table gone", not table())
    check("resolv.conf back exactly", resolv() == orig_resolv, resolv())
    check("nobody goes out directly again", direct("nobody"))
    check("boot mode still off", status()["boot"] == "off")

    print("== keep")
    px("guard try 120")
    out = px("guard keep")
    st = status()
    check("keep: on, no trial, boot on", st["on"] and not st["trial"] and st["boot"] == "on"
          and "kept" in out, str(st))
    check("last-good written", os.path.exists(f"{GUARD}/last-good/ruleset.nft"))
    check("timer stopped", not os.path.exists("/run/fake-systemd/proxyctl-guard-revert.timer.pid"))

    print("== new settings: on starts a trial; revert goes back to the kept rules")
    write_config('kill_switch = "all"')
    out = px("guard on")
    check("on with new settings is a trial", "this is a trial" in out, out)
    check("all: nobody is rejected", not direct("nobody"))
    check("all: root is rejected", not direct("root"))
    check("all: the core's user passes", direct("_proxyctl"))
    check("all: through the proxy works", via() == "198.51.100.10")
    code, out = sh("runuser -u nobody -- getent hosts proxyctl-test-upstream.proxyctl-test-net")
    check("all: a network DNS rule still resolves", code == 0, out)
    out = px("dns which other.example")
    check("all: other names go through DoH", "DoH through the proxy" in out, out)
    check("status says all", status()["kill_switch"] == "all")
    out = px("guard revert")
    check("revert: back to the kept rules", "kept rules are on" in out, out)
    st = status()
    check("kept rules on again (domains)", st["on"] and st["kill_switch"] == "domains"
          and not st["trial"], str(st))
    check("the kill set outlived the change of rules", "198.51.100.10" in kill_set()
          and not direct("nobody"))
    check("status notes the changed settings", "settings in config.toml changed"
          in px("guard status"))

    print("== a trial over kept rules that runs out goes back to the kept rules, not off")
    px("guard try 12")
    check("trial on (all)", status()["kill_switch"] == "all")
    check("back to the kept rules", wait_for(lambda: status()["trial"] is None, 30)
          and status()["on"] and status()["kill_switch"] == "domains", str(status()))
    write_config()

    print("== DNS rules and kill entries apply directly")
    out = px("guard kill add domain:more.test")
    with open(f"{GUARD}/dnsmasq.conf") as f:
        conf = f.read()
    check("kill add applies", "server=/more.test/127.0.0.1#5300" in conf, out)
    with open(f"{GUARD}/kept.json") as f:
        check("and is kept", "domain:more.test" in json.load(f)["kill"])
    px("dns add domain:lan.test --via network")
    out = px("dns which x.lan.test")
    check("dns rule applies", "127.0.0.11" in out, out)
    out = px("dns add full:lan.test --via proxy", rc=1)
    check("a second rule for the same name is refused", "already names it" in out, out)
    px("dns remove 2")
    px("guard kill remove 2")

    print("== off with a broken config and state")
    shutil.copy(CONFIG, CONFIG + ".bak")
    shutil.copy(STATE, STATE + ".bak")
    with open(CONFIG, "w") as f:
        f.write("this is [ not toml\n")
    with open(STATE, "w") as f:
        f.write("{ broken\n")
    out = px("guard off")
    check("off works", "guard is off" in out, out)
    check("table gone", not table())
    check("resolv.conf back", resolv() == orig_resolv)
    check("DNS stopped", sh("systemctl is-active --quiet proxyctl-dns")[0] != 0)
    px("guard on", rc=1)
    os.replace(CONFIG + ".bak", CONFIG)
    os.replace(STATE + ".bak", STATE)

    print("== boot")
    out = px("guard boot")
    check("boot with mode on: the kept rules", "kept rules are on" in out and status()["on"], out)
    check("DNS comes up", wait_for(lambda: sh("systemctl is-active --quiet proxyctl-dns")[0]
                                   == 0, 10))
    px("guard disable")
    out = px("guard boot")
    check("boot after disable: off", "off at boot" in out and not status()["on"], out)
    check("resolv.conf back at the end", resolv() == orig_resolv)

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
