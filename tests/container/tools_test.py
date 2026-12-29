#!/usr/bin/env python3
"""tools and doctor end to end, inside the client container, after client_test.py (it needs the
core and the connections that test leaves). Real apt, git, ssh and sudo are pointed at the
proxy; doctor's proof is the real Xray's own log. Every check prints PASS or FAIL; the exit
status is the number of failures."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_test import FAILED, UP, check, px, sh  # noqa: E402

CONFIG = "/etc/proxyctl/config.toml"
NAME = "http://up.test:8080"
SETTINGS = "/home/alice/.claude/settings.json"
FILES = ["/etc/apt/apt.conf.d/95proxyctl", "/etc/profile.d/proxyctl.sh",
         "/etc/sudoers.d/proxyctl", "/etc/ssh/ssh_config.d/proxyctl.conf"]


def read(path):
    with open(path) as f:
        return f.read()


def doctor(args="", rc=0):
    out = px(f"doctor {args} --json", rc=rc)
    try:
        return {(r["part"], i): r for i, r in enumerate(json.loads(out[:out.rindex("]") + 1]))}
    except ValueError:
        check(f"doctor {args} --json", False, out)
        return {}


def part(results, name):
    return [r for (p, _), r in results.items() if p == name]


def main():
    original = read(CONFIG)
    with open(CONFIG, "w") as f:
        f.write(original + f"""
[tools]
git_hosts = ["{NAME}/"]

[doctor]
shell_url = "{NAME}/generate_204"
apt_url = "{NAME}/apt/file"
git_url = "{NAME}/repo.git"
ssh_host = "up.test"
claude_url = "{NAME}/v1/models"
""")
    environment = read("/etc/environment")
    sh("id alice || useradd -m -s /bin/sh alice")
    sh("runuser -u alice -- mkdir -p /home/alice/.claude")
    sh(f"runuser -u alice -- tee {SETTINGS} >/dev/null", input='{"model": "x"}')

    print("== tools on")
    out = px("tools on --user alice")
    check("tools on", all(f"{n:<12}on" in out for n in ("apt", "shell", "git", "ssh",
                                                         "claude-code"))
          and "docker      skipped" in out, out)
    states = {r["name"]: r["state"] for r in json.loads(px("tools status --user alice --json"))}
    check("status says on", states == {"apt": "on", "shell": "on", "git": "on", "ssh": "on",
                                       "docker": "off", "claude-code": "on"}, str(states))
    code, out = sh(f"env -i PATH=/usr/bin sh -c '. /etc/profile.d/proxyctl.sh; "
                   f"curl -sS -f --max-time 10 {UP}/ip'")
    check("a login shell's variables go through the proxy", out.strip() == "198.51.100.10", out)
    code, out = sh("https_proxy=http://kept.test sudo env")
    check("sudo keeps the variables", "https_proxy=http://kept.test" in out, out)
    check("visudo accepts it all", sh("visudo -c")[0] == 0)
    code, out = sh("apt-config dump")
    check("apt reads its drop-in", 'Acquire::http::Proxy "http://127.0.0.1:10808";' in out)
    code, out = sh("ssh -G up.test")
    check("ssh reads its drop-in", "nc.openbsd -X 5 -x 127.0.0.1:10808" in out, out)
    cfg = json.loads(read(SETTINGS))
    check("claude settings merged", cfg["model"] == "x" and cfg["env"]["HTTPS_PROXY"]
          == "http://127.0.0.1:10808", str(cfg))
    code, out = sh(f"stat -c '%U %a' {SETTINGS}")
    check("still alice's file", out.startswith("alice "), out)

    print("== doctor")
    res = doctor("--user alice")
    for r in res.values():
        print(f"     {r['status']:<5} {r['part']:<12} {r['text']}")
    check("doctor: nothing fails", not [r for r in res.values() if r["status"] == "FAIL"],
          str(list(res.values())))
    for name in ("http", "socks", "apt", "shell", "git", "ssh", "claude-code"):
        check(f"doctor proves {name} by the core's log",
              [r["status"] for r in part(res, name)] == ["ok"]
              and "the core sent" in part(res, name)[0]["text"], str(part(res, name)))
    check("docker is skipped", [r["status"] for r in part(res, "docker")] == ["skip"])
    check("guard is reported off", [r["status"] for r in part(res, "guard")] == ["off"])
    out = px("doctor --tools --user alice")
    check("doctor's text output", "all checks passed" in out and "ok    apt" in out, out)

    print("== doctor: a host that a route sends direct")
    px("route add full:up.test --via direct --at 1")
    res = doctor("--tools --user alice")
    check("sent direct by a route is fine, and says so", part(res, "git")
          and part(res, "git")[0]["status"] == "ok"
          and "direct, as route 1 says" in part(res, "git")[0]["text"], str(part(res, "git")))
    px("route remove 1")

    print("== tools off")
    out = px("tools off")
    check("off", "claude-code off" in out, out)
    check("files gone", not any(os.path.exists(p) for p in FILES))
    check("/etc/environment as before", read("/etc/environment") == environment,
          read("/etc/environment"))
    check("git config clean", sh("git config --system --get-regexp proxy")[1].strip() == "")
    cfg = json.loads(read(SETTINGS))
    check("claude settings: proxy gone, deny rules stay", "env" not in cfg
          and cfg["model"] == "x" and cfg["permissions"]["deny"], str(cfg))
    res = doctor("--tools --user alice")
    check("doctor: all off", {r["status"] for r in res.values()} <= {"off", "skip"},
          str(list(res.values())))

    with open(CONFIG, "w") as f:
        f.write(original)
    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
