#!/usr/bin/env python3
"""Setup B end to end, inside the client container, after client_test.py: v2rayN's profiles
mirrored (sync) and imported once from a database built from the schema-only fixture with
made-up rows that point at the fake upstream. Every check prints PASS or FAIL; the exit status
is the number of failures."""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, "/src")
from client_test import FAILED, carried_by, check, px, sh, via  # noqa: E402
from tests.unit import v2rayn_db as vdb  # noqa: E402

DB = "/root/v2rayN/guiConfigs/guiNDB.db"
UUID = "11111111-2222-3333-4444-555555555555"


def rows():
    return [
        vdb.profile("r-vmess", 1, "v2-vmess", "198.51.100.10", 10002, UUID, Network="ws",
                    Path="/vm", Security="auto"),
        vdb.profile("r-ss", 3, "v2-ss", "up.test", 10004, "example-ss", Security="aes-128-gcm"),
        vdb.profile("r-trojan", 6, "v2-trojan", "up.test", 10003, "example-trojan",
                    StreamSecurity="none"),
        vdb.profile("r-hy2", 7, "v2-hy2", "198.51.100.10", 443, "x"),
    ]


ORDER = ["r-ss", "r-vmess", "r-trojan", "r-hy2"]


def core_pid():
    return sh("cat /run/fake-systemd/proxyctl-core.service.pid")[1].strip()


def main():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    sh("systemctl start proxyctl-core")
    if "198.51.100.10/32 -> up-trojan" in px("route list"):
        px("route remove 1")      # client_test's route would carry every request below
    vdb.build(DB, rows(), order=ORDER)

    print("== source add --sync")
    out = px(f"source add v2rayn --sync --db {DB}")
    check("mirrored", "source v2rayn: 2 connections" in out
          and "already there as up-trojan" in out and "hysteria2" in out, out)
    check("path unit installed", os.path.exists("/etc/systemd/system/proxyctl-source-v2rayn.path"))
    check("listed as a source", "source v2rayn (2)" in px("list"))
    px("use v2-ss")
    check("traffic through a mirrored connection", carried_by(lambda: via()) == ["in-ss"])
    px("pin add 10812 v2-vmess")
    check("pin on a mirrored connection", carried_by(lambda: via(port=10812)) == ["in-vmess"])

    print("== v2rayN changes its profiles")
    new = rows()
    new[1]["Remarks"] = "v2-ss-new"
    del new[0]
    new.append(vdb.profile("r-socks", 4, "v2-socks", "192.0.2.9", 1080, "pw", Security="u"))
    vdb.build(DB, new, order=ORDER + ["r-socks"])
    out = px("source sync --dry-run")
    check("dry run says what would change", "renamed: v2-ss -> v2-ss-new" in out
          and "dry run" in out and "v2-vmess" in px("list"), out)
    out = px("source sync")
    check("sync: rename, remove, pin closed", "renamed: v2-ss -> v2-ss-new" in out
          and "removed: v2-vmess" in out and "unpinned port 10812" in out, out)
    check("use followed the rename", "active: v2-ss-new" in px("status"))
    check("traffic still through it", carried_by(lambda: via()) == ["in-ss"])

    print("== v2rayN saves only test results: nothing restarts")
    pid = core_pid()
    db = sqlite3.connect(DB)
    db.execute('UPDATE ProfileExItem SET Delay = 999')
    db.commit()
    db.close()
    out = px("source sync")
    check("no change", "no change" in out and core_pid() == pid, out)

    print("== safety")
    vdb.build(DB, [rows()[3]])
    out = px("source sync", rc=1)
    check("a database with nothing usable changes nothing", "nothing changed" in out
          and "v2-ss-new" in px("list"), out)
    with open(DB, "w") as f:
        f.write("garbage")
    out = px("source sync", rc=1)
    check("an unreadable database changes nothing", "cannot be read" in out, out)
    vdb.build("/root/copy.db", new, order=ORDER)
    code, out = sh("proxyctl source sync v2rayn --db - < /root/copy.db")
    check("sync from stdin (a copy piped over ssh)", code == 0 and "no change" in out, out)
    os.unlink("/root/copy.db")

    print("== import once, with a subscription")
    vdb.build(DB, [vdb.profile("r-sub", 6, "in-sub", "up.test", 10003, "example-trojan",
                               Subid="s1", IsSub=1)],
              subs=[{"Id": "s1", "Remarks": "v2sub", "Url": "http://198.51.100.10:8080/sub/json",
                     "Enabled": 1}])
    out = px(f"source import v2rayn --db {DB} --name once")
    check("import: the subscription is taken, the duplicate server skipped",
          "subscriptions (proxyctl updates them from now on): v2sub" in out
          and "already there as up-trojan" in out, out)
    out = px("sub update v2sub")
    check("proxyctl updates the imported subscription", "json-a" in px("list"), out)
    px("sub remove v2sub")
    px("source remove once")

    print("== source remove")
    vdb.build(DB, new, order=ORDER)
    px("use auto")
    out = px("source remove v2rayn")
    check("removed with its connections", "removed source v2rayn and its 1 connections" in out
          and "v2-ss-new" not in px("list"), out)
    check("path unit removed",
          not os.path.exists("/etc/systemd/system/proxyctl-source-v2rayn.path"))
    check("core still running", via() == "198.51.100.10")

    print(f"== {len(FAILED)} failed" + (": " + ", ".join(FAILED) if FAILED else ""))
    return min(len(FAILED), 100)


if __name__ == "__main__":
    sys.exit(main())
