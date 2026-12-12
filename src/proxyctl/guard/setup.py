"""`guard setup` and `guard teardown`: the system hooks guard needs.

- NetworkManager: told to leave resolv.conf alone (guard writes it while on and puts the
  original back when off), a dispatcher hook that runs `guard refresh` on network changes, and
  a firewall mark on each listed WireGuard connection (mark_base + its position) so its packets
  are let out. The old marks are kept in setup.json for teardown.
- Without NetworkManager: the DHCP clients' resolv.conf hooks are switched off.
- The boot and refresh units.

Setup warns about what can get in the way: an enabled nftables.service (it flushes every table
at boot), the distribution's own dnscrypt-proxy units, and other programs on port 53.
"""
import json
import os

from proxyctl.guard import apply, units
from proxyctl.guard.env import has_nm, read

NM_CONF = "etc/NetworkManager/conf.d/90-proxyctl.conf"
NM_DISPATCHER = "etc/NetworkManager/dispatcher.d/90-proxyctl"
DHCLIENT_HOOK = "etc/dhcp/dhclient-enter-hooks.d/proxyctl"
DHCPCD_CONF = "etc/dhcpcd.conf"
DHCPCD_LINE = "nohook resolv.conf"


def dispatcher(cmd):
    return f"""#!/bin/sh
# proxyctl guard: rebuild the DNS rules when a connection comes up or goes down, or its DHCP
# lease changes (which DNS is the network's, which VPN is up).
case "$2" in
  up|down|vpn-up|vpn-down|dhcp4-change|dhcp6-change|connectivity-change)
    {cmd} guard refresh -q >/dev/null 2>&1 &
    ;;
esac
exit 0
"""


def warnings(platform):
    out = []
    if platform.is_enabled("nftables.service"):
        out.append("nftables.service is enabled: its /etc/nftables.conf flushes every table at "
                   "boot, guard's included. Disable it if nothing else needs it.")
    for u in ("dnscrypt-proxy.socket", "dnscrypt-proxy.service",
              "dnscrypt-proxy-resolvconf.service"):
        if platform.is_enabled(u) or platform.is_active(u):
            out.append(f"{u} (the distribution's own) is on; guard runs its own, so "
                       f"consider: systemctl disable --now {u}")
    rc, text = platform.run(["ss", "-Hlntup"])
    if rc == 0:
        for line in text.splitlines():
            parts = line.split()
            local = parts[4] if len(parts) > 4 else ""
            if local.endswith(":53") and "dnsmasq" not in line:
                out.append("something else listens on port 53 (" + local + "); guard's DNS "
                           "needs 127.0.0.1:53")
                break
    return out


def _write(path, text, mode):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def setup(ctx, policy):
    """Returns lines to print."""
    paths, plat = ctx.paths, ctx.platform
    w = apply.Where(paths)
    record = apply._read_json(w.setup) or {"files": [], "wireguard": {}}
    lines = [f"warning: {x}" for x in warnings(plat)]
    cmd = " ".join(apply.command(paths))
    nm = has_nm(plat)
    record["nm"] = nm
    if nm:
        for rel, text, mode in ((NM_CONF, "[main]\nrc-manager=unmanaged\n", 0o644),
                                (NM_DISPATCHER, dispatcher(cmd), 0o755)):
            _write(paths.under(rel), text, mode)
            if rel not in record["files"]:
                record["files"].append(rel)
        if plat.run(["nmcli", "general", "reload"])[0] != 0:
            plat.service("restart", "NetworkManager.service")
        lines.append("NetworkManager: leaves resolv.conf to guard; refresh hook installed")
        wg = policy["wireguard"]
        for i, name in enumerate(wg["connections"], 1):
            mark = wg["mark_base"] + i
            rc, cur = plat.run(["nmcli", "-g", "wireguard.fwmark", "connection", "show", name])
            if rc != 0:
                lines.append(f"warning: no NetworkManager connection named {name}")
                continue
            cur = cur.strip()
            record["wireguard"].setdefault(name, cur)
            try:
                same = int(cur or "0", 0) == mark
            except ValueError:
                same = False
            if not same:
                # In hex with 0x: nmcli reads a bare number as hex.
                plat.run(["nmcli", "connection", "modify", name, "wireguard.fwmark",
                          hex(mark)])
                lines.append(f"{name}: firewall mark {mark} (reconnect it if it is up now)")
    else:
        if os.path.isfile(paths.under(DHCPCD_CONF)):
            text = read(paths.under(DHCPCD_CONF)) or ""
            if DHCPCD_LINE not in text.splitlines():
                with open(paths.under(DHCPCD_CONF), "a") as f:
                    f.write(("" if text.endswith("\n") or not text else "\n") + DHCPCD_LINE + "\n")
                record["dhcpcd"] = True
        if os.path.isdir(paths.under("etc/dhcp")):
            _write(paths.under(DHCLIENT_HOOK),
                   "# proxyctl guard owns resolv.conf while it is on\nmake_resolv_conf() { :; }\n",
                   0o644)
            if DHCLIENT_HOOK not in record["files"]:
                record["files"].append(DHCLIENT_HOOK)
        lines.append("no NetworkManager: the DHCP clients leave resolv.conf alone")
    apply.install_boot_units(ctx, policy)
    os.makedirs(w.dir, exist_ok=True)
    with open(w.setup, "w") as f:
        json.dump(record, f, indent=2)
    lines.append("boot unit installed (it turns guard on at boot only after proxyctl guard keep)")
    return lines


def teardown(ctx):
    paths, plat = ctx.paths, ctx.platform
    w = apply.Where(paths)
    if apply.applied(paths):
        raise apply.GuardError("guard is on; turn it off first: proxyctl guard off")
    record = apply._read_json(w.setup) or {"files": [], "wireguard": {}}
    lines = []
    for rel in record.get("files", []):
        try:
            os.unlink(paths.under(rel))
            lines.append(f"removed /{rel}")
        except FileNotFoundError:
            pass
    for name, old in record.get("wireguard", {}).items():
        plat.run(["nmcli", "connection", "modify", name, "wireguard.fwmark", old or "0"])
        lines.append(f"{name}: firewall mark back to {old or 'none'}")
    if record.get("dhcpcd"):
        path = paths.under(DHCPCD_CONF)
        text = read(path) or ""
        kept = [ln for ln in text.splitlines() if ln != DHCPCD_LINE]
        with open(path, "w") as f:
            f.write("\n".join(kept) + ("\n" if kept else ""))
    if record.get("nm"):
        plat.run(["nmcli", "general", "reload"])
    for u in (units.BOOT, units.REFRESH_PATH):
        plat.service("disable", u)
        plat.service("stop", u)
    with_mode = apply.boot_mode(paths)
    try:
        os.unlink(w.setup)
    except FileNotFoundError:
        pass
    if with_mode == "on":
        lines.append("note: guard was kept on; the boot unit is disabled now, so it stays off")
    lines.append("guard's system hooks are removed")
    return lines
