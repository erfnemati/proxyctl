"""Guard on Linux: the nftables table, dnsmasq (split DNS, fills the kill sets), dnscrypt-proxy
(DoH through the proxy), resolv.conf and the systemd units."""
import contextlib
import json
import os

from proxyctl import guard
from proxyctl.files import write_atomic
from proxyctl.guard import dnsmasq, doh, units
from proxyctl.guard import env as genv
from proxyctl.guard import plan as gplan
from proxyctl.guard.env import RESOLV_MARK
from proxyctl.guard.system import GuardError, GuardSystem, read_json

NM_RESOLV = "run/NetworkManager/resolv.conf"


# ---------- resolv.conf ----------

def record_resolv(w):
    """Remember /etc/resolv.conf (a file, or a symlink and where it points) once, before guard
    writes its own; `off` puts it back."""
    if os.path.exists(w.resolv_orig) or os.path.exists(w.resolv_link):
        return
    rc = w.paths.resolv_conf
    text = genv.read(rc)
    if text is not None and RESOLV_MARK in text:
        return      # ours already (guard was on when the machine went down): nothing to keep
    os.makedirs(w.dir, exist_ok=True)
    if os.path.islink(rc):
        write_atomic(w.resolv_link, os.readlink(rc), 0o644)
    write_atomic(w.resolv_orig, text or "", 0o644)


def _put_file(path, text):
    """Replace a file's content; in place when it cannot be renamed over (a bind mount)."""
    tmp = path + ".proxyctl.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        if os.path.islink(path):
            os.unlink(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def write_resolv(w, p):
    paths = w.paths
    orig = genv.read(w.resolv_orig) or ""
    nm = genv.read(paths.under(NM_RESOLV)) or ""
    search = []
    for text in (nm, orig):
        for line in text.splitlines():
            parts = line.split()
            if parts and parts[0] == "search":
                search = parts[1:]
        if search:
            break
    lines = [f"{RESOLV_MARK} (proxyctl guard off gives DNS back to the network).",
             "nameserver 127.0.0.1"]
    if p.listen6:
        lines.append("nameserver ::1")
    if search:
        lines.append("search " + " ".join(search))
    lines.append("options edns0 trust-ad")
    _put_file(paths.resolv_conf, "\n".join(lines) + "\n")


def restore_resolv(w):
    """Put the recorded resolv.conf back exactly. Returns a problem text or None."""
    paths = w.paths
    rc = paths.resolv_conf
    link = genv.read(w.resolv_link)
    orig = genv.read(w.resolv_orig)
    if link:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(rc)
        os.symlink(link, rc)
    elif orig is not None:
        nm = genv.read(paths.under(NM_RESOLV)) if (read_json(w.setup) or {}).get("nm") else None
        _put_file(rc, nm or orig)
    else:
        text = genv.read(rc) or ""
        if RESOLV_MARK in text:
            return ("resolv.conf still points at guard's DNS and nothing was recorded to put "
                    f"back; write the network's DNS into {rc} by hand")
        return None
    for path in (w.resolv_link, w.resolv_orig):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
    return None


def _user_or(name, fallback):
    return name if genv.uid_of(name) is not None else fallback


class LinuxGuard(GuardSystem):
    files = (guard.NFT_FILE, dnsmasq.MAIN, dnsmasq.LISTS, doh.FILE)
    private = (guard.NFT_FILE,)
    revert_timer = "systemd-run"
    can_wrap = True
    dns_hint = "journalctl -u proxyctl-dns"
    rules_hint = f"nft delete table inet {gplan.TABLE}"

    def machine(self, env, paths, policy):
        plat = self.platform
        nm = genv.has_nm(plat)
        if policy["dns"]["network_servers"] == "auto":
            env.network_servers = genv.nm_network_dns(plat) if nm else []
            if not env.network_servers:
                env.network_servers = genv.file_network_dns(paths)
        if nm:
            env.active_connections = genv.active_connections(plat)
        for user in ("dnsmasq", "nobody"):
            if genv.uid_of(user) is not None:
                env.dns_user, env.dns_uid = user, genv.uid_of(user)
                break
        else:
            env.dns_user, env.dns_uid = None, None
        env.ntp_uids = [uid for uid in map(genv.uid_of, genv.NTP_USERS) if uid is not None]
        env.ntp_root = genv.uid_of(genv.NTP_ROOT) is not None
        env.ipv6_lo = genv.ipv6_lo()

    def render(self, plan, guard_dir):
        return guard.render_files(plan, guard_dir)

    def check(self, w, files, directory):
        """nft, dnsmasq and dnscrypt-proxy each check their file."""
        plat = self.platform
        main = os.path.join(directory, dnsmasq.MAIN)
        write_atomic(main, files[dnsmasq.MAIN].replace(
            f"conf-file={w.file(dnsmasq.LISTS)}",
            f"conf-file={os.path.join(directory, dnsmasq.LISTS)}"), 0o644)
        if not plat.firewall_check(os.path.join(directory, guard.NFT_FILE)):
            if plat.run(["nft", "--version"])[0] == 127:
                raise GuardError("nft is not installed (apt install nftables)")
            raise GuardError("nft refuses the generated rules; nothing changed")
        rc, _ = plat.run(["dnsmasq", "--test", f"--conf-file={main}"])
        if rc == 127:
            raise GuardError("dnsmasq is not installed (apt install dnsmasq-base)")
        if rc != 0:
            raise GuardError("dnsmasq refuses the generated config; nothing changed")
        rc, _ = plat.run(["dnscrypt-proxy", "-config", os.path.join(directory, doh.FILE),
                          "-check"])
        if rc == 127:
            raise GuardError("dnscrypt-proxy is not installed (apt install dnscrypt-proxy)")
        if rc != 0:
            raise GuardError("dnscrypt-proxy refuses the generated config; nothing changed")

    def plan_of(self, files):
        return gplan.GuardPlan(kill_switch="?", dns_user=_user_or("dnsmasq", "nobody"),
                               listen6="listen-address=::1" in files[dnsmasq.MAIN])

    def while_off(self, w):
        """NetworkManager was told to leave resolv.conf alone (guard setup), so hand its current
        DNS on, as it would itself."""
        rc = w.paths.resolv_conf
        if not (read_json(w.setup) or {}).get("nm"):
            return
        nm = genv.read(w.paths.under(NM_RESOLV))
        if nm and genv.read(rc) != nm and not os.path.islink(rc):
            _put_file(rc, nm)

    def remember(self, w):
        record_resolv(w)

    def load_rules(self, path, boot):
        if not self.platform.firewall_apply(path):
            raise GuardError("nft did not load the rules")

    def _units(self, w, plan):
        """Install the DNS and DoH units; True when one of them changed."""
        plat = self.platform
        a = plat.install_unit(units.DNS, units.dns(w.file(dnsmasq.MAIN),
                                                   plan.dns_user or "nobody"))
        b = plat.install_unit(units.DOH, units.doh(w.file(doh.FILE),
                                                   _user_or("_dnscrypt-proxy", "nobody")))
        return a or b

    def start_dns(self, w, plan, changed, boot):
        """Restart a DNS service only when its file changed (or it is down), then point
        resolv.conf at it."""
        plat = self.platform
        unit_changed = self._units(w, plan)
        if unit_changed or doh.FILE in changed or not plat.is_active(units.DOH):
            plat.service("reset-failed", units.DOH)
            plat.service("restart", units.DOH, no_block=boot)
        if unit_changed or changed & {dnsmasq.MAIN, dnsmasq.LISTS} \
                or not plat.is_active(units.DNS):
            plat.service("reset-failed", units.DNS)
            plat.service("restart", units.DNS, no_block=boot)
        write_resolv(w, plan)

    def dns_ready(self, w):
        return self.platform.is_active(units.DNS)

    def remove_rules(self):
        return self.platform.firewall_remove(gplan.TABLE)

    def give_back(self, w):
        return restore_resolv(w)

    def stop_dns(self, w):
        plat = self.platform
        return [("could not stop proxyctl-dns", lambda: plat.service("stop", units.DNS) or None),
                ("could not stop proxyctl-doh", lambda: plat.service("stop", units.DOH) or None)]

    def boot_unit(self, cmd):
        return units.boot(cmd)

    def keep_at_boot(self, cmd, files):
        plat = self.platform
        plat.install_unit(units.REFRESH, units.refresh(cmd))
        plat.install_unit(units.REFRESH_PATH, units.refresh_path(files))
        if files:
            plat.service("enable", units.REFRESH_PATH)
            plat.service("restart", units.REFRESH_PATH)

    def kill_set_size(self):
        n = 0
        for s in ("kill4", "kill6"):
            rc, out = self.platform.run(["nft", "-j", "list", "set", "inet", gplan.TABLE, s])
            if rc != 0:
                return None
            try:
                for item in json.loads(out).get("nftables", []):
                    n += len((item.get("set") or {}).get("elem") or [])
            except ValueError:
                return None
        return n

    def dns_state(self):
        return self.platform.is_active(units.DNS), self.platform.is_active(units.DOH)

    def direct_works(self, host, port):
        connect = ("import socket, sys\n"
                   "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)\n"
                   "s.close()\n")
        rc, _ = self.platform.run(["runuser", "-u", "nobody", "--", "python3", "-I", "-c", connect,
                                   host, str(port)], timeout=15)
        return rc == 0

    def setup(self, ctx, policy):
        from proxyctl.guard import setup
        return setup.setup(ctx, policy)

    def teardown(self, ctx):
        from proxyctl.guard import setup
        return setup.teardown(ctx)
