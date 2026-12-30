"""The tools on Windows: the machine's environment variables, the user's system proxy, Git for
Windows and the two ssh clients. What was there before is recorded first and put back by `off`;
a value that somebody changed in the meantime stays."""
import ipaddress
import os
import re
import sys

from proxyctl.platform.base import PlatformError
from proxyctl.tools.base import (
    OFF,
    ON,
    STALE,
    Proof,
    Tool,
    ToolError,
    drop,
    fetch_with,
    host_port,
    no_proxy,
    proxy_address,
    proxy_host,
    put,
    read,
    save_record,
    unset_proxy,
)
from proxyctl.tools.git import MacGit
from proxyctl.tools.shell import BEGIN, END, strip_block
from proxyctl.tools.ssh import Ssh, hosts_of, login_command

REG_SZ, REG_DWORD = 1, 4
# Runs a program with what it says and its errors in one output.
BOTH = ("import subprocess, sys; "
        "sys.exit(subprocess.call(sys.argv[1:], stderr=subprocess.STDOUT))")


def _same(have, want):
    return have is not None and want is not None and have[0] == want[0]


class _Values(Tool):
    """A tool that is a few values in the registry. The record has what was there before and what
    `on` wrote."""

    def _record(self, before, ours, **more):
        old = self.record()
        kept = {}
        for name, now in before.items():
            was = (old.get("ours") or {}).get(name)
            # A value that is ours already keeps what was recorded the first time.
            if name in (old.get("before") or {}) and (_same(now, was) or (now is None
                                                                          and was is None)):
                kept[name] = old["before"][name]
            else:
                kept[name] = now
        save_record(self.paths, self.name, {"url": self.url, "before": kept, "ours": ours, **more})

    def _back(self, now):
        """({name: value} to write, [names somebody changed])."""
        record, changes, left = self.record(), {}, []
        ours = record.get("ours") or {}
        for name, old in (record.get("before") or {}).items():
            have = now.get(name)
            if _same(have, ours.get(name)) or (have is None and ours.get(name) is None):
                changes[name] = tuple(old) if old else None
            elif (list(have) if have else None) != old:
                left.append(name)
        return changes, left

    def remember(self):
        return {}                    # turn_on() did it

    @staticmethod
    def _off(left):
        return OFF + (f" (left as it is, somebody changed it: {', '.join(left)})" if left else "")


class WinShell(_Values):
    name = "shell"
    summary = ("HTTP_PROXY, HTTPS_PROXY and NO_PROXY in the system's environment variables (new "
               "terminal windows)")
    systems = ("windows",)

    def _wanted(self):
        return {"HTTP_PROXY": (self.url, REG_SZ), "HTTPS_PROXY": (self.url, REG_SZ),
                "NO_PROXY": (no_proxy(self.ctx.settings), REG_SZ)}

    def state(self):
        have = self.platform.variables()
        if all(_same(have.get(n), v) for n, v in self._wanted().items()):
            return ON, "new terminal windows"
        ours = self.record().get("ours") or {}
        if any(_same(have.get(n), v) for n, v in ours.items()):
            return STALE, "not every variable is set for today's proxy address"
        return OFF, ""

    def turn_on(self):
        wanted = self._wanted()
        self._record(self.platform.variables(), wanted)
        try:
            self.platform.set_variables(wanted)
        except PlatformError as e:
            raise ToolError(str(e)) from None
        return "on (new terminal windows)"

    def turn_off(self):
        changes, left = self._back(self.platform.variables())
        try:
            if changes:
                self.platform.set_variables(changes)
        except PlatformError as e:
            raise ToolError(str(e)) from None
        return self._off(left)

    def prove(self):
        url = self.ctx.settings.doctor.shell_url
        host, port = host_port(url)
        env = {n: v[0] for n, v in self.platform.variables().items() if v}
        status = fetch_with(self.platform, env, url)
        if not status.startswith(("2", "3")):
            return Proof(False, f"a request with the system's variables to {host} got {status}")
        return Proof(True, f"a request with the system's variables got {status}", host, port)


def exceptions(no_proxy_list):
    """NO_PROXY entries as Windows writes them: names and addresses with `*`, no networks."""
    out = []
    for entry in no_proxy_list.split(","):
        try:
            net = ipaddress.ip_network(entry.strip("[]"), strict=False)
        except ValueError:
            if entry.startswith("."):
                out.append("*" + entry)
            else:
                out += [entry] + (["*." + entry] if "." in entry and "*" not in entry else [])
            continue
        if net.version == 6:
            if net.prefixlen == 128:
                out.append(f"[{net.network_address}]")
            continue
        whole = -(-net.prefixlen // 8)          # the numbers of the address that are fixed
        for sub in net.subnets(new_prefix=whole * 8):
            out.append(".".join(str(sub.network_address).split(".")[:whole] + ["*"] * (whole < 4)))
    return list(dict.fromkeys([*out, "<local>"]))


class WinSystemProxy(_Values):
    name = "system-proxy"
    summary = ("the proxy in Windows's Settings (Network & internet, Proxy) of the user at the "
               "desktop, which browsers and most apps use")
    systems = ("windows",)
    NAMES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")

    def _wanted(self):
        return {"ProxyEnable": (1, REG_DWORD), "ProxyServer": (proxy_address(self.ctx.settings),
                                                               REG_SZ),
                "ProxyOverride": (";".join(exceptions(no_proxy(self.ctx.settings))), REG_SZ),
                "AutoConfigURL": None}     # an automatic configuration would win over ours

    def _user(self):
        """(name, SID) of the recorded user, else of the one at the desktop."""
        old = self.record().get("user")
        return tuple(old) if old else self.platform.desktop_user()

    def _values(self, sid):
        return self.platform.user_proxy(sid, self.NAMES)

    def state(self):
        have = self._values(self._user()[1])
        if have is None:
            return OFF, "that user is not signed in"
        want = self._wanted()
        if _same(have["ProxyEnable"], want["ProxyEnable"]) and not have["AutoConfigURL"]:
            if _same(have["ProxyServer"], want["ProxyServer"]):
                return ON, "for " + self._user()[0]
            if _same(have["ProxyServer"], (self.record().get("ours") or {}).get("ProxyServer")):
                return STALE, "set for another proxy address"
        return OFF, ""

    def turn_on(self):
        s = self.ctx.settings
        if not self.platform.port_open(s.proxy.port, proxy_host(s)):
            raise ToolError("nothing listens on the proxy port, so browsers would lose the "
                            "network; not turned on (see: proxyctl status)")
        name, sid = self._user()
        before = self._values(sid)
        if before is None:
            raise ToolError(f"{name} is not signed in, so the proxy settings cannot be changed")
        wanted = self._wanted()
        self._record(before, wanted, user=[name, sid])
        self._set(sid, wanted)
        return f"on (for {name})"

    def _set(self, sid, values):
        try:
            self.platform.set_user_proxy(sid, values)
        except PlatformError as e:
            raise ToolError(str(e)) from None

    def turn_off(self):
        name, sid = self._user()
        now = self._values(sid)
        if now is None:
            raise ToolError(f"{name} is not signed in, so the proxy settings cannot be put back; "
                            "sign in as that user and try again")
        changes, left = self._back(now)
        if changes:
            self._set(sid, changes)
        return self._off(left)

    def prove(self):
        url = self.ctx.settings.doctor.shell_url
        host, port = host_port(url)
        # Python takes the system proxy when its environment names none, like an app does.
        status = fetch_with(self.platform, {}, url)
        if not status.startswith(("2", "3")):
            return Proof(False, f"a request with the system proxy to {host} got {status}")
        return Proof(True, f"a request with the system proxy got {status}", host, port)


class WinGit(MacGit):
    summary = "http.<url>.proxy for tools.git_hosts in the system config of Git for Windows"
    systems = ("windows",)

    def prove(self):
        url = self.ctx.settings.doctor.git_url
        host, port = host_port(url)
        rc, _ = self.platform.run(unset_proxy() + [
            "GIT_CONFIG_GLOBAL=NUL", "GIT_TERMINAL_PROMPT=0", "git", "ls-remote", url, "HEAD"],
            timeout=90)
        if rc != 0:
            return Proof(False, f"git ls-remote on {host} failed or took over 90 s")
        return Proof(True, f"git ls-remote on {host} worked without proxy variables", host, port)


class WinSsh(Ssh):
    """Windows's own ssh reads one file for the whole machine and Git's ssh another; neither has a
    folder for more. So it is a block at the top of each, closed by `Host *`, for what follows."""
    summary = ("a block in the ssh_config of Windows's OpenSSH and of Git for Windows: SSH to "
               "tools.git_hosts through the proxy")
    systems = ("windows",)
    program = None
    absent = "neither Windows's ssh client nor Git's is installed"
    _BLOCK = re.compile(rf"^{re.escape(BEGIN)}$.*?^{re.escape(END)}$\n?", re.M | re.S)

    def _files(self):
        """{program: config file} of the clients there are."""
        root = os.environ.get("SYSTEMROOT", r"C:\Windows")
        found = {os.path.join(root, "System32", "OpenSSH", "ssh.exe"): os.path.join(
            os.environ.get("PROGRAMDATA", r"C:\ProgramData"), "ssh", "ssh_config")}
        for f in self.platform.git_configs():
            top = os.path.dirname(os.path.dirname(f))
            found[os.path.join(top, "usr", "bin", "ssh.exe")] = os.path.join(
                top, "etc", "ssh", "ssh_config")
        return {p: c for p, c in found.items() if os.path.exists(self.paths.under(p))}

    def installed(self):
        return bool(self._files())

    def _command(self):
        python = sys.executable.replace("\\", "/")       # both clients take these
        return (f'"{python}" -m proxyctl.sshproxy {proxy_host(self.ctx.settings)} '
                f"{self.ctx.settings.proxy.port} %h %p")

    def _text(self, hosts):
        return (f"{BEGIN}\nHost {' '.join(hosts)}\n  ProxyCommand {self._command()}\nHost *\n"
                f"{END}\n")

    def _configs(self):
        """The files there are now, and those written before."""
        return list(dict.fromkeys([*self._files().values(), *(self.record().get("files") or [])]))

    def state(self):
        have = [self._BLOCK.search(read(self.paths.under(f)) or "") for f in self._configs()]
        if not any(have):
            return OFF, ""
        if all(m and self._command() in m.group(0) for m in have):
            return ON, ""
        return STALE, "not every file is set for today's proxy address"

    def turn_on(self):
        hosts = hosts_of(self.ctx.settings.tools.git_hosts)
        if not hosts:
            raise ToolError("tools.git_hosts is empty")
        files = self._configs()
        new = [f for f in files if read(self.paths.under(f)) is None]
        made = list(dict.fromkeys([*(self.record().get("made") or []), *new]))
        save_record(self.paths, self.name, {"url": self.url, "files": files, "made": made})
        for f in files:
            path = self.paths.under(f)
            put(path, self._text(hosts) + strip_block(_text(path)))
        return f"on ({', '.join(hosts)})"

    def turn_off(self):
        made = self.record().get("made") or []
        for f in self._configs():
            path = self.paths.under(f)
            if read(path) is None:
                continue
            rest = strip_block(_text(path))
            if not rest and f in made:
                drop(path)
            else:
                put(path, rest)
        return OFF

    def prove(self):
        host = self.ctx.settings.doctor.ssh_host
        for program in self._files():
            # Any answer from the server's sshd (a welcome or "Permission denied") got through.
            _rc, out = self.platform.run([sys.executable, "-I", "-c", BOTH, program, *(
                "NUL".join(a.split("/dev/null")) for a in login_command(host)[1:])], timeout=60)
            low = out.lower()
            if not any(x in low for x in ("welcome to", "successfully authenticated",
                                          "permission denied")):
                return Proof(False, f"no answer from {host} over SSH ({program})")
        return Proof(True, f"the SSH server of {host} answered", host, 22)


def _text(path):
    """A file with its line ends as they are."""
    try:
        with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
            return f.read()
    except FileNotFoundError:
        return ""
