"""ssh: git over SSH to the git hosts goes through the proxy's SOCKS side (nc.openbsd; on macOS
the system's own nc)."""
import os
import urllib.parse

from proxyctl.tools.base import OFF, Proof, Tool, ToolError, drop, proxy_address, put
from proxyctl.tools.git import url_of

CONF = "etc/ssh/ssh_config.d/proxyctl.conf"
# The second name each service offers for SSH (on port 443).
ALSO = {"github.com": "ssh.github.com", "gitlab.com": "altssh.gitlab.com"}


def hosts_of(git_hosts):
    out = []
    for h in git_hosts:
        name = urllib.parse.urlsplit(url_of(h)).hostname
        if name:
            out += [name] + ([ALSO[name]] if name in ALSO else [])
    return list(dict.fromkeys(out))


class Ssh(Tool):
    name = "ssh"
    summary = f"/{CONF}: SSH to tools.git_hosts through the proxy (needs netcat-openbsd)"
    program = "ssh"
    absent = "the ssh client is not installed"

    @property
    def conf(self):
        return self.paths.under(CONF)

    def state(self):
        return self._file_state(self.conf, f"-x {proxy_address(self.ctx.settings)} ")

    def turn_on(self):
        hosts = hosts_of(self.ctx.settings.tools.git_hosts)
        if not hosts:
            raise ToolError("tools.git_hosts is empty")
        self._need_netcat()
        put(self.conf, f"""# proxyctl: git over SSH goes through the local proxy (SOCKS side).
Host {' '.join(hosts)}
  ProxyCommand {self.platform.netcat} -X 5 -x {proxy_address(self.ctx.settings)} %h %p
""")
        return f"on ({', '.join(hosts)})"

    def _need_netcat(self):
        if os.path.exists(self.paths.under(self.platform.netcat)):
            return
        if self.platform.name != "linux":
            raise ToolError(f"{self.platform.netcat} is missing")
        # Fetched through the proxy even when apt itself is not set to use it.
        opts = ["-o", f"Acquire::http::Proxy={self.url}", "-o",
                f"Acquire::https::Proxy={self.url}", "-o", "Acquire::Retries=3"]
        apt = ["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-q", *opts]
        self.platform.run(apt + ["update"], timeout=600)
        if self.platform.run(apt + ["-y", "install", "netcat-openbsd"], timeout=600)[0] != 0:
            raise ToolError("netcat-openbsd is missing and could not be installed "
                            "(apt-get install netcat-openbsd)")

    def turn_off(self):
        drop(self.conf)
        return OFF

    def prove(self):
        host = self.ctx.settings.doctor.ssh_host
        cmd = login_command(host)
        # Any answer from the server's sshd (a welcome or "Permission denied") got through.
        _rc, out = self.platform.run(["sh", "-c", 'exec "$@" 2>&1', "sh", *cmd], timeout=40)
        low = out.lower()
        if not any(x in low for x in ("welcome to", "successfully authenticated",
                                      "permission denied")):
            return Proof(False, f"no answer from {host} over SSH")
        return Proof(True, f"the SSH server of {host} answered", host, 22)


def login_command(host):
    """A login attempt that asks nothing and records nothing."""
    return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o",
            "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o",
            "LogLevel=ERROR", f"git@{host}"]
