"""git: http.<url>.proxy in the system config, for the hosts in tools.git_hosts."""
import urllib.parse

from proxyctl.tools.base import OFF, ON, STALE, Proof, Tool, ToolError, host_port, unset_proxy

CONFIG = "etc/gitconfig"


def url_of(host):
    """The URL prefix git matches: a bare host name means https."""
    return host if "://" in host else f"https://{host}/"


def names(hosts):
    return ", ".join(urllib.parse.urlsplit(url_of(h)).hostname or h for h in hosts)


class Git(Tool):
    name = "git"
    summary = f"/{CONFIG}: http.<url>.proxy for tools.git_hosts (GitHub and GitLab.com)"
    program = "git"

    def _config(self, *args):
        rc, out = self.platform.run(["git", "config", "--file", self.paths.under(CONFIG), *args])
        return rc, out.strip()

    def _key(self, host):
        return f"http.{url_of(host)}.proxy"

    def _hosts(self):
        """The hosts of today's settings and those turned on before."""
        return list(dict.fromkeys(self.ctx.settings.tools.git_hosts
                                  + list(self.record().get("hosts") or [])))

    def remember(self):
        return {"url": self.url, "hosts": self._hosts()}

    def state(self):
        hosts = self.ctx.settings.tools.git_hosts
        have = [self._config("--get", self._key(h))[1] for h in hosts]
        if all(v == self.url for v in have) and have:
            return ON, names(hosts)
        if any(v in self.urls() for v in have):
            return STALE, "not every host is set for today's proxy address"
        return OFF, ""

    def turn_on(self):
        for h in self.ctx.settings.tools.git_hosts:
            if self._config(self._key(h), self.url)[0] != 0:
                raise ToolError(f"git could not write /{CONFIG}")
        return f"on ({names(self.ctx.settings.tools.git_hosts)})"

    def turn_off(self):
        ours = self.urls()
        for h in self._hosts():     # someone else's proxy setting stays
            if self._config("--get", self._key(h))[1] in ours:
                self._config("--unset", self._key(h))
        return OFF

    def prove(self):
        url = self.ctx.settings.doctor.git_url
        host, port = host_port(url)
        # Without proxy variables and without the user's own config, only ours can work.
        rc, _ = self.platform.run(unset_proxy() + [
            "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "git", "ls-remote", url,
            "HEAD"], timeout=90)
        if rc != 0:
            return Proof(False, f"git ls-remote on {host} failed or took over 90 s")
        return Proof(True, f"git ls-remote on {host} worked without proxy variables", host, port)
