"""git: http.<url>.proxy in the system config, for the hosts in tools.git_hosts."""
import os
import urllib.parse

from proxyctl.tools.base import (
    OFF,
    ON,
    STALE,
    Proof,
    Tool,
    ToolError,
    drop,
    host_port,
    read,
    save_record,
    unset_proxy,
)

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
    systems = ("linux",)

    def _files(self):
        """The config files to write, below the root folder."""
        return self.platform.git_configs()

    def _config(self, file, *args):
        rc, out = self.platform.run(["git", "config", "--file", self.paths.under(file), *args])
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
        have = [self._config(f, "--get", self._key(h))[1] for f in self._files() for h in hosts]
        if all(v == self.url for v in have) and have:
            return ON, names(hosts)
        if any(v in self.urls() for v in have):
            return STALE, "not every host is set for today's proxy address"
        return OFF, ""

    def turn_on(self):
        for f in self._files():
            for h in self.ctx.settings.tools.git_hosts:
                if self._config(f, self._key(h), self.url)[0] != 0:
                    raise ToolError(f"git could not write /{f}")
        return f"on ({names(self.ctx.settings.tools.git_hosts)})"

    def turn_off(self):
        ours = self.urls()
        for f in self._files():
            for h in self._hosts():     # someone else's proxy setting stays
                if self._config(f, "--get", self._key(h))[1] in ours:
                    self._config(f, "--unset", self._key(h))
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


class MacGit(Git):
    """macOS can have Apple's git and Homebrew's, each with a system config of its own."""
    summary = ("http.<url>.proxy for tools.git_hosts in the system config of Apple's git "
               "(/etc/gitconfig) and of Homebrew's (etc/gitconfig in its folder)")
    systems = ("macos",)

    def installed(self):
        return bool(self.platform.git_configs())

    def _files(self):
        """Those of the gits there are now, and those written before."""
        return list(dict.fromkeys(self.platform.git_configs()
                                  + list(self.record().get("files") or [])))

    def turn_on(self):
        new = [f for f in self._files() if not os.path.exists(self.paths.under(f))]
        made = list(dict.fromkeys(list(self.record().get("made") or []) + new))
        files = self._files()
        save_record(self.paths, self.name, {"url": self.url, "hosts": self._hosts(),
                                            "files": files, "made": made})
        return super().turn_on()

    def turn_off(self):
        made = self.record().get("made") or []
        detail = super().turn_off()
        for f in made:         # a file there was not before goes again once it is empty
            path = self.paths.under(f)
            if not (read(path) or "").strip():
                drop(path)
        return detail
