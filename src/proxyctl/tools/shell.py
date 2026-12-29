"""The shell: proxy variables for ssh sessions, login shells and sudo.

ssh sessions read /etc/environment through pam_env; login shells from runuser and su -l read
profile.d; sudo drops both unless told to keep them."""
import os
import re
import shlex

from proxyctl.tools.base import (
    ALL_VARS,
    MARK,
    OFF,
    ON,
    PROXY_VARS,
    STALE,
    Proof,
    Tool,
    ToolError,
    drop,
    fetch_with,
    host_port,
    no_proxy,
    put,
    read,
    save_record,
)

ENVIRONMENT = "etc/environment"
PROFILE = "etc/profile.d/proxyctl.sh"
SUDOERS = "etc/sudoers.d/proxyctl"
BEGIN, END = f"# BEGIN {MARK}", f"# END {MARK}"
_BLOCK = re.compile(rf"^{re.escape(BEGIN)}$.*?^{re.escape(END)}$\n?", re.M | re.S)


def strip_block(text):
    return _BLOCK.sub("", text)


class Shell(Tool):
    name = "shell"
    summary = f"/{ENVIRONMENT}, /{PROFILE} and /{SUDOERS}: the proxy variables (new sessions)"
    systems = ("linux",)

    def variables(self):
        env = {v: self.url for v in PROXY_VARS}
        np = no_proxy(self.ctx.settings)
        env.update(no_proxy=np, NO_PROXY=np)
        return env

    def block_variables(self):
        """The variables in our block of /etc/environment, or None without one."""
        m = _BLOCK.search(read(self.paths.under(ENVIRONMENT)) or "")
        if not m:
            return None
        pairs = [ln.split("=", 1) for ln in m.group(0).splitlines()
                 if "=" in ln and not ln.startswith("#")]
        return dict(pairs)

    def state(self):
        have = self.block_variables()
        if have is None:
            return OFF, ""
        if have.get("https_proxy") == self.url:
            return ON, "new ssh sessions and logins"
        return STALE, "set for another proxy address"

    def turn_on(self):
        env = self.variables()
        sudo = self._sudoers()      # checked first: a refused file must change nothing
        path = self.paths.under(ENVIRONMENT)
        text = strip_block(read(path) or "")
        if text and not text.endswith("\n"):
            text += "\n"
        lines = "".join(f"{k}={v}\n" for k, v in env.items())
        put(path, f"{text}{BEGIN}\n{lines}{END}\n")
        exports = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items())
        put(self.paths.under(PROFILE),
            f"# {MARK}: login shells get the local proxy\n{exports}")
        if sudo:
            put(self.paths.under(SUDOERS), sudo, 0o440)
        return "on (new ssh sessions and logins)" + ("" if sudo else "; no sudo here")

    def _sudoers(self):
        """The sudoers drop-in, checked with visudo; None on a machine without sudo."""
        if not os.path.isdir(os.path.dirname(self.paths.under(SUDOERS))):
            return None
        names = " ".join(ALL_VARS)
        text = f'# {MARK}: sudo keeps the proxy variables\nDefaults env_keep += "{names}"\n'
        tmp = os.path.join(self.paths.lib, "sudoers.check")
        put(tmp, text, 0o440)
        rc, _ = self.platform.run(["visudo", "-cqf", tmp])
        drop(tmp)
        if rc == 127:
            return None
        if rc != 0:
            raise ToolError("visudo refuses the sudoers file; nothing changed")
        return text

    def turn_off(self):
        path = self.paths.under(ENVIRONMENT)
        text = read(path)
        if text is not None:
            put(path, strip_block(text))
        drop(self.paths.under(PROFILE))
        drop(self.paths.under(SUDOERS))
        return OFF

    def prove(self):
        url = self.ctx.settings.doctor.shell_url
        host, port = host_port(url)
        status = fetch_with(self.platform, self.block_variables() or {}, url)
        if not status.startswith(("2", "3")):
            return Proof(False, f"a request with the /{ENVIRONMENT} variables to {host} got "
                                f"{status}")
        return Proof(True, f"a request with the /{ENVIRONMENT} variables got {status}", host, port)


class MacShell(Shell):
    """macOS has no pam_env. zsh, its usual shell, reads /etc/zshenv in every session, also one
    that only runs a command over ssh; bash reads /etc/profile when it is a login shell."""
    FILES = ("etc/zshenv", "etc/profile")
    summary = (f"a block in /{FILES[0]} (zsh) and /{FILES[1]} (bash logins), and /{SUDOERS}: the "
               "proxy variables (new terminal windows)")
    systems = ("macos",)

    def _block(self, file):
        m = _BLOCK.search(read(self.paths.under(file)) or "")
        return m.group(0) if m else None

    def _text(self):
        exports = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in self.variables().items())
        return f"{BEGIN}\n{exports}{END}\n"

    def state(self):
        have = [self._block(f) for f in self.FILES]
        if not any(have):
            return OFF, ""
        if all(b and f"https_proxy={self.url}\n" in b for b in have):
            return ON, "new terminal windows and ssh sessions"
        return STALE, "not every file is set for today's proxy address"

    def turn_on(self):
        sudo = self._sudoers()      # checked first: a refused file must change nothing
        new = [f for f in self.FILES if read(self.paths.under(f)) is None]
        made = list(dict.fromkeys(list(self.record().get("made") or []) + new))
        save_record(self.paths, self.name, {"url": self.url, "made": made})
        for f in self.FILES:
            path = self.paths.under(f)
            text = strip_block(read(path) or "")
            if text and not text.endswith("\n"):
                text += "\n"
            put(path, text + self._text(), self._mode(path))
        if sudo:
            put(self.paths.under(SUDOERS), sudo, 0o440)
        return "on (new terminal windows and ssh sessions)"

    @staticmethod
    def _mode(path):
        """The file's own mode: /etc/profile is read-only on macOS."""
        try:
            return os.stat(path).st_mode & 0o777
        except FileNotFoundError:
            return 0o644

    def turn_off(self):
        made = self.record().get("made") or []
        for f in self.FILES:
            path = self.paths.under(f)
            text = read(path)
            if text is None:
                continue
            rest = strip_block(text)
            if not rest and f in made:
                drop(path)
            else:
                put(path, rest, self._mode(path))
        drop(self.paths.under(SUDOERS))
        return OFF

    def prove(self):
        url = self.ctx.settings.doctor.shell_url
        host, port = host_port(url)
        # curl knows only these variables, not the system proxy.
        rc, out = self.platform.run(
            ["env", "-i", "HOME=/var/empty", "PATH=/usr/bin:/bin", "/bin/zsh", "-c",
             'exec "$@"', "zsh", "/usr/bin/curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
             "--max-time", "20", url], timeout=60)
        status = out.strip() if rc == 0 and out.strip() else "000"
        if not status.startswith(("2", "3")):
            return Proof(False, f"curl in a new zsh got {status} from {host}")
        return Proof(True, f"curl in a new zsh got {status}", host, port)
