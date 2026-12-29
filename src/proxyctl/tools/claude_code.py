"""Claude Code: the `env` block of a user's ~/.claude/settings.json.

Claude Code takes the proxy from there, and only HTTP. Deny rules are added too, so Claude does
not read the files that hold the proxy servers' addresses and keys; `off` leaves those rules.
The file is read and written as its user, never as root."""
import json
import os

from proxyctl.asuser import run_as
from proxyctl.tools.base import (
    NO_PROXY_VARS,
    OFF,
    ON,
    PROXY_VARS,
    STALE,
    Proof,
    Tool,
    ToolError,
    fetch_with,
    host_port,
    no_proxy,
    save_record,
)

SETTINGS = ".claude/settings.json"


class ClaudeCode(Tool):
    name = "claude-code"
    summary = f"~USER/{SETTINGS}: the proxy in its env block, and deny rules for proxyctl's files"

    # ----- whose -----

    def targets(self):
        """The users asked for, else the ones turned on before, else the one asking."""
        return (self.users or list(self.record().get("users") or [])
                or [self.platform.current_user()])

    def _account(self, user):
        a = self.platform.account(user)
        if a is None:
            raise ToolError(f"no user named {user}")
        uid, gid, home = a
        return uid, gid, self.paths.under(home)

    def has_claude(self, user):
        uid, gid, home = self._account(user)
        _rc, found = run_as(uid, gid, lambda: os.path.isdir(os.path.join(home, ".claude"))
                            or os.access(os.path.join(home, ".local/bin/claude"), os.X_OK))
        return bool(found) or bool(self.platform.which("claude"))

    def installed(self):
        return any(self.platform.account(u) and self.has_claude(u) for u in self.targets())

    def missing(self):
        return f"Claude Code is not installed for {', '.join(self.targets())}"

    # ----- the file -----

    def load(self, user):
        """The user's settings ({} without the file). ToolError when it cannot be used."""
        uid, gid, home = self._account(user)
        path = os.path.join(home, SETTINGS)

        def fn():
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except FileNotFoundError:
                return {"data": {}}
            try:
                data = json.loads(text) if text.strip() else {}
            except ValueError:
                return {"bad": True}
            return {"data": data} if isinstance(data, dict) else {"bad": True}

        rc, out = run_as(uid, gid, fn)
        if rc != 0:
            raise ToolError(f"can't read ~{user}/{SETTINGS}")
        if out.get("bad") or not isinstance(out["data"].get("env", {}), dict):
            raise ToolError(f"~{user}/{SETTINGS} is not a JSON settings file; fix it first")
        return out["data"]

    def save(self, user, data):
        uid, gid, home = self._account(user)
        path = os.path.join(home, SETTINGS)
        text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"

        def fn():
            os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
            real = os.path.realpath(path)     # a settings file kept elsewhere stays a symlink
            try:
                mode = os.stat(real).st_mode & 0o777
            except FileNotFoundError:
                mode = 0o600
            tmp = real + ".proxyctl.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(tmp, mode)
            os.replace(tmp, real)

        if run_as(uid, gid, fn)[0] != 0:
            raise ToolError(f"can't write ~{user}/{SETTINGS}")

    def deny_rules(self):
        """Read rules for the files that name proxy servers. Claude Code writes an absolute
        path with a leading //."""
        files = ["/var/lib/proxyctl/**", "/etc/proxyctl/**"]
        if self.platform.name == "macos":      # /var and /etc are links there
            files += ["/private" + f for f in files] + ["/private/var/log/proxyctl/**"]
        files += list(self.ctx.settings.guard.external_configs)
        return [f"Read(/{p})" for p in files]

    # ----- on, off, status -----

    def remember(self):
        users = list(self.record().get("users") or [])
        return {"url": self.url, "users": list(dict.fromkeys(users + self.targets()))}

    def state(self):
        have = []
        for user in self.targets():
            if not self.platform.account(user):
                continue
            url = self.load(user).get("env", {}).get("HTTPS_PROXY")
            have.append(ON if url == self.url else STALE if url in self.urls() else OFF)
        who = ", ".join(self.targets())
        if have and all(s == ON for s in have):
            return ON, who
        if any(s != OFF for s in have):
            return STALE, f"not every user is set for today's proxy address ({who})"
        return OFF, ""

    def turn_on(self):
        users = [u for u in self.targets() if self.has_claude(u)]
        if not users:
            raise ToolError(self.missing())
        loaded = [(u, self.load(u)) for u in users]     # all readable before any is written
        for user, data in loaded:
            env = dict(data.get("env", {}))
            np = no_proxy(self.ctx.settings)
            for v in PROXY_VARS:
                env[v] = self.url
            for v in NO_PROXY_VARS:
                env[v] = np
            data["env"] = env
            perms = data.setdefault("permissions", {})
            if not isinstance(perms, dict) or not isinstance(perms.get("deny", []), list):
                raise ToolError(f"~{user}/{SETTINGS}: 'permissions' is not what Claude Code uses")
            deny = perms.setdefault("deny", [])
            deny += [r for r in self.deny_rules() if r not in deny]
            self.save(user, data)
        self.users = users
        return f"on ({', '.join(users)})"

    def turn_off(self):
        ours = self.urls()
        for user in self.targets():
            if not self.platform.account(user):
                continue
            data = self.load(user)
            env = data.get("env", {})
            if env.get("HTTPS_PROXY") not in ours:     # someone else's proxy stays
                continue
            for v in PROXY_VARS + NO_PROXY_VARS:
                env.pop(v, None)
            if not env:
                data.pop("env", None)
            self.save(user, data)
        return OFF

    def off(self):
        # With --user, only those users go; the others stay recorded.
        left = [u for u in self.record().get("users") or [] if self.users and u not in self.users]
        record = self.record()
        detail = super().off()
        if left:
            save_record(self.paths, self.name, dict(record, users=left))
        return detail

    def prove(self):
        url = self.ctx.settings.doctor.claude_url
        host, port = host_port(url)
        user = self.targets()[0]
        env = self.load(user).get("env", {})
        proxy = str(env.get("HTTPS_PROXY", ""))
        if not proxy.startswith("http://"):
            return Proof(False, f"env.HTTPS_PROXY of {user} must be http://; Claude Code has no "
                                "SOCKS")
        if not env.get("NO_PROXY"):
            return Proof(False, f"no env.NO_PROXY in the settings of {user}")
        status = fetch_with(self.platform, {"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy,
                                            "NO_PROXY": str(env["NO_PROXY"])}, url)
        if status == "401":
            return Proof(True, "the API answered 401 (no key was sent, as expected)", host, port)
        if status == "403":
            return Proof(False, f"{host} answered 403: the proxy's exit address is probably "
                                "blocked")
        return Proof(False, f"a request to {host} with the settings of {user} got {status}")
