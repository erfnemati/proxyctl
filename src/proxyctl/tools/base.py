"""The Tool interface and what the tools share.

A tool is one program that can be pointed at the proxy: `on` writes its own files (named after
proxyctl), `off` takes them away again, `status` reads them, and `prove` makes one real request
the way the program itself would, for `doctor`. Everything goes through `ctx.paths` and
`ctx.platform`, so tests run under a temporary root with a fake platform.

What was set is also recorded in tools.json, so `off` removes only what `on` wrote even after
the port changed, and `apt remove` can turn everything off.
"""
import json
import os
import sys
import urllib.parse
from dataclasses import dataclass

ON, OFF, STALE = "on", "off", "stale"
MARK = "proxyctl"
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
PROXY_VARS = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY")
NO_PROXY_VARS = ("no_proxy", "NO_PROXY")
ALL_VARS = PROXY_VARS + NO_PROXY_VARS

# One GET with the proxy settings of the environment (or none): prints the HTTP status.
FETCH = """import sys, urllib.error, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=20) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception as e:
    print('000', type(e).__name__)
"""


class ToolError(Exception):
    """A tool could not be turned on or off. Safe to print."""


@dataclass
class Proof:
    """The outcome of a tool's real request. `host`:`port` must show in the core's log as sent
    to a proxy (when `ok`)."""
    ok: bool
    text: str
    host: str = ""
    port: int = 0


def proxy_host(settings):
    a = settings.proxy.address
    return {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(a, a)


def proxy_address(settings):
    """host:port of the local proxy."""
    host = proxy_host(settings)
    return f"[{host}]:{settings.proxy.port}" if ":" in host else f"{host}:{settings.proxy.port}"


def proxy_url(settings):
    return f"http://{proxy_address(settings)}"


def no_proxy(settings):
    return ",".join(dict.fromkeys(list(settings.proxy.no_proxy) + list(PRIVATE)))


def host_port(url):
    u = urllib.parse.urlsplit(url)
    return u.hostname or "", u.port or (443 if u.scheme == "https" else 80)


def unset_proxy():
    """The front of a command that must not see the proxy variables."""
    cmd = ["env"]
    for v in ALL_VARS + ("all_proxy", "ALL_PROXY"):
        cmd += ["-u", v]
    return cmd


def fetch_with(platform, env, url):
    """HTTP status (text) of a GET run with only the given environment."""
    cmd = ["env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"]
    cmd += [f"{k}={v}" for k, v in env.items()]
    rc, out = platform.run(cmd + [sys.executable, "-I", "-c", FETCH, url], timeout=60)
    return out.strip() if rc == 0 and out.strip() else "000"


def read(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return f.read()
    except FileNotFoundError:
        return None
    except OSError as e:
        raise ToolError(f"can't read {path}: {e.strerror}") from None


def put(path, text, mode=0o644):
    """Write a file atomically when it differs. True if it changed."""
    if read(path) == text:
        return False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".proxyctl.tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def drop(path):
    """Remove a file. True if it was there."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    return True


# ---------- the record of what was turned on ----------

def record_path(paths):
    return os.path.join(paths.lib, "tools.json")


def records(paths):
    try:
        with open(record_path(paths), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_record(paths, name, record):
    """Set (or with None, remove) one tool's record."""
    data = records(paths)
    if record is None:
        data.pop(name, None)
    else:
        data[name] = record
    put(record_path(paths), json.dumps(data, indent=2, sort_keys=True) + "\n")


class Tool:
    name = ""
    summary = ""      # what `on` changes, for `tools list`
    program = None    # the command that must exist for the tool to count as installed
    absent = ""       # what to say when it does not

    def __init__(self, ctx, users=()):
        self.ctx = ctx
        self.users = list(users)     # only the tools that keep per-user settings use these

    @property
    def paths(self):
        return self.ctx.paths

    @property
    def platform(self):
        return self.ctx.platform

    @property
    def url(self):
        return proxy_url(self.ctx.settings)

    def record(self):
        return records(self.paths).get(self.name) or {}

    def urls(self):
        """Proxy URLs that count as ours: today's, and the one `on` recorded."""
        return {u for u in (self.url, self.record().get("url")) if u}

    def installed(self):
        return self.program is None or bool(self.platform.which(self.program))

    def missing(self):
        return self.absent or f"{self.program} is not installed"

    # ----- what each tool provides -----

    def state(self):
        """(ON, OFF or STALE, detail). STALE: ours, but not for today's proxy address."""
        raise NotImplementedError

    def turn_on(self):
        """Write the settings; returns a short detail."""
        raise NotImplementedError

    def turn_off(self):
        """Remove them; returns a short detail."""
        raise NotImplementedError

    def prove(self):
        """A Proof: one real request made the way the program makes it."""
        raise NotImplementedError

    # ----- the public pair, which keeps the record -----

    def on(self):
        detail = self.turn_on()
        save_record(self.paths, self.name, dict(self.record(), **self.remember()))
        return detail

    def off(self):
        detail = self.turn_off()
        save_record(self.paths, self.name, None)
        return detail

    def remember(self):
        return {"url": self.url}

    def _file_state(self, path, expect):
        """State of a tool that is one file of ours containing `expect`."""
        text = read(path)
        if text is None:
            return OFF, ""
        return (ON, "") if expect in text else (STALE, "set for another proxy address")
