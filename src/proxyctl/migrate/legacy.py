"""The earlier private scripts' files: where they are and what they say. Reads only.

The old setup had three scripts and their files:

- an Xray manager (`/usr/local/sbin/proxyctl`) with `/usr/local/etc/xray/proxy.json` (the
  connections), `proxy.env` (ports, no-proxy list), `config.json` (what it rendered),
  `/usr/local/bin/xray`, the geo files in `/usr/local/share/xray` and `xray.service`;
- a guard script (`/usr/local/sbin/netguard`) with a shell-syntax config
  (`/etc/netguard/netguard.conf`), generated files and its mode in `/var/lib/netguard`, the
  marker `/run/netguard/applied`, the table `inet netguard` and five units;
- a tools script (`/usr/local/sbin/use-proxy`) and a check script (`/usr/local/bin/check-proxy`).

The tools' files had names of their own; they are found by what they contain (a proxy at
127.0.0.1 on the old port), never by name.
"""
import glob
import json
import os
import re
import subprocess
from dataclasses import dataclass, field

from proxyctl import presets

ETC = "usr/local/etc/xray"
STATE = ETC + "/proxy.json"
ENV = ETC + "/proxy.env"
CONFIG = ETC + "/config.json"
XRAY = "usr/local/bin/xray"
ASSETS = "usr/local/share/xray"
GEO_VERSION = ASSETS + "/geo-version"
SCRIPTS = {"proxyctl": "usr/local/sbin/proxyctl", "netguard": "usr/local/sbin/netguard",
           "use-proxy": "usr/local/sbin/use-proxy", "check-proxy": "usr/local/bin/check-proxy"}
NG_CONF = "etc/netguard/netguard.conf"
NG_LIB = "var/lib/netguard"
NG_RUN = "run/netguard"
NG_APPLIED = NG_RUN + "/applied"
NG_MODE = NG_LIB + "/mode"
NG_RESOLV = NG_LIB + "/resolv.conf.orig"
NG_TABLE = "netguard"
NG_LOG_PREFIX = "netguard-block: "
CORE_UNIT = "xray.service"
GUARD_UNITS = ("netguard.service", "netguard-dns.service", "netguard-doh.service",
               "netguard-refresh.path", "netguard-refresh.service")
UNITS = (CORE_UNIT,) + GUARD_UNITS
HOOKS = ("etc/NetworkManager/conf.d/90-netguard.conf",
         "etc/NetworkManager/dispatcher.d/90-netguard",
         "etc/dhcp/dhclient-enter-hooks.d/netguard")
CORE_USER = "xray"

# The guard script's settings, in the order it lists them.
VARS = ("PROXY", "KILL_SWITCH", "KILL_DOMAINS", "KILL_CIDRS", "ALLOW_USERS", "ALLOW_GROUPS",
        "INTERNAL_DNS", "DIRECT_DOMAINS", "DIRECT_GEOSITE", "GEOSITE_FILE", "OTHER_DNS",
        "IRAN_DNS", "REMOTE_DNS", "PROXY_CONFIGS", "WG_CONNECTIONS", "WG_MARK_BASE",
        "DIRECT_ALLOW", "BLOCK_FORWARD", "V2RAYN_USER")


class LegacyError(Exception):
    """The old files cannot be read. Safe to print (never a file's content)."""


def fallback_defaults():
    """The guard script's defaults, for when the script itself is gone (its kill list is the
    ai-services preset's, without the ranges added later)."""
    kill = presets.load("ai-services").kill
    domains = " ".join(k.split(":", 1)[1] for k in kill if k.startswith("domain:"))
    return {"PROXY": "127.0.0.1:10808", "KILL_SWITCH": "domains", "KILL_DOMAINS": domains,
            "KILL_CIDRS": "160.79.104.0/23 2607:6bc0::/48", "ALLOW_USERS": "",  # public-ok
            "ALLOW_GROUPS": "", "INTERNAL_DNS": "", "DIRECT_DOMAINS": "ir lan home.arpa",
            "DIRECT_GEOSITE": "", "GEOSITE_FILE": "/" + ASSETS + "/geosite.dat",
            "OTHER_DNS": "", "IRAN_DNS": "auto",
            "REMOTE_DNS": "1.1.1.1=cloudflare-dns.com 8.8.8.8=dns.google", "PROXY_CONFIGS": "",
            "WG_CONNECTIONS": "", "WG_MARK_BASE": "51820", "DIRECT_ALLOW": "",
            "BLOCK_FORWARD": "yes", "V2RAYN_USER": ""}


def defaults_block(script_text):
    """The guard script's own defaults: the lines from `PROXY=` up to where it sources the
    config. None when the script does not look like that."""
    lines = script_text.splitlines()
    start = next((i for i, x in enumerate(lines) if x.startswith("PROXY=")), None)
    end = next((i for i, x in enumerate(lines) if x.strip() in ('. "$CONF"', "source \"$CONF\"")),
               None)
    if start is None or end is None or end <= start:
        return None
    return "\n".join(lines[start:end])


def evaluate_conf(conf_path, script_text=None):
    """The guard config's values, evaluated the way the guard script does: its defaults, then
    the file sourced by bash. Returns {VAR: text}."""
    block = defaults_block(script_text) if script_text else None
    if block is None:
        block = "\n".join(f"{k}={_sh_quote(v)}" for k, v in fallback_defaults().items())
    show = " ".join(VARS)
    script = (f"set -e\n{block}\n. \"$1\"\n"
              f"for v in {show}; do printf '%s=%s\\0' \"$v\" \"${{!v-}}\"; done\n")
    try:
        r = subprocess.run(["bash", "--noprofile", "--norc", "-c", script, "netguard-conf",
                            conf_path], capture_output=True, timeout=30,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired):
        raise LegacyError("bash could not read the guard config") from None
    if r.returncode != 0:
        raise LegacyError(f"the guard config ({conf_path}) does not run in bash")
    out = {}
    for item in r.stdout.decode("utf-8", "replace").split("\0"):
        if "=" in item:
            k, _, v = item.partition("=")
            out[k] = v
    return out


def _sh_quote(v):
    return "'" + v.replace("'", "'\\''") + "'"


def read_env(text):
    """proxy.env: KEY=value lines, quotes stripped (as the old script read them)."""
    env = {}
    for line in text.splitlines():
        k, _, v = line.strip().partition("=")
        if k and not k.startswith("#"):
            env[k] = v.strip("'\"")
    return env


def _read(path, binary=False):
    try:
        with open(path, "rb" if binary else "r", **({} if binary else {"encoding": "utf-8"})) as f:
            return f.read()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, UnicodeDecodeError):
        raise LegacyError(f"cannot read {path}") from None


# ---------- the tools' files ----------

@dataclass
class ToolFile:
    tool: str            # apt, shell, git, ssh, docker
    path: str            # absolute (under the root prefix)
    kind: str = "file"   # file: the whole file is the old tool's; block: a marked block in it
    mark: str | None = None
    env: dict = field(default_factory=dict)   # docker: the Environment= values


_ENV_PAIR = re.compile(r'"([A-Za-z_]+)=([^"]*)"')


def docker_env(text):
    """{VAR: value} from the Environment= lines of a drop-in."""
    out = {}
    for line in (text or "").splitlines():
        if line.startswith("Environment="):
            out.update(_ENV_PAIR.findall(line))
    return out


def env_block(text, url):
    """(mark, lines) of a `# BEGIN X` ... `# END X` block in /etc/environment that only sets
    the proxy variables to `url` (and the no-proxy list), with X not proxyctl; else None."""
    lines = (text or "").splitlines()
    for i, line in enumerate(lines):
        m = re.fullmatch(r"# BEGIN (.+)", line)
        if not m or m.group(1) == "proxyctl":
            continue
        mark = m.group(1)
        try:
            j = lines.index(f"# END {mark}", i + 1)
        except ValueError:
            continue
        body = lines[i + 1:j]
        names = {b.partition("=")[0] for b in body}
        if body and names <= {"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY",
                              "no_proxy", "NO_PROXY"} \
                and any(b.endswith("=" + url) for b in body):
            return mark
    return None


def tool_files(under, port):
    """The old tools' files that point at 127.0.0.1:`port`. `under` maps a path like
    "etc/environment" to the real one."""
    url = f"http://127.0.0.1:{port}"
    found = []

    def files(pattern, skip):
        return sorted(p for p in glob.glob(under(pattern))
                      if os.path.isfile(p) and os.path.basename(p) not in skip)

    for p in files("etc/apt/apt.conf.d/*", ("95proxyctl",)):
        t = _read(p) or ""
        if re.search(r'Acquire::https?::Proxy\s+"' + re.escape(url) + r'/?"', t):
            found.append(ToolFile("apt", p))
    for p in files("etc/profile.d/*.sh", ("proxyctl.sh",)):
        t = _read(p) or ""
        if re.search(r"export https?_proxy='?" + re.escape(url), t):
            found.append(ToolFile("shell", p))
    for p in files("etc/sudoers.d/*", ("proxyctl",)):
        t = _read(p) or ""
        if re.search(r'env_keep\s*\+=\s*"[^"]*https_proxy', t):
            found.append(ToolFile("shell", p))
    mark = env_block(_read(under("etc/environment")), url)
    if mark:
        found.append(ToolFile("shell", under("etc/environment"), "block", mark))
    for p in files("etc/ssh/ssh_config.d/*.conf", ("proxyctl.conf",)):
        t = _read(p) or ""
        if re.search(r"ProxyCommand .*-x (127\.0\.0\.1|localhost):" + str(port) + r"\b", t):
            found.append(ToolFile("ssh", p))
    for p in files("etc/systemd/system/docker.service.d/*.conf", ("proxyctl.conf",)):
        env = docker_env(_read(p))
        if env.get("HTTPS_PROXY") in (url, url + "/"):
            found.append(ToolFile("docker", p, env=env))
    return found


def git_keys(text, url):
    """The http.<URL>.proxy keys of a git config file that are set to `url`."""
    keys, section = [], None
    for line in (text or "").splitlines():
        s = line.strip()
        m = re.fullmatch(r'\[http\s+"([^"]+)"\]', s)
        if m:
            section = m.group(1)
            continue
        if s.startswith("["):
            section = None
            continue
        k, _, v = s.partition("=")
        if section and k.strip().lower() == "proxy" and v.strip().strip('"') == url:
            keys.append(section)
    return keys


# ---------- everything together ----------

@dataclass
class Legacy:
    """What was found. Paths are absolute (under the root prefix)."""
    under: object                                  # Paths.under
    proxy_state: dict | None = None                # proxy.json
    env: dict = field(default_factory=dict)        # proxy.env
    config: dict | None = None                     # config.json as the old script wrote it
    xray: str | None = None                        # the old core binary, if there
    geo: dict = field(default_factory=dict)        # geoip.dat/geosite.dat -> path
    geo_version: str | None = None
    guard: dict | None = None                      # netguard.conf evaluated
    guard_script: str | None = None                # the guard script's text
    guard_applied: bool = False
    guard_mode: str = "off"
    scripts: dict = field(default_factory=dict)    # name -> path, the ones that exist
    units: list = field(default_factory=list)      # unit files that exist
    hooks: list = field(default_factory=list)      # NetworkManager / DHCP hook files
    tools: list = field(default_factory=list)      # ToolFile
    git: list = field(default_factory=list)        # git URLs whose proxy is the old one
    core_user: str = CORE_USER

    def path(self, rel):
        return self.under(rel)

    @property
    def found(self):
        return bool(self.proxy_state is not None or self.guard is not None or self.scripts
                    or self.units)

    @property
    def port(self):
        if self.env.get("PROXY_PORT", "").isdigit():
            return int(self.env["PROXY_PORT"])
        if self.guard and self.guard.get("PROXY", "").rpartition(":")[2].isdigit():
            return int(self.guard["PROXY"].rpartition(":")[2])
        return 10808

    @property
    def api_port(self):
        v = self.env.get("API_PORT", "")
        return int(v) if v.isdigit() else self.port + 1

    @property
    def managed(self):
        """The old Xray manager ran the core here (else another app did, like v2rayN)."""
        return self.proxy_state is not None


def find(paths):
    """Read the old setup under `paths` (a Paths). Raises LegacyError when a file that is
    there cannot be read."""
    u = paths.under
    lg = Legacy(u)
    text = _read(u(STATE))
    if text is not None:
        try:
            lg.proxy_state = json.loads(text)
        except ValueError:
            raise LegacyError(f"{u(STATE)} is not JSON") from None
        if not isinstance(lg.proxy_state, dict):
            raise LegacyError(f"{u(STATE)} is not an object")
    lg.env = read_env(_read(u(ENV)) or "")
    text = _read(u(CONFIG))
    if text is not None:
        try:
            lg.config = json.loads(text)
        except ValueError:
            raise LegacyError(f"{u(CONFIG)} is not JSON") from None
    if os.access(u(XRAY), os.X_OK):
        lg.xray = u(XRAY)
    for name in ("geoip.dat", "geosite.dat"):
        if os.path.isfile(u(f"{ASSETS}/{name}")):
            lg.geo[name] = u(f"{ASSETS}/{name}")
    v = _read(u(GEO_VERSION))
    lg.geo_version = v.strip() if v and v.strip() else None
    for name, rel in SCRIPTS.items():
        if os.path.isfile(u(rel)):
            lg.scripts[name] = u(rel)
    lg.guard_script = _read(u(SCRIPTS["netguard"])) if "netguard" in lg.scripts else None
    if os.path.isfile(u(NG_CONF)):
        lg.guard = evaluate_conf(u(NG_CONF), lg.guard_script)
    lg.guard_applied = os.path.exists(u(NG_APPLIED))
    mode = (_read(u(NG_MODE)) or "").strip()
    lg.guard_mode = "on" if mode == "on" else "off"
    for unit in UNITS:
        if os.path.exists(u(f"etc/systemd/system/{unit}")):
            lg.units.append(unit)
    unit_text = _read(u(f"etc/systemd/system/{CORE_UNIT}")) or ""
    m = re.search(r"^User=(\S+)", unit_text, re.M)
    if m:
        lg.core_user = m.group(1)
    lg.hooks = [u(h) for h in HOOKS if os.path.lexists(u(h))]
    lg.tools = tool_files(u, lg.port)
    lg.git = git_keys(_read(u("etc/gitconfig")), f"http://127.0.0.1:{lg.port}")
    return lg
