"""The Core interface and its registry.

A core is the proxy program proxyctl runs (Xray first). Adding another core means one module
that subclasses `Core` and registers itself. Rendering is pure (state + settings in, a config
document out); everything that runs the binary goes through `subprocess` here or in the
subclass, never through the pure modules.

Binaries live side by side: <paths.cores(kind)>/<version>/<binary>, with a `current` symlink to
the version in use and `previous` to the one before it, for `core rollback`.
"""
import os
import shutil
import subprocess
from abc import ABC, abstractmethod

from proxyctl.files import replace


class CoreError(Exception):
    """Something about the core failed. Safe to print: never quotes the core's own output,
    which can name proxy servers."""


class Core(ABC):
    kind = ""
    binary_name = ""
    service = "proxyctl-core.service"
    geo_urls = {}          # "geosite"/"geoip" -> where the geo files in its releases come from

    def __init__(self, paths):
        self.paths = paths
        self.binary_name += getattr(paths, "exe", "")

    # ----- where things are -----

    @property
    def home(self):
        return self.paths.cores(self.kind)

    def version_dir(self, version):
        return os.path.join(self.home, version)

    def link(self, which="current"):
        return os.path.join(self.home, which)

    def binary(self, which="current"):
        """Path of the binary behind `current` (or `previous`), even if it does not exist."""
        return os.path.join(self.link(which), self.binary_name)

    def installed(self):
        return os.access(self.binary(), os.X_OK)

    def versions(self):
        """Installed versions, oldest first by modification time."""
        try:
            names = [n for n in os.listdir(self.home)
                     if n not in ("current", "previous") and not n.startswith(".")
                     and os.path.isdir(os.path.join(self.home, n))]
        except FileNotFoundError:
            return []
        return sorted(names, key=lambda n: os.stat(os.path.join(self.home, n)).st_mtime)

    def linked_version(self, which="current"):
        try:
            return os.path.basename(os.readlink(self.link(which)))
        except OSError:
            return None

    def point(self, which, version):
        """Atomically point `current` or `previous` at an installed version (None removes)."""
        path = self.link(which)
        if version is None:
            if os.path.islink(path):
                os.unlink(path)
            return
        tmp = path + ".new"
        if os.path.lexists(tmp):
            os.unlink(tmp)
        os.symlink(version, tmp)
        replace(tmp, path)

    def prune(self, keep=3):
        """Delete old versions, never the current or previous one."""
        protected = {self.linked_version("current"), self.linked_version("previous")}
        old = [v for v in self.versions() if v not in protected]
        for v in old[:max(0, len(old) - (keep - len(protected - {None})))]:
            shutil.rmtree(self.version_dir(v), ignore_errors=True)

    def run_quiet(self, cmd, env=None, timeout=30):
        try:
            return subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=timeout).returncode
        except (OSError, subprocess.TimeoutExpired):
            return 127

    # ----- what each core provides -----

    @abstractmethod
    def version(self, binary=None):
        """The version string of a binary (default: the current one), or None."""

    @abstractmethod
    def supports(self, endpoint):
        """(True, None) or (False, reason) for an Endpoint."""

    @abstractmethod
    def render(self, state, settings):
        """The core's config document (a dict) for a state."""

    @abstractmethod
    def check(self, config_path, binary=None, assets=None):
        """True if the core accepts the config file."""

    @abstractmethod
    def unit(self, settings):
        """The text of the systemd unit that runs the core."""

    @abstractmethod
    def balances(self, state):
        """True when the config for this state has the `auto` balancer (and its probes)."""

    @abstractmethod
    def auto_pick(self, settings):
        """Name of the connection `auto` picked, or None when unknown."""

    @abstractmethod
    def test_config(self, connections, ports):
        """A config for a temporary core: one local HTTP port per connection (name -> port)."""

    @abstractmethod
    def release_asset(self, machine, system="linux"):
        """Name of the release file for a CPU (platform.machine()) and system, or None."""

    @abstractmethod
    def unpack(self, data, dest):
        """Put the binary (and bundled files) from a release file's bytes into `dest`."""

    def run_command(self, config_path):
        """argv that runs the core with a config (used by `test` for a temporary core)."""
        return [self.binary(), "run", "-c", config_path]

    def env(self, assets=None):
        return dict(os.environ)


_REGISTRY = {}


def register(cls):
    _REGISTRY[cls.kind] = cls
    return cls


def get(kind, paths):
    if kind not in _REGISTRY:
        raise CoreError(f"unknown core '{kind}'")
    return _REGISTRY[kind](paths)


def kinds():
    return sorted(_REGISTRY)
