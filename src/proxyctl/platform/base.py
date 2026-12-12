"""What proxyctl needs from the operating system, behind one interface.

`Paths` maps every file proxyctl uses under an optional root prefix (`--root DIR`, used by tests
and offline bundles). `Platform` is the only way pure code reaches services, users, ports and
(later) the firewall and resolver. Linux is the one real backend; tests use a fake.
"""
import os
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class Paths:
    root: str = "/"

    def _p(self, *parts):
        return os.path.join(self.root, *[p.lstrip("/") for p in parts])

    # settings and state
    @property
    def etc(self):
        return self._p("etc/proxyctl")

    @property
    def config(self):
        return self._p("etc/proxyctl/config.toml")

    @property
    def lib(self):
        return self._p("var/lib/proxyctl")

    @property
    def state(self):
        return self._p("var/lib/proxyctl/state.json")

    # core
    def cores(self, kind):
        """Versions side by side: cores/<kind>/<version>/, and `current` -> the one in use."""
        return self._p("var/lib/proxyctl/cores", kind)

    @property
    def geo(self):
        return self._p("var/lib/proxyctl/geo")

    @property
    def core_dir(self):
        return self._p("var/lib/proxyctl/core")

    @property
    def core_config(self):
        return self._p("var/lib/proxyctl/core/config.json")

    # guard (later steps)
    @property
    def guard(self):
        return self._p("var/lib/proxyctl/guard")

    # runtime
    @property
    def run(self):
        return self._p("run/proxyctl")

    @property
    def lock(self):
        return self._p("run/proxyctl/lock")

    @property
    def names(self):
        """Connection names for shell completion (names only, no secrets)."""
        return self._p("run/proxyctl/names")

    @property
    def units(self):
        """Where proxyctl writes the systemd units it generates."""
        return self._p("etc/systemd/system")


class PlatformError(Exception):
    """A system call failed. The message is safe to print."""


class Platform(ABC):
    """Services, users and ports. Guard steps add firewall and resolver hooks here."""

    def __init__(self, paths=None):
        self.paths = paths or Paths()

    # ----- privileges and users -----

    @abstractmethod
    def is_root(self):
        ...

    @abstractmethod
    def user_ids(self, name):
        """(uid, gid) of a user, or None when it does not exist."""

    @abstractmethod
    def ensure_system_user(self, name):
        """Create a system user (no home, no login) unless it exists; return (uid, gid)."""

    # ----- services -----

    @abstractmethod
    def install_unit(self, name, text):
        """Write a service unit if it differs; reload the service manager. True if changed."""

    @abstractmethod
    def service(self, action, name):
        """Run start, stop, restart, enable, disable or reset-failed; True on success."""

    @abstractmethod
    def is_active(self, name):
        ...

    @abstractmethod
    def is_enabled(self, name):
        ...

    # ----- network -----

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0

    def free_port(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    # ----- guard hooks, filled in by later steps -----

    def firewall_apply(self, ruleset):
        raise NotImplementedError

    def firewall_remove(self, table):
        raise NotImplementedError

    def resolver_set(self, servers):
        raise NotImplementedError

    def resolver_restore(self):
        raise NotImplementedError
