"""What guard needs from one operating system.

plan.py decides what must be closed and who answers which name; apply.py turns that on and off
safely (trials, keep, boot). Everything that touches a firewall, the system's DNS settings or a
DNS service is behind `GuardSystem`: guard/linux.py (nftables, dnsmasq, dnscrypt-proxy,
resolv.conf) and guard/macos.py (pf, resolver.py, the dynamic store). A platform's `guard()`
gives its own.
"""
import json
import os
from abc import ABC, abstractmethod

from proxyctl.guard import env as genv


class GuardError(Exception):
    """Guard was not changed, or not as asked. Safe to print."""


class Where:
    """Guard's files. See apply.py for what each one is."""

    def __init__(self, paths):
        self.paths = paths
        self.dir = paths.guard
        self.mode = os.path.join(self.dir, "mode")
        self.kept = os.path.join(self.dir, "kept.json")
        self.last_good = os.path.join(self.dir, "last-good")
        self.resolv_orig = os.path.join(self.dir, "resolv.conf.orig")
        self.resolv_link = os.path.join(self.dir, "resolv.conf.link")
        self.setup = os.path.join(self.dir, "setup.json")
        self.trial_boot = os.path.join(self.dir, "trial-boot")
        self.applied = os.path.join(paths.run, "guard-applied.json")
        self.trial = os.path.join(paths.run, "guard-trial.json")
        self.lock = os.path.join(paths.run, "guard.lock")

    def file(self, name):
        return os.path.join(self.dir, name)


def read_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class GuardSystem(ABC):
    files = ()               # the generated files, the firewall's first
    private = ()             # those only root may read
    revert_timer = ""        # what starts the revert timer, for messages
    boot_undoes = False      # a reboot alone removes the rules and the DNS change
    can_wrap = False         # `guard wrap` works here
    dns_hint = ""            # where to look when guard's DNS does not start
    rules_hint = ""          # how to remove the rules by hand

    def __init__(self, platform):
        self.platform = platform

    # ----- before anything changes -----

    def create_users(self):  # noqa: B027 - optional
        """Create what the rules name (a system user). Changes nothing on the network."""

    @abstractmethod
    def machine(self, env, paths, policy):
        """Fill in an Env: the network's DNS servers, VPN connections that are up, the users of
        the DNS and time services."""

    @abstractmethod
    def render(self, plan, guard_dir):
        """{file name: text} for a plan."""

    @abstractmethod
    def check(self, w, files, directory):
        """Raise GuardError if a program refuses its file. The files are written to `directory`
        already."""

    @abstractmethod
    def plan_of(self, files):
        """What start_dns() needs of a plan, from files that were kept earlier."""

    def user_id(self, name):
        """What the firewall knows a user by, or None."""
        return genv.uid_of(name)

    def group_id(self, name):
        return self.platform.group_id(name)

    # ----- on -----

    @abstractmethod
    def remember(self, w):
        """Keep what `give_back` needs, before the first change."""

    @abstractmethod
    def load_rules(self, path, boot):
        """Load the firewall's file, or raise GuardError."""

    @abstractmethod
    def start_dns(self, w, plan, changed, boot):
        """Start the DNS service, or let it take the `changed` files, and point the system at
        it."""

    @abstractmethod
    def dns_ready(self, w):
        ...

    def watch(self, cmd, files):  # noqa: B027 - optional
        """While guard is on: run `cmd guard refresh` when one of the files changes. Only for a
        system that does not do it in keep_at_boot()."""

    # ----- off: each returns None or True, or a problem (False or a text) -----

    @abstractmethod
    def remove_rules(self):
        ...

    @abstractmethod
    def give_back(self, w):
        """Give the system's DNS back as it was."""

    @abstractmethod
    def stop_dns(self, w):
        """[(what failed, function)] of the steps that stop the DNS service."""

    def while_off(self, w):  # noqa: B027 - optional
        """`guard refresh` while guard is off."""

    # ----- at boot -----

    @abstractmethod
    def boot_unit(self, cmd):
        """The text install_unit() takes for the boot unit."""

    @abstractmethod
    def keep_at_boot(self, cmd, files):
        """Install what refreshes the kept rules when one of the files changes."""

    # ----- looking -----

    @abstractmethod
    def kill_set_size(self):
        """How many addresses are closed because of a name, or None."""

    def rules_loaded(self):
        """False when the rules are gone although guard is on; None when that is not checked."""
        return None

    @abstractmethod
    def dns_state(self):
        """(DNS service runs, DoH service runs or None when it is the same service)"""

    @abstractmethod
    def direct_works(self, host, port):
        """True if a user who is not allowed out can open a TCP connection to host:port."""

    # ----- guard setup and teardown -----

    @abstractmethod
    def setup(self, ctx, policy):
        """Lines to print."""

    @abstractmethod
    def teardown(self, ctx):
        """Lines to print."""

    def upgraded(self):  # noqa: B027 - optional
        """proxyctl's own code was replaced: stop what still runs the old one, so that the
        refresh that follows starts it again."""
