"""Test doubles: a platform that records service calls, and a context under a temp root."""
import os

from proxyctl import cores, settings
from proxyctl.pipeline import Context
from proxyctl.platform.base import Paths, Platform
from proxyctl.store import Store


class FakePlatform(Platform):
    def __init__(self, paths, starts=True):
        super().__init__(paths)
        self.starts = starts          # True, False, or a list consumed one per restart
        self.calls = []
        self.active = False
        self.enabled = False          # True once anything was enabled
        self.enabled_units = set()
        self.units = {}
        self.accounts = {}            # user -> (uid, gid, home)
        self.programs = set()         # what which() finds
        self.log = ""                 # the core's log
        self.failed = set()
        self.timer_units = set()      # timer units that run

    def is_root(self):
        return False

    def user_ids(self, name):
        return (os.getuid(), os.getgid())

    def ensure_system_user(self, name):
        return self.user_ids(name)

    def install_unit(self, name, text):
        changed = self.units.get(name) != text
        self.units[name] = text
        return changed

    def service(self, action, name, no_block=False):
        self.calls.append((action, name))
        if name.endswith(".timer") and action in ("start", "restart", "stop"):
            (self.timer_units.discard if action == "stop" else self.timer_units.add)(name)
        elif action in ("restart", "start"):
            ok = self.starts.pop(0) if isinstance(self.starts, list) else self.starts
            self.active = ok
        elif action == "stop":
            self.active = False
        elif action == "enable":
            self.enabled = True
            self.enabled_units.add(name)
        elif action == "disable":
            self.enabled_units.discard(name)
        return True

    def owns_units(self):
        return True

    def is_active(self, name):
        return name in self.timer_units if name.endswith(".timer") else self.active

    def is_enabled(self, name):
        return name in self.enabled_units

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        return self.active

    # commands, firewall and timers: recorded; answers can be set per command name
    answers = None

    def run(self, cmd, input=None, timeout=30):
        self.calls.append(("run", tuple(cmd)))
        ans = (self.answers or {}).get(cmd[0])
        if callable(ans):
            return ans(cmd)
        return ans if ans is not None else (127, "")

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.programs else None

    def account(self, user):
        return self.accounts.get(user)

    def current_user(self):
        return "alice"

    def daemon_reload(self):
        self.calls.append(("daemon-reload",))

    def is_failed(self, name):
        return name in self.failed

    def unit_log(self, unit, since):
        return self.log

    def firewall_check(self, ruleset_path):
        self.calls.append(("nft-check", ruleset_path))
        return getattr(self, "nft_ok", True)

    def firewall_apply(self, ruleset_path):
        self.calls.append(("nft-apply", ruleset_path))
        ok = getattr(self, "nft_ok", True)
        if ok:
            self.table = True
        return ok

    def firewall_remove(self, table):
        self.calls.append(("nft-remove", table))
        self.table = False
        return True

    def timer_start(self, unit, seconds, argv):
        self.calls.append(("timer-start", unit, seconds, tuple(argv)))
        ok = getattr(self, "timer_ok", True)
        self.timers = getattr(self, "timers", set())
        if ok:
            self.timers.add(unit)
        return ok

    def timer_stop(self, unit):
        self.calls.append(("timer-stop", unit))
        getattr(self, "timers", set()).discard(unit)

    def timer_active(self, unit):
        return unit in getattr(self, "timers", set())


def make_context(root, starts=True, config_text=""):
    paths = Paths(root)
    s = settings.loads(config_text)
    plat = FakePlatform(paths, starts)
    core = cores.get(s.core.kind, paths)
    ctx = Context(paths, s, plat, core, Store(paths.state, paths.lock), say=lambda *a: None,
                  wait_seconds=0, settle_seconds=0)
    return ctx
