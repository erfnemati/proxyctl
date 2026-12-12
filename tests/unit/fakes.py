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
        self.enabled = False
        self.units = {}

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

    def service(self, action, name):
        self.calls.append((action, name))
        if action in ("restart", "start"):
            ok = self.starts.pop(0) if isinstance(self.starts, list) else self.starts
            self.active = ok
        elif action == "stop":
            self.active = False
        elif action == "enable":
            self.enabled = True
        return True

    def is_active(self, name):
        return self.active

    def is_enabled(self, name):
        return self.enabled

    def port_open(self, port, host="127.0.0.1", timeout=0.5):
        return self.active


def make_context(root, starts=True, config_text=""):
    paths = Paths(root)
    s = settings.loads(config_text)
    plat = FakePlatform(paths, starts)
    core = cores.get(s.core.kind, paths)
    ctx = Context(paths, s, plat, core, Store(paths.state, paths.lock), say=lambda *a: None,
                  wait_seconds=0, settle_seconds=0)
    return ctx
