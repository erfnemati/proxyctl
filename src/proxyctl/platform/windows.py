"""Placeholder. A Windows backend would need its own service and firewall code;
nothing is promised."""
from proxyctl.platform.base import Platform


class WindowsPlatform(Platform):
    def __init__(self, paths=None):
        raise NotImplementedError("proxyctl runs on Linux and macOS only for now")
