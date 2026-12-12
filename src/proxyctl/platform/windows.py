"""Placeholder. A Windows backend would need its own service and firewall code (plan section 3);
nothing is promised."""
from proxyctl.platform.base import Platform


class WindowsPlatform(Platform):
    def __init__(self, paths=None):
        raise NotImplementedError("proxyctl runs on Linux only for now")
