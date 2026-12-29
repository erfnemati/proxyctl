"""Operating-system backends."""
import sys

from proxyctl.platform.base import Paths, Platform, PlatformError

__all__ = ["Paths", "Platform", "PlatformError", "current"]


def current(paths=None):
    """The backend for this machine."""
    if sys.platform.startswith("linux"):
        from proxyctl.platform.linux import LinuxPlatform
        return LinuxPlatform(paths)
    if sys.platform == "darwin":
        from proxyctl.platform.macos import MacPlatform
        return MacPlatform(paths)
    from proxyctl.platform.windows import WindowsPlatform
    return WindowsPlatform(paths)
