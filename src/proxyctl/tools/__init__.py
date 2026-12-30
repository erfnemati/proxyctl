"""Pointing other programs at the proxy (`proxyctl tools`): one module per program."""
from proxyctl.tools.apt import Apt
from proxyctl.tools.base import OFF, ON, STALE, Tool, ToolError
from proxyctl.tools.claude_code import ClaudeCode
from proxyctl.tools.docker import Docker
from proxyctl.tools.git import Git, MacGit
from proxyctl.tools.shell import MacShell, Shell
from proxyctl.tools.ssh import Ssh
from proxyctl.tools.system_proxy import SystemProxy
from proxyctl.tools.windows import WinGit, WinShell, WinSsh, WinSystemProxy

__all__ = ["ALIASES", "NAMES", "OFF", "ON", "STALE", "TOOLS", "Tool", "ToolError", "get", "names"]

TOOLS = (Apt, SystemProxy, WinSystemProxy, Shell, MacShell, WinShell, Git, MacGit, WinGit, Ssh,
         WinSsh, Docker, ClaudeCode)
NAMES = tuple(dict.fromkeys(t.name for t in TOOLS))
ALIASES = {"claude": ClaudeCode.name}


def names(system):
    """The tools there are on a platform ("linux", "macos", "windows")."""
    return tuple(t.name for t in TOOLS if system in t.systems)


def get(ctx, name, users=()):
    name = ALIASES.get(name, name)
    for cls in TOOLS:
        if cls.name == name and ctx.platform.name in cls.systems:
            return cls(ctx, users)
    if name in NAMES:
        raise ToolError(f"{name} is not available on this system")
    raise ToolError(f"no tool named {name} (one of: {', '.join(NAMES)})")
