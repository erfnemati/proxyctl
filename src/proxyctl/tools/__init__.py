"""Pointing other programs at the proxy (`proxyctl tools`): one module per program."""
from proxyctl.tools.apt import Apt
from proxyctl.tools.base import OFF, ON, STALE, Tool, ToolError
from proxyctl.tools.claude_code import ClaudeCode
from proxyctl.tools.docker import Docker
from proxyctl.tools.git import Git
from proxyctl.tools.shell import Shell
from proxyctl.tools.ssh import Ssh

__all__ = ["ALIASES", "NAMES", "OFF", "ON", "STALE", "TOOLS", "Tool", "ToolError", "get"]

TOOLS = (Apt, Shell, Git, Ssh, Docker, ClaudeCode)
NAMES = tuple(t.name for t in TOOLS)
ALIASES = {"claude": ClaudeCode.name}


def get(ctx, name, users=()):
    name = ALIASES.get(name, name)
    for cls in TOOLS:
        if cls.name == name:
            return cls(ctx, users)
    raise ToolError(f"no tool named {name} (one of: {', '.join(NAMES)})")
