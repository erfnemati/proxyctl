"""Migration from the earlier private scripts (an Xray manager, a guard script and a tools
script under /usr/local, /etc/netguard and /var/lib/netguard) to proxyctl.

- `legacy`: find and read the old files, nothing else.
- `convert`: the old files -> config.toml text and a State.
- `compare`: what the new renderers write against what the old scripts write, by meaning.
- `run`: `migrate plan|run|keep|rollback|finish|status`, with a backup and a journal so that
  every change can be undone until `finish`.
"""
