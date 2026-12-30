# tools and doctor

`proxyctl tools on` points the programs on this machine at the proxy; `proxyctl tools off` takes
that away again. It needs root. Each tool gets its own small file (or block) named after
proxyctl, so nothing else in your settings is touched. Tools that are not installed are skipped,
and one tool failing does not stop the others.

| Tool | What `on` changes | What `doctor` does to prove it |
|---|---|---|
| `apt` | `/etc/apt/apt.conf.d/95proxyctl` | downloads `doctor.apt_url` with apt's own helper |
| `shell` | a `# BEGIN proxyctl` block in `/etc/environment`, `/etc/profile.d/proxyctl.sh`, `/etc/sudoers.d/proxyctl` (checked with `visudo` first) | a request with only the `/etc/environment` variables |
| `git` | `http.<url>.proxy` in `/etc/gitconfig` for each host in `tools.git_hosts` | `git ls-remote` without proxy variables |
| `ssh` | `/etc/ssh/ssh_config.d/proxyctl.conf` (a `ProxyCommand` for the same hosts; installs `netcat-openbsd` through the proxy when missing) | `ssh -T` to `doctor.ssh_host`; any answer from the server counts |
| `docker` | a drop-in for `docker.service`; Docker is restarted only if it was running or had failed | `docker pull` of `doctor.docker_image` |
| `claude-code` | the proxy in `env` of a user's `~/.claude/settings.json`, and deny rules for proxyctl's files | a request to `doctor.claude_url` |

`claude-code` (or `claude`) is set per user: `--user NAME` (repeatable), otherwise the users it
was turned on for, otherwise the one behind `sudo`. Its deny rules (`Read(//var/lib/proxyctl/**)`,
`Read(//etc/proxyctl/**)` and each `guard.external_configs`) stay after `off`: they keep Claude
Code from reading server keys and do no harm without a proxy. They are a settings rule, not a
sandbox.

On macOS there is no `apt` and `docker`, `system-proxy` sets the proxy in System Settings, and
`shell` and `git` use other files: see [setup-macos.md](setup-macos.md#use-it). Windows has
`system-proxy`, `shell`, `git` and `ssh`: see [setup-windows.md](setup-windows.md#use-it).

`tools status` says `on`, `off` or `stale`. Stale means the settings are proxyctl's but point at
an old address or port; `tools on` again fixes it.

## doctor

`proxyctl doctor` (root) makes real requests:

- core: the service runs, is enabled with `Restart=always`, listens on localhost only, and the
  files with server keys are closed to others;
- proxy: one request to `core.probe_url` through HTTP and one through SOCKS;
- every tool that is on: the request in the table above;
- guard: the same checks as `guard check`, or `off`, and the kill-list names a route sends direct.

A request that works is not enough: in managed mode the core's log (from the journal) must show
the test host as sent to a proxy outbound. A tool that reached it without the proxy is a failure.
When one of your routes sends the host `direct`, that is what the log must show, and the line names
the route. If the proxy's own test host goes direct that way, `doctor` asks the core whether a
connection answers its probes instead. Only verdicts, test hosts and connection names are printed,
never log lines. In external mode the other app's log is not read.

It also warns about a WireGuard connection that routes everything (NetworkManager or
`wg-quick`): that tunnel carries the proxy's own traffic too.

`--tools` and `--guard` run one part, `--json` prints `[{status, part, text}]`, and the exit
status is 1 when anything says `FAIL`.
