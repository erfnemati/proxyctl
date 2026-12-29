# Moving from the older scripts

This page is only for machines set up with the scripts that proxyctl replaces: a single-file
`proxyctl`, the `netguard` kill switch, `use-proxy` and `check-proxy`. Those scripts were never
published. If you do not have them, you do not need this page.

Migration has only been tested against a made-up copy of such a machine, never a real one.

The old `proxyctl` in `/usr/local/sbin` is found before the new one, so call the new one by its
full path:

    sudo apt install ./proxyctl_0.1.0_all.deb
    sudo /usr/bin/proxyctl migrate plan

`plan` changes nothing. It writes the new settings to a staging folder and compares what they
would produce with what the old scripts produce now. Read all of it. An "unknown difference"
blocks the next step.

    sudo /usr/bin/proxyctl migrate run               # --trial SECONDS, 300 by default
    sudo proxyctl status
    sudo proxyctl doctor
    sudo proxyctl migrate keep

`run` is a trial. Without `migrate keep` in time it rolls back by itself. A reboot during the
trial cancels that timer: then run `keep` or `rollback` yourself.

    sudo proxyctl migrate rollback      # back to the old scripts
    sudo proxyctl migrate status

`rollback` works until you run `finish`, which deletes the old files:

    sudo proxyctl migrate finish

`finish` also sets up the automatic updates of geo files and subscriptions
([updates.md](updates.md)).

The old commands `netguard`, `use-proxy` and `check-proxy` keep working until `finish`, as
small wrappers around proxyctl. Claude Code settings are left as they are; after `finish`,
`sudo proxyctl tools on claude-code --user NAME` adds proxyctl's rules.
