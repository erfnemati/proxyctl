# v2rayN profiles

proxyctl can read v2rayN's profile database, `guiConfigs/guiNDB.db` in v2rayN's data folder
(`~/.local/share/v2rayN` on Linux; on Windows see
[setup-windows.md](setup-windows.md#with-v2rayn)). It only reads it. It never writes to v2rayN.

v2rayN's database layout is not a public interface and can change with any version. If
proxyctl says a column is missing, please report it with your v2rayN version (never send the
database: it holds your keys).

## Import once, or mirror

Import copies the profiles one time. v2rayN subscriptions that have a URL become proxyctl
subscriptions, which proxyctl updates itself (`sudo proxyctl sub update`).

    sudo proxyctl source import v2rayn
    sudo proxyctl source import v2rayn --selected          # only the selected profile
    sudo proxyctl source import v2rayn --only main --replace

Mirror keeps proxyctl equal to v2rayN. Profiles that are added, changed, renamed or
removed in v2rayN are added, changed, renamed or removed in proxyctl. v2rayN keeps updating
its subscriptions; proxyctl does not fetch them.

    sudo proxyctl source add v2rayn --sync
    sudo proxyctl source sync
    sudo proxyctl source sync v2rayn --dry-run
    sudo proxyctl source list

A systemd path unit watches the database and syncs after v2rayN changes it. Connections that
you added another way are never touched.

`--only GROUP...` takes only some v2rayN groups (subscription names, or `none` for profiles
without a group). The database is found in the home of the user who ran `sudo`; otherwise give
`--db PATH`.

## A server that mirrors a desktop

Send a copy of the database over ssh. `-` reads it from standard input:

    ssh desktop cat .local/share/v2rayN/guiConfigs/guiNDB.db | sudo proxyctl source add v2rayn --db - --sync
    ssh desktop cat .local/share/v2rayN/guiConfigs/guiNDB.db | sudo proxyctl source sync v2rayn --db -

Close v2rayN on the desktop first, so that the file is complete. The file holds your keys, and
ssh keeps it encrypted on the way.

## Safety

If a database cannot be read, or a sync would remove every connection, nothing changes and the
command fails. When a sync removes a connection, its pinned port is closed. Routes that used
it now block their sites, and proxyctl says so.

## Skipped

Custom configs, hysteria2, tuic, wireguard and anytls profiles, policy groups and chains are
not taken. socks and http profiles are taken only with `--include-types socks,http`, because
they are usually part of a chain. v2rayN's routing rules, DNS settings and TUN mode are not
read.

## Removing the source

    sudo proxyctl source remove v2rayn

This removes the source and the connections that came from it.
