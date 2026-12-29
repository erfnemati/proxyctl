# Routing and geo files

The commands are in `cli.md` (`route`, `dns`, `geo`, `guard kill`).

## Some sites through the proxy, the rest direct

    sudo proxyctl route add geosite:google geosite:github --via auto
    sudo proxyctl route add 'regexp:.*' 0.0.0.0/0 ::/0 --via direct

Routes are checked from the top, so the second one takes what the first did not. `regexp:.*`
takes every name, and the two ranges take connections made to a bare address.

`--via auto` is the fastest connection at the moment, also after `use NAME` chose one for
everything else. With one connection it is that one. `proxyctl status` shows what `auto` means
now.

- `proxyctl geo search WORD` finds list names. A name on no list goes direct, so look at a site
  that does not work with the browser's network tools and add its other names
  (`domain:example.org`).
- A new route goes to the end, after the direct one, where nothing reaches it. Give it a place:
  `route add domain:example.org --via auto --at 1`.
- "Direct" means the core connects from this machine. The kill list does not change that: a name
  on the list that no route sends to a connection leaves directly. `proxyctl doctor` lists such
  names.

## Presets

A preset is a set of rules kept as data. None is applied unless you ask for it:

    sudo proxyctl init --preset generic              # on a new machine
    sudo proxyctl preset apply NAME                  # later
    proxyctl preset show NAME                        # what it would add

- `generic`: DNS rules that ask `.lan`, `.home.arpa` and `.internal` names on the network's
  DNS. Replaces the `default` geo files with `v2fly/domain-list-community` and `v2fly/geoip`.
- `iran`: the `ir` lists go direct and their names are asked on the network's DNS. Geo files
  from `Chocolate4U/Iran-v2ray-rules`.
- `russia`: the same for the `ru` lists, from `runetfreedom/russia-v2ray-rules-dat`. The geosite
  file is about 90 MB.
- `china`: the same for the `cn` lists, from `Loyalsoldier/v2ray-rules-dat`. With guard on,
  dnsmasq gets about 100,000 names from it and uses about 30 MB of memory.
- `ai-services`: a kill list of names and address ranges. No geo files.

Direct routes are `--always` routes, so pinned ports follow them too. Applying a preset only
adds what is not there; applying it again refreshes the geo files if they changed. There is no
"remove preset": use `route remove`, `dns remove`, `guard kill remove` and `geo remove`.

The geo files are downloaded through the proxy and must match the published SHA-256. If the
download does not work yet, get the two files another way and pass them:
`preset apply NAME --geosite FILE --geoip FILE`. Files without the categories the preset names
are refused.

The presets are in `src/proxyctl/data/presets/`, one TOML file each.

## Keeping geo files fresh

`proxyctl geo update` updates every source that has a URL, and so do the automatic updates
([updates.md](updates.md)). The `default` files first come with the core. They are updated from
`XTLS/Xray-rules-dat`, where Xray's releases take them, until you give other URLs:
`geo add default --geosite URL --geoip URL`. Files given from disk are left alone.

A new file is tried with the current config first. It is refused when a list that a route, a DNS
rule or the kill list uses is no longer in it.
