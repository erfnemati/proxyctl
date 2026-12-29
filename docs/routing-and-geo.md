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

proxyctl ships with no region or service built in. A preset is data you opt into:

    sudo proxyctl init --preset iran --preset ai-services     # on a new machine
    sudo proxyctl preset apply russia                         # later
    proxyctl preset show china                                # what it would add

| Preset | Adds | Geo source (release files on GitHub) |
|---|---|---|
| `generic` | DNS rules: `.lan`, `.home.arpa`, `.internal` on the network's DNS | replaces `default` with `v2fly/domain-list-community` and `v2fly/geoip` |
| `iran` | `ir` sites and addresses direct, their names on the network's DNS | `iran`: `Chocolate4U/Iran-v2ray-rules` |
| `russia` | Russian sites and addresses direct, their names on the network's DNS | `russia`: `runetfreedom/russia-v2ray-rules-dat` |
| `china` | mainland sites and addresses direct, their names on the network's DNS | `china`: `Loyalsoldier/v2ray-rules-dat` |
| `ai-services` | a kill list: Anthropic, OpenAI, Google's AI, xAI, and Anthropic's address ranges | none |

Direct routes are `--always` routes, so pinned ports follow them too. Applying a preset only
adds what is not there; applying it again only refreshes the geo files when they changed. There
is no "remove preset": use `route remove`, `dns remove`, `guard kill remove` and `geo remove`.

The geo files come from the preset's URL through the proxy and must match the published SHA-256.
When that does not work yet (a new machine with no connection), download the two files some
other way and give them: `preset apply iran --geosite FILE --geoip FILE`. Files without the
categories the preset names are refused.

The presets are in `src/proxyctl/data/presets/`, one TOML file each.

## Keeping geo files fresh

`proxyctl geo update` updates every source that has a URL, and so do the automatic updates
([updates.md](updates.md)). The `default` files first come with the core. They are updated from
`XTLS/Xray-rules-dat`, where Xray's releases take them, until you give other URLs:
`geo add default --geosite URL --geoip URL`. Files given from disk are left alone.

A new file is tried with the current config first. It is refused when a list that a route, a DNS
rule or the kill list uses is no longer in it.
