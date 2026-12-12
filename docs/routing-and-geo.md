# Routing and geo files

This page covers presets; the commands are in `cli.md` (`route`, `dns`, `geo`, `guard kill`).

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
categories the preset names are refused. `proxyctl geo update` (or `update`) keeps them fresh.

The presets are in `src/proxyctl/data/presets/`, one TOML file each.
