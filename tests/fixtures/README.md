# Test fixtures

Everything here is made up: hosts are example.com names or documentation addresses, keys are
patterned placeholders.

- `links.txt`: share links covering every protocol, transport and security proxyctl reads.
- `state-v1.json`: a state.json in schema version 1.
- `xray/legacy-*.json`: Xray configs that the earlier private `proxyctl` script wrote for the
  links in `links.txt` and the routes, pins and active connection in `xray/scenarios.json`
  (`n` is how many links, from the top, each scenario uses). They were generated once and are
  kept as golden files: `tests/unit/test_xray.py` renders the same inputs with the new code and
  expects identical output. The old script sent `geoip:ir` and `geosite:ir` direct by itself;
  the test adds them as two `--always` routes, which is how migration maps them.
