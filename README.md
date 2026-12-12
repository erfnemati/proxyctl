# proxyctl

One command-line tool for a Linux machine whose traffic should leave through a local proxy. It
runs a proxy core (Xray first), manages connections, subscriptions, routes, pinned ports,
automatic selection and speed tests, and (later) guards the machine with a kill switch and
split DNS.

Status: early development, not ready for use. The design is in `docs/plan.md`; progress and
how to run the tests are in `docs/development.md`.

License: MIT.
