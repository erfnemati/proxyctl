# Test image for `make test-container`: Debian 13 with Python, a pinned Xray release (checked
# against its SHA-256), guard's programs (nftables, dnsmasq, dnscrypt-proxy), what the tools
# need (git, ssh, netcat, sudo), the shells for completion and stand-ins for systemctl,
# systemd-run and journalctl. The same image runs the fake upstream and
# the client. Build it with --network host only if the build needs a local HTTP proxy.
FROM debian:trixie-slim AS fetch
ARG http_proxy
ARG https_proxy
ARG XRAY_VERSION=26.12.22
ARG XRAY_SHA256=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends \
      curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL --retry 3 -o /Xray-linux-64.zip \
      "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip" \
    && echo "${XRAY_SHA256}  /Xray-linux-64.zip" | sha256sum -c -

FROM debian:trixie-slim
ARG http_proxy
ARG https_proxy
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq --no-install-recommends \
      python3 curl ca-certificates procps iproute2 systemd nftables dnsmasq-base \
      dnscrypt-proxy openssl sqlite3 git openssh-client openssh-server netcat-openbsd sudo \
      bash-completion zsh fish man-db groff-base \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch /Xray-linux-64.zip /opt/proxyctl-test/Xray-linux-64.zip
RUN python3 -c "import zipfile; zipfile.ZipFile('/opt/proxyctl-test/Xray-linux-64.zip').extract('xray', '/opt/proxyctl-test')" \
    && chmod 755 /opt/proxyctl-test/xray
# systemd itself does not run in an unprivileged container; this stand-in starts the units.
COPY fake_systemctl.py /usr/local/bin/systemctl
COPY fake_systemd_run.py /usr/local/bin/systemd-run
COPY fake_journalctl.py /usr/local/bin/journalctl
RUN chmod 755 /usr/local/bin/systemctl /usr/local/bin/systemd-run /usr/local/bin/journalctl \
    && printf '#!/bin/sh\nPYTHONPATH=/src/src exec python3 -m proxyctl "$@"\n' > /usr/local/bin/proxyctl \
    && chmod 755 /usr/local/bin/proxyctl
