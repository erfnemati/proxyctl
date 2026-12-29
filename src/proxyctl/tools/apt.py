"""apt: its own drop-in in apt.conf.d."""
import os
import tempfile

from proxyctl.tools.base import OFF, ON, Proof, Tool, drop, host_port, put, unset_proxy

CONF = "etc/apt/apt.conf.d/95proxyctl"


class Apt(Tool):
    name = "apt"
    summary = f"/{CONF}: apt downloads through the proxy, with three retries"
    program = "apt-get"
    systems = ("linux",)

    @property
    def conf(self):
        return self.paths.under(CONF)

    def state(self):
        return self._file_state(self.conf, f'"{self.url}"')

    def turn_on(self):
        put(self.conf, f"""// proxyctl: apt goes through the proxy (undo: proxyctl tools off apt)
Acquire::http::Proxy "{self.url}";
Acquire::https::Proxy "{self.url}";
Acquire::Retries "3";
""")
        return ON

    def turn_off(self):
        drop(self.conf)
        return OFF

    def prove(self):
        url = self.ctx.settings.doctor.apt_url
        host, port = host_port(url)
        # apt-helper downloads with apt's own settings, so this tests Acquire::*::Proxy.
        with tempfile.TemporaryDirectory(prefix="proxyctl-apt-") as d:
            os.chmod(d, 0o755)
            rc, _ = self.platform.run(unset_proxy() + [
                "/usr/lib/apt/apt-helper", "download-file", url, os.path.join(d, "file")],
                timeout=90)
        if rc != 0:
            return Proof(False, f"apt-helper could not download from {host}")
        return Proof(True, f"apt-helper downloaded from {host}", host, port)
