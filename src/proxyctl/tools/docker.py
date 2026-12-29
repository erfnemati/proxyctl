"""Docker: a systemd drop-in, so the daemon pulls images through the proxy."""
import os
import time

from proxyctl.tools.base import (
    OFF,
    ON,
    Proof,
    Tool,
    ToolError,
    drop,
    no_proxy,
    put,
    read,
)

DROPIN = "docker.service.d/proxyctl.conf"
DAEMON = "docker.service"


class Docker(Tool):
    name = "docker"
    summary = ("a docker.service drop-in: image pulls through the proxy (restarts a running "
               "Docker)")
    program = "dockerd"
    absent = "Docker is not installed"
    systems = ("linux",)
    # migrate: the old drop-in set the same values, so the daemon need not restart
    keep_running = False

    @property
    def dropin(self):
        return os.path.join(self.paths.units, DROPIN)

    def state(self):
        state, detail = self._file_state(self.dropin, f"HTTPS_PROXY={self.url}\"")
        if state != OFF and self.platform.is_failed(DAEMON):
            detail = "docker.service has failed (proxyctl tools on docker)"
        return state, detail

    def turn_on(self):
        changed = put(self.dropin, f"""# proxyctl: image pulls go through the local proxy.
[Service]
Environment="HTTP_PROXY={self.url}" "HTTPS_PROXY={self.url}" \
"NO_PROXY={no_proxy(self.ctx.settings)}"
""")
        self._restart(changed)
        return ON

    def turn_off(self):
        changed = drop(self.dropin)
        if self.installed():
            self._restart(changed)
        elif changed:
            self.platform.daemon_reload()
        return OFF

    def _restart(self, changed):
        """Restart a running Docker when the drop-in changed, and one left "failed" (for
        example by quick toggles) in any case. A Docker stopped on purpose stays stopped."""
        plat = self.platform
        if changed:
            plat.daemon_reload()
        if self.keep_running and not plat.is_failed(DAEMON):
            return
        if not ((changed and plat.is_active(DAEMON)) or plat.is_failed(DAEMON)):
            return
        self.ctx.say("restarting docker (containers without a restart policy stay stopped)")
        for unit in (DAEMON, "docker.socket"):
            plat.service("reset-failed", unit)
        plat.service("restart", DAEMON)
        deadline = time.monotonic() + self.ctx.wait_seconds
        while not plat.is_active(DAEMON):
            if time.monotonic() >= deadline:
                raise ToolError("docker.service is not running after the restart; see: "
                                "systemctl status docker")
            time.sleep(0.25)

    def prove(self):
        image = self.ctx.settings.doctor.docker_image
        first = image.split("/", 1)[0] if "/" in image else ""
        if "." in first or ":" in first:
            host, _, port = first.partition(":")
            port = int(port) if port.isdigit() else 443
        else:
            host, port = "registry-1.docker.io", 443
        plat = self.platform
        rc, env = plat.run(["systemctl", "show", "docker", "-p", "Environment", "--value"])
        if rc == 0 and f"HTTPS_PROXY={self.url}" not in env:
            return Proof(False, "the drop-in is there but dockerd has not loaded it "
                                "(systemctl restart docker)")
        if (read(self.dropin) or "") == "":
            return Proof(False, "the drop-in is gone")
        had = plat.run(["docker", "image", "inspect", image])[0] == 0
        if plat.run(["docker", "pull", "-q", image], timeout=180)[0] != 0:
            return Proof(False, f"dockerd could not pull {image}")
        if not had:
            plat.run(["docker", "rmi", "-f", image])
        return Proof(True, f"dockerd pulled {image}", host, port)
