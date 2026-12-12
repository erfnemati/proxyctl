#!/usr/bin/env python3
"""A stand-in for `systemd-run --unit U --on-active=Ns ... CMD...` in the test container: a
detached process that waits, then runs CMD. While it waits its pid is in
/run/fake-systemd/U.timer.pid, so the stand-in systemctl can stop the timer and tell whether it
is active; just before CMD runs the pid file goes, as a real timer elapses (stopping it then does
not kill the job)."""
import os
import sys
import time

RUN = "/run/fake-systemd"


def main(argv):
    unit, seconds, i = None, None, 0
    while i < len(argv) and argv[i].startswith("-"):
        a = argv[i]
        if a == "--unit":
            unit, i = argv[i + 1], i + 2
            continue
        if a.startswith("--unit="):
            unit = a.split("=", 1)[1]
        elif a.startswith("--on-active="):
            seconds = int(a.split("=", 1)[1].rstrip("s"))
        i += 1
    cmd = argv[i:]
    if not unit or seconds is None or not cmd:
        print("fake systemd-run: needs --unit, --on-active and a command", file=sys.stderr)
        return 1
    os.makedirs(RUN, exist_ok=True)
    pidfile = os.path.join(RUN, unit + ".timer.pid")
    r, w = os.pipe()
    if os.fork() == 0:
        os.setsid()
        pid = os.fork()
        if pid:
            os.write(w, str(pid).encode())
            os._exit(0)
        os.close(r)
        os.close(w)
        log = os.open(f"/var/log/fake-systemd-{unit}.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                      0o600)
        os.dup2(log, 1)
        os.dup2(log, 2)
        time.sleep(seconds)
        try:
            os.unlink(pidfile)
        except FileNotFoundError:
            pass
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        try:
            os.execve(cmd[0], cmd, env)
        finally:
            os._exit(203)
    os.close(w)
    pid = int(os.read(r, 32))
    os.close(r)
    os.wait()
    with open(pidfile, "w") as f:
        f.write(str(pid))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
