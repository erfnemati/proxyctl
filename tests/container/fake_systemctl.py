#!/usr/bin/env python3
"""A small stand-in for systemctl in the test container, where systemd cannot run without
--privileged. It reads [Service] User, Group, Environment, AmbientCapabilities and ExecStart of
units in /etc/systemd/system and starts them as background processes (ambient capabilities
through setpriv). Restart=, the sandbox options and start limits are not emulated: a unit that
exits stays down, which is what the rollback tests need. Timers are the processes that the
stand-in systemd-run (fake_systemd_run.py) leaves; path units are only marked enabled.
Supported: daemon-reload, start, stop, restart, reset-failed, enable, disable, is-active,
is-enabled, status.
"""
import grp
import os
import pwd
import shlex
import signal
import sys
import time

UNITS = "/etc/systemd/system"
RUN = "/run/fake-systemd"


def unit_file(name):
    if not name.endswith((".service", ".timer", ".path")):
        name += ".service"
    return name, os.path.join(UNITS, name)


def parse(path):
    svc = {"env": {}}
    section = None
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("["):
                section = line.strip("[]")
                continue
            if section != "Service" or "=" not in line:
                continue
            k, _, v = line.partition("=")
            if k == "Environment":
                for item in shlex.split(v):
                    ek, _, ev = item.partition("=")
                    svc["env"][ek] = ev
            else:
                svc[k] = v
    return svc


def pid_of(name):
    try:
        with open(os.path.join(RUN, name + ".pid")) as f:
            pid = int(f.read())
    except (FileNotFoundError, ValueError):
        return None
    try:
        with open(f"/proc/{pid}/stat") as f:
            if f.read().split(") ", 1)[1][0] == "Z":
                return None
    except (FileNotFoundError, IndexError):
        return None
    return pid


def start(name, path):
    if pid_of(name):
        return 0
    if name.endswith((".timer", ".path")):
        return 0
    if not os.path.exists(path):
        print(f"Unit {name} not found.", file=sys.stderr)
        return 5
    svc = parse(path)
    argv = shlex.split(svc["ExecStart"])
    os.makedirs(RUN, exist_ok=True)
    r, w = os.pipe()
    if os.fork() == 0:
        os.setsid()
        pid = os.fork()
        if pid:
            os.write(w, str(pid).encode())
            os._exit(0)
        os.close(r)
        os.close(w)
        log = os.open(f"/var/log/fake-systemd-{name}.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                      0o600)
        os.dup2(log, 1)
        os.dup2(log, 2)
        devnull = os.open(os.devnull, os.O_RDONLY)
        os.dup2(devnull, 0)
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
        env.update(svc["env"])
        caps = [c.lower().replace("cap_", "") for c in svc.get("AmbientCapabilities", "").split()]
        if caps and svc.get("User"):
            # setpriv keeps the capabilities across the change of user, as systemd does.
            pw = pwd.getpwnam(svc["User"])
            gid = grp.getgrnam(svc["Group"]).gr_gid if svc.get("Group") else pw.pw_gid
            plus = ",".join("+" + c for c in caps)
            argv = ["/usr/bin/setpriv", f"--reuid={pw.pw_uid}", f"--regid={gid}",
                    "--clear-groups", f"--inh-caps={plus}", f"--ambient-caps={plus}", "--"] + argv
            svc = dict(svc, User="", Group="")
        if svc.get("Group"):
            gid = grp.getgrnam(svc["Group"]).gr_gid
            os.setgroups([])
            os.setgid(gid)
        if svc.get("User"):
            pw = pwd.getpwnam(svc["User"])
            if not svc.get("Group"):
                os.setgroups([])
                os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
        os.chdir("/")
        try:
            os.execve(argv[0], argv, env)
        finally:
            os._exit(203)
    os.close(w)
    pid = int(os.read(r, 32))
    os.close(r)
    os.wait()
    with open(os.path.join(RUN, name + ".pid"), "w") as f:
        f.write(str(pid))
    return 0


def stop(name):
    pid = pid_of(name)
    if pid:
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            if not pid_of(name):
                break
            time.sleep(0.1)
        else:
            os.kill(pid, signal.SIGKILL)
    try:
        os.unlink(os.path.join(RUN, name + ".pid"))
    except FileNotFoundError:
        pass
    return 0


def main(argv):
    args = [a for a in argv if not a.startswith("-")]
    if not args:
        return 0
    cmd, names = args[0], args[1:]
    if cmd == "daemon-reload":
        return 0
    rc = 0
    for raw in names:
        name, path = unit_file(raw)
        mark = os.path.join(RUN, name + ".enabled")
        if cmd == "start":
            rc |= start(name, path)
        elif cmd == "stop":
            rc |= stop(name)
        elif cmd == "restart":
            stop(name)
            rc |= start(name, path)
        elif cmd == "reset-failed":
            pass
        elif cmd == "enable":
            os.makedirs(RUN, exist_ok=True)
            open(mark, "w").close()
        elif cmd == "disable":
            if os.path.exists(mark):
                os.unlink(mark)
        elif cmd == "is-active":
            up = pid_of(name) is not None
            if "--quiet" not in argv:
                print("active" if up else "inactive")
            rc |= 0 if up else 3
        elif cmd == "is-enabled":
            on = os.path.exists(mark)
            if "--quiet" not in argv:
                print("enabled" if on else "disabled")
            rc |= 0 if on else 1
        elif cmd == "status":
            up = pid_of(name)
            print(f"{name}: {'active (running) pid ' + str(up) if up else 'inactive'}")
            rc |= 0 if up else 3
        else:
            print(f"fake systemctl: '{cmd}' is not supported", file=sys.stderr)
            return 1
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
