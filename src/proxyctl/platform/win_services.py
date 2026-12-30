"""Windows services: the few calls of the service manager that proxyctl needs, and the program
behind each of its services.

Windows starts a service only if the program answers the service manager, which Xray does not. So
every service of proxyctl is Python running this module with the path of a unit, a JSON file in
the `services` folder that says what to do:

    kind     keep    run argv, start it again when it ends (the core)
             every   run argv every `seconds` (updates)
             once    run argv and end (guard at boot)
             watch   run argv when one of `files` changes (mirroring v2rayN)
             wait    after `seconds`, or at the time `end`, run argv; when that fails or hangs,
                     give the network back without it (a guard trial)
             call    call the function `call` ("module:name") with this Host (guard's DNS)
    argv, env, log, account, depends, start ("auto" or "demand")

Everything a service starts is in one job object with it, so nothing stays behind when it ends.
"""
import contextlib
import ctypes
import importlib
import json
import os
import subprocess
import sys
import threading
import time
from ctypes import wintypes as w

from proxyctl.platform.win_api import PTR, failed, fn

STOPPED, START_PENDING, STOP_PENDING, RUNNING, PAUSED = 1, 2, 3, 4, 7
AUTO, DEMAND = 2, 3
NO_CHANGE = 0xFFFFFFFF
ALL_ACCESS = 0xF01FF
LOOK = 0x0001 | 0x0004                 # query config and status
MARKED_FOR_DELETE, NOT_THERE, RUNS_ALREADY, NOT_ACTIVE = 1072, 1060, 1056, 1062
RELOAD = 128                           # our own control code
AGAIN = 5                              # seconds before a program that ended starts again
FIRST_RUN = 120                        # a job of `every` waits this long after the start
LIMIT = 90                             # a trial's revert may take this long
NO_WINDOW = 0x08000000
MAX_LOG, KEEP_LOG = 10_000_000, 1_000_000


class _Status(ctypes.Structure):
    _fields_ = [(n, w.DWORD) for n in ("type", "state", "accepts", "code", "own_code",
                                       "checkpoint", "hint", "pid", "flags")]


class _Config(ctypes.Structure):
    _fields_ = [("type", w.DWORD), ("start", w.DWORD), ("error", w.DWORD), ("path", w.LPWSTR),
                ("group", w.LPWSTR), ("tag", w.DWORD), ("depends", w.LPWSTR),
                ("account", w.LPWSTR), ("display", w.LPWSTR)]


# ---------- the service manager ----------

class Services:
    """Every method opens and closes its own handles. `name` is a service's name."""

    @contextlib.contextmanager
    def _open(self, name, access):
        """The service's handle, or None when there is no such service."""
        close = fn("advapi32", "CloseServiceHandle", w.BOOL, PTR)
        manager = fn("advapi32", "OpenSCManagerW", PTR, w.LPCWSTR, w.LPCWSTR, w.DWORD)(
            None, None, 1)
        if not manager:
            raise failed("the service manager does not answer")
        try:
            handle = fn("advapi32", "OpenServiceW", PTR, PTR, w.LPCWSTR, w.DWORD)(
                manager, name, access)
            if not handle and ctypes.get_last_error() != NOT_THERE:
                raise failed(f"the service {name} cannot be opened")
            try:
                yield handle
            finally:
                if handle:
                    close(handle)
        finally:
            close(manager)

    def install(self, name, display, command, account, start, depends):
        """Create the service, or change it to this. It is not started."""
        words = "\0".join(depends) + "\0\0"
        with self._open(name, ALL_ACCESS) as s:
            if s:
                if not fn("advapi32", "ChangeServiceConfigW", w.BOOL, PTR, w.DWORD, w.DWORD,
                          w.DWORD, w.LPCWSTR, w.LPCWSTR, PTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR,
                          w.LPCWSTR)(s, 0x10, NO_CHANGE, 1, command, None, None, words, account,
                                     None, display):
                    raise failed(f"the service {name} could not be changed")
                self._again(s, name)
                return
        make = fn("advapi32", "CreateServiceW", PTR, PTR, w.LPCWSTR, w.LPCWSTR, w.DWORD, w.DWORD,
                  w.DWORD, w.DWORD, w.LPCWSTR, w.LPCWSTR, PTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR)
        close = fn("advapi32", "CloseServiceHandle", w.BOOL, PTR)
        manager = fn("advapi32", "OpenSCManagerW", PTR, w.LPCWSTR, w.LPCWSTR, w.DWORD)(
            None, None, 3)
        if not manager:
            raise failed("the service manager does not answer")
        try:
            for _ in range(40):          # one that is being deleted goes in a moment
                s = make(manager, name, display, ALL_ACCESS, 0x10, start, 1, command, None, None,
                         words, account, None)
                if s or ctypes.get_last_error() != MARKED_FOR_DELETE:
                    break
                time.sleep(0.25)
            if not s:
                raise failed(f"the service {name} could not be made")
            try:
                self._again(s, name)
            finally:
                close(s)
        finally:
            close(manager)

    @staticmethod
    def _again(s, name):
        """Windows starts it again after a second when it ends without having been stopped."""
        class Action(ctypes.Structure):
            _fields_ = [("type", w.DWORD), ("delay", w.DWORD)]

        class Actions(ctypes.Structure):
            _fields_ = [("reset", w.DWORD), ("message", w.LPWSTR), ("command", w.LPWSTR),
                        ("count", w.DWORD), ("actions", ctypes.POINTER(Action))]
        change = fn("advapi32", "ChangeServiceConfig2W", w.BOOL, PTR, w.DWORD, PTR)
        actions = (Action * 1)(Action(1, 1000))
        also = w.BOOL(True)             # also when it ended with an error, not only a crash
        if not change(s, 2, ctypes.byref(Actions(3600, None, None, 1, actions))) \
                or not change(s, 4, ctypes.byref(also)):
            raise failed(f"the service {name} could not be set up")

    def delete(self, name):
        with self._open(name, ALL_ACCESS) as s:
            return not s or bool(fn("advapi32", "DeleteService", w.BOOL, PTR)(s)) \
                or ctypes.get_last_error() == MARKED_FOR_DELETE

    def set_start(self, name, start):
        with self._open(name, ALL_ACCESS) as s:
            return bool(s) and bool(fn(
                "advapi32", "ChangeServiceConfigW", w.BOOL, PTR, w.DWORD, w.DWORD, w.DWORD,
                w.LPCWSTR, w.LPCWSTR, PTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR)(
                s, NO_CHANGE, start, NO_CHANGE, None, None, None, None, None, None, None))

    def start_type(self, name):
        """AUTO, DEMAND..., or None when there is no such service."""
        with self._open(name, LOOK) as s:
            if not s:
                return None
            size, buf = w.DWORD(), ctypes.create_string_buffer(8192)
            if not fn("advapi32", "QueryServiceConfigW", w.BOOL, PTR, PTR, w.DWORD, PTR)(
                    s, buf, 8192, ctypes.byref(size)):
                raise failed(f"the service {name} cannot be read")
            return ctypes.cast(buf, ctypes.POINTER(_Config)).contents.start

    @staticmethod
    def _status(s):
        status, size = _Status(), w.DWORD()
        if not fn("advapi32", "QueryServiceStatusEx", w.BOOL, PTR, ctypes.c_int, PTR, w.DWORD,
                  PTR)(s, 0, ctypes.byref(status), ctypes.sizeof(status), ctypes.byref(size)):
            return None
        return status

    def status(self, name):
        """(state, exit code, process id), or None when there is no such service."""
        with self._open(name, LOOK) as s:
            got = self._status(s) if s else None
            return got and (got.state, got.own_code or got.code, got.pid)

    def _wait(self, s, states, seconds):
        end = time.monotonic() + seconds
        while True:
            got = self._status(s)
            if got is None or got.state in states:
                return got is not None
            if time.monotonic() >= end:
                return False
            time.sleep(0.05)

    def start(self, name, wait=True):
        with self._open(name, ALL_ACCESS) as s:
            if not s:
                return False
            begin = fn("advapi32", "StartServiceW", w.BOOL, PTR, w.DWORD, PTR)
            self._wait(s, (STOPPED, START_PENDING, RUNNING, PAUSED), 30)
            if not begin(s, 0, None) and ctypes.get_last_error() != RUNS_ALREADY:
                return False
            # One that does its work at once may have ended already.
            return self._wait(s, (RUNNING, PAUSED, STOPPED), 30) if wait else True

    def stop(self, name):
        with self._open(name, ALL_ACCESS) as s:
            if not s:
                return True
            self._wait(s, (STOPPED, RUNNING, PAUSED), 30)
            self._control(s, 1)
            return self._wait(s, (STOPPED,), 30)

    @staticmethod
    def _control(s, code):
        status = _Status()
        return bool(fn("advapi32", "ControlService", w.BOOL, PTR, w.DWORD, PTR)(
            s, code, ctypes.byref(status)))

    def reload(self, name):
        with self._open(name, ALL_ACCESS) as s:
            return bool(s) and self._control(s, RELOAD)


# ---------- the program behind a service ----------

class Log:
    """What a service writes, in a file that is cut when it gets long."""

    def __init__(self, path):
        self.path, self.lock, self.file = path, threading.Lock(), None
        with contextlib.suppress(OSError):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self.file = open(path, "ab", buffering=0)

    def write(self, data):
        with self.lock:
            if self.file is None:
                return
            with contextlib.suppress(OSError):
                self.file.write(data)
                if self.file.tell() > MAX_LOG:
                    self._cut()

    def _cut(self):
        self.file.close()
        with open(self.path, "rb") as f:
            f.seek(-KEEP_LOG, os.SEEK_END)
            rest = f.read()
        with open(self.path + ".old", "wb") as f:
            f.write(rest)
        self.file = open(self.path, "wb", buffering=0)

    def say(self, text):
        self.write((time.strftime("%Y/%m/%d %H:%M:%S ") + text + "\n").encode("utf-8", "replace"))


class Host:
    """Does what a unit says. `stopping` and `reload` are set by the service manager; `report`
    tells it the state."""

    def __init__(self, unit, report=lambda state, code=0: None):
        self.unit, self.report = unit, report
        self.log = Log(unit["log"])
        self.stopping, self.reload = threading.Event(), threading.Event()

    def spawn(self, argv, **more):
        """Start a program whose output goes to the log."""
        env = {**os.environ, **(self.unit.get("env") or {})}
        p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, creationflags=NO_WINDOW if os.name == "nt"
                             else 0, **more)
        threading.Thread(target=self._copy, args=(p,), daemon=True).start()
        return p

    def _copy(self, p):
        with p.stdout:
            for line in iter(p.stdout.readline, b""):
                self.log.write(line)

    def _until(self, p, limit=None):
        """Wait for a program; ends it when the service stops or the time is over. Its exit
        status, or None when it was ended."""
        end = time.monotonic() + limit if limit else None
        while p.poll() is None:
            if self.stopping.wait(0.1) or (end and time.monotonic() >= end):
                with contextlib.suppress(OSError):
                    p.kill()
                p.wait()
                return None
        return p.returncode

    def _once(self, limit=None):
        try:
            return self._until(self.spawn(self.unit["argv"]), limit)
        except OSError as e:
            self.log.say(f"proxyctl: {self.unit['argv'][0]} does not start ({e.strerror})")
            return 127

    def run(self):
        """Returns the service's exit code."""
        return getattr(self, "do_" + self.unit["kind"])()

    def do_keep(self):
        while not self.stopping.is_set():
            try:
                p = self.spawn(self.unit["argv"])
            except OSError as e:
                self.log.say(f"proxyctl: {self.unit['argv'][0]} does not start ({e.strerror})")
            else:
                self.report(RUNNING)
                self._until(p)
            if not self.stopping.is_set():
                self.report(PAUSED)      # seen as "not running" until it is up again
                self.stopping.wait(self.unit.get("again", AGAIN))
        return 0

    def do_every(self):
        self.report(RUNNING)
        wait = self.unit.get("first", FIRST_RUN)
        while not self.stopping.wait(wait):
            self._once()
            wait = self.unit["seconds"]
        return 0

    def do_once(self):
        self.report(RUNNING)
        return 0 if self._once() in (0, None) else 1

    @staticmethod
    def marks(files):
        """What changes when one of the files does."""
        out = []
        for f in files:
            try:
                st = os.stat(f)
                out.append((st.st_mtime_ns, st.st_size))
            except OSError:
                out.append(None)
        return out

    def do_watch(self):
        self.report(RUNNING)
        seen = self.marks(self.unit["files"])
        while not self.stopping.wait(2):
            now = self.marks(self.unit["files"])
            if now == seen:
                continue
            while not self.stopping.wait(2):         # until it is written completely
                seen, now = now, self.marks(self.unit["files"])
                if now == seen:
                    self._once()
                    break
        return 0

    def do_wait(self):
        """The end of a guard trial. It looks at the clock too: the seconds stand still while the
        PC sleeps."""
        from proxyctl.guard import windows as guard  # loaded before anything can break
        self.report(RUNNING)
        end = time.monotonic() + self.unit["seconds"]
        while time.monotonic() < end and time.time() < self.unit["end"]:
            if self.stopping.wait(0.5):
                return 0
        got = self._once(LIMIT)
        if got == 0 or self.stopping.is_set():
            return 0
        self.log.say("proxyctl: guard revert did not work; giving the network back without it")
        for what in guard.emergency_off():
            self.log.say("proxyctl: " + what)
        return 0

    def do_call(self):
        module, _, name = self.unit["call"].partition(":")
        return getattr(importlib.import_module(module), name)(self)


def in_job():
    """Put this process, and all it will start, into a job that ends with it."""
    class Limits(ctypes.Structure):      # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        _fields_ = [("times", ctypes.c_int64 * 2), ("flags", w.DWORD),
                    ("sizes", ctypes.c_size_t * 2), ("active", w.DWORD),
                    ("affinity", ctypes.c_size_t), ("priority", w.DWORD),
                    ("scheduling", w.DWORD), ("io", ctypes.c_uint64 * 6),
                    ("memory", ctypes.c_size_t * 4)]
    job = fn("kernel32", "CreateJobObjectW", w.HANDLE, PTR, w.LPCWSTR)(None, None)
    limits = Limits()
    limits.flags = 0x2000                # kill on close
    fn("kernel32", "SetInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, PTR, w.DWORD)(
        job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
    fn("kernel32", "AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)(job, w.HANDLE(-1))
    return job                           # never closed: Windows does that when we end


def main(path):
    """What the service manager starts: `python -m proxyctl.platform.win_services UNIT`."""
    with open(path, encoding="utf-8") as f:
        unit = json.load(f)
    name = unit["name"]
    unit.setdefault("env", {})["PROXYCTL_JOB"] = name

    handler_type = ctypes.WINFUNCTYPE(w.DWORD, w.DWORD, w.DWORD, PTR, PTR)
    main_type = ctypes.WINFUNCTYPE(None, w.DWORD, PTR)

    class Entry(ctypes.Structure):
        _fields_ = [("name", w.LPWSTR), ("main", main_type)]

    class Report(ctypes.Structure):
        _fields_ = _Status._fields_[:7]

    handle, host = PTR(), None

    def report(state, code=0):
        accepts = 0 if state in (STOPPED, START_PENDING, STOP_PENDING) else 5   # stop, shutdown
        s = Report(0x10, state, accepts, 1066 if code else 0, code, 0, 30000 if state in (
            START_PENDING, STOP_PENDING) else 0)
        fn("advapi32", "SetServiceStatus", w.BOOL, PTR, PTR)(handle, ctypes.byref(s))

    @handler_type
    def handler(control, _event, _data, _context):
        if control in (1, 5):
            report(STOP_PENDING)
            host.stopping.set()
        elif control == RELOAD:
            host.reload.set()
        elif control != 4:               # 4 only asks whether we are there
            return 120
        return 0

    @main_type
    def service(_argc, _argv):
        nonlocal handle, host
        host = Host(unit, report)
        handle = PTR(fn("advapi32", "RegisterServiceCtrlHandlerExW", PTR, w.LPCWSTR, handler_type,
                        PTR)(name, handler, None))
        report(START_PENDING)
        code = 1
        try:
            code = host.run()
        except BaseException as e:       # noqa: BLE001 - Windows starts it again
            host.log.say(f"proxyctl: {name} ended by {type(e).__name__}: {e}")
        # Not reported when it failed: Windows then sees that it ended and starts it again.
        if code and not host.stopping.is_set() and unit["kind"] not in ("once", "wait"):
            os._exit(1)
        report(STOPPED, 0)

    job = in_job()
    table = (Entry * 2)(Entry(name, service), Entry(None, main_type()))
    ok = fn("advapi32", "StartServiceCtrlDispatcherW", w.BOOL, PTR)(table)
    del job
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
