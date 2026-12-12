"""Run a function as another user, in a child process.

Files in a user's folders are read and written this way, never as root, so a symlink there
cannot point root's reads or writes elsewhere."""
import json
import os


def run_as(uid, gid, fn):
    """(status, value) of fn() run with the user's ids (in-process when we are that user).
    Status 0 is ok; the value must be JSON-able."""
    if os.geteuid() == uid:
        try:
            return 0, fn()
        except OSError:
            return 1, None
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(read)
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            data = json.dumps(fn()).encode()
            with os.fdopen(write, "wb") as f:
                f.write(data)
            code = 0
        except BaseException:   # noqa: BLE001 - the child must always exit here
            code = 1
        finally:
            os._exit(code)
    os.close(write)
    with os.fdopen(read, "rb") as f:
        data = f.read()
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    try:
        return status, json.loads(data) if status == 0 else None
    except ValueError:
        return 1, None
