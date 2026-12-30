"""Writing files safely: the one atomic write the modules share, and what differs between Windows
and the rest when files are locked, replaced and owned."""
import contextlib
import os
import time

WINDOWS = os.name == "nt"

if WINDOWS:
    import msvcrt

    def lock_file(fd):
        """Wait for the lock on an open file."""
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                time.sleep(0.05)

    def unlock_file(fd):
        os.lseek(fd, 0, os.SEEK_SET)
        with contextlib.suppress(OSError):
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def lock_file(fd):
        """Wait for the lock on an open file."""
        fcntl.flock(fd, fcntl.LOCK_EX)

    def unlock_file(fd):
        fcntl.flock(fd, fcntl.LOCK_UN)


def replace(src, dst):
    """os.replace(). On Windows a file that somebody reads right now cannot be replaced, so it is
    tried for a moment; and a link to a folder has to go first."""
    if not WINDOWS:
        os.replace(src, dst)
        return
    deadline = time.monotonic() + 5
    while True:
        try:
            if os.path.islink(dst):
                os.unlink(dst)
            os.replace(src, dst)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def own(path, uid, gid):
    """os.chown(), where files have an owner and a group. On Windows the folders' own access
    lists decide (platform/windows.py)."""
    if not WINDOWS:
        os.chown(path, uid, gid)


def write_atomic(path, data, mode=0o644):
    """Replace `path` with `data` (text or bytes) in one step, making its directory if needed.
    The temporary file is never more open than `mode`, so a secret is not readable even for a
    moment."""
    if isinstance(data, str):
        data = data.encode()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)    # the umask may have taken bits away
    replace(tmp, path)
