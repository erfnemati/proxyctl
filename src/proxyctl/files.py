"""Writing files safely: the one atomic write the modules share."""
import contextlib
import os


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
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)    # the umask may have taken bits away
    os.replace(tmp, path)
