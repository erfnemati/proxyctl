"""state.json: written only by proxyctl, atomically and under a lock.

`Store.load()` reads and validates the file (a missing file is an empty state). A file with an
older schema version is upgraded in memory; the next `save()` keeps the old file as
`state.json.v<N>` before writing the new one. A newer version than this proxyctl knows is
refused, so an old binary never rewrites a newer file.
"""
import contextlib
import json
import os
import shutil
import tempfile

from proxyctl.files import lock_file, replace, unlock_file
from proxyctl.model import SCHEMA_VERSION, Invalid, State

# version N -> function that turns a version N dict into version N + 1
UPGRADES = {}


class StoreError(Exception):
    """state.json cannot be read or written. Safe to print."""


def upgrade(data):
    """Bring a parsed state dict to SCHEMA_VERSION; return (data, old_version)."""
    if not isinstance(data, dict):
        raise StoreError("state.json is not a JSON object")
    v = data.get("version", 1)
    if isinstance(v, bool) or not isinstance(v, int) or v < 1:
        raise StoreError("state.json has no usable schema version")
    if v > SCHEMA_VERSION:
        raise StoreError(f"state.json has schema version {v}; this proxyctl knows up to "
                         f"{SCHEMA_VERSION}, so upgrade proxyctl")
    old = v
    while v < SCHEMA_VERSION:
        data = UPGRADES[v](data)
        v += 1
        data["version"] = v
    return data, old


class Store:
    def __init__(self, path, lock_path=None):
        self.path = path
        self.lock_path = lock_path or path + ".lock"
        self.loaded_version = None

    @contextlib.contextmanager
    def locked(self):
        """Hold the lock for a read-change-write cycle; other proxyctl runs wait."""
        os.makedirs(os.path.dirname(self.lock_path) or ".", exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            lock_file(fd)
            yield self
        finally:
            unlock_file(fd)
            os.close(fd)

    def exists(self):
        return os.path.exists(self.path)

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            self.loaded_version = SCHEMA_VERSION
            return State()
        except PermissionError:
            raise StoreError(f"can't read {self.path} (run as root)") from None
        try:
            data = json.loads(text)
        except ValueError:
            raise StoreError(f"{self.path} is not valid JSON") from None
        data, self.loaded_version = upgrade(data)
        try:
            return State.from_dict(data)
        except Invalid as e:
            raise StoreError(f"{self.path}: {e}") from None

    def save(self, state):
        """Write atomically with mode 0600. Keeps the pre-upgrade file once, as .v<N>."""
        d = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(d, mode=0o755, exist_ok=True)  # the core reads its files below
        old = self.loaded_version
        if old is not None and old < SCHEMA_VERSION and os.path.exists(self.path):
            keep = f"{self.path}.v{old}"
            if not os.path.exists(keep):
                shutil.copy2(self.path, keep)
                os.chmod(keep, 0o600)
        text = json.dumps(state.to_dict(), indent=2, ensure_ascii=False) + "\n"
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise
        self.loaded_version = SCHEMA_VERSION
