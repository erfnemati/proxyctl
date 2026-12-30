"""The DNS settings macOS uses now, read from and changed in its dynamic store.

The dynamic store is what `scutil` shows: the running state of the network, kept in memory by
configd. Guard's DNS is set there and not in the preferences that System Settings writes. So a
restart of the Mac always brings the network's own DNS back, and nothing of the person's settings
is ever changed.

For each network service in use, `Setup:/Network/Service/ID/DNS` (the settings; they win over what
DHCP gave) gets 127.0.0.1 as its server. Where there was no such key it is added as a temporary
one, which configd removes when the process that added it is gone, however it ended. Where there
was one (DNS servers entered by hand) the old value is recorded.
"""
import contextlib
import ctypes
import json
import os
import re

from proxyctl.files import write_atomic
from proxyctl.platform.macos_prefs import Api

OURS = "127.0.0.1"
SETUP = "Setup:/Network/Service/{}/DNS"
STATE = "State:/Network/Service/{}/DNS"
SERVICE = re.compile(r"State:/Network/Service/([^/]+)/IPv[46]$")
WATCH = [r"Setup:/Network/Service/[^/]+/DNS", r"State:/Network/Service/[^/]+/(DNS|IPv4|IPv6)",
         r"State:/Network/Global/(DNS|IPv4|IPv6)"]
# Tunnels bring their own DNS, which guard leaves alone, as it does with VPNs on Linux.
TUNNEL = re.compile(r"(utun|ipsec|ppp|tun|tap|gif|stf|lo|bridge|vmenet|awdl|llw)\d*$")


class Store:
    """A session with the dynamic store. Values are plain Python ones."""

    def __init__(self):
        self.api = Api()
        name = self.api.string("proxyctl")
        self.ref = self.api.SCDynamicStoreCreate(None, name, None, None)
        self.api.CFRelease(name)
        if not self.ref:
            raise OSError("macOS's dynamic store cannot be opened")

    def close(self):
        """Ends the session; configd then removes its temporary keys."""
        if self.ref:
            self.api.CFRelease(self.ref)
            self.ref = None

    def _with(self, key, fn):
        ref = self.api.string(key)
        try:
            return fn(ref)
        finally:
            self.api.CFRelease(ref)

    def _taken(self, ref, otherwise):
        if not ref:
            return otherwise
        try:
            return self.api.to_python(ref)
        finally:
            self.api.CFRelease(ref)

    def get(self, key):
        return self._with(key, lambda k: self._taken(
            self.api.SCDynamicStoreCopyValue(self.ref, k), None))

    def keys(self, pattern):
        return self._with(pattern, lambda p: self._taken(
            self.api.SCDynamicStoreCopyKeyList(self.ref, p), []))

    def _put(self, fn, key, value):
        ref = self.api.from_python(value)
        if not ref:
            return False
        try:
            return self._with(key, lambda k: bool(fn(self.ref, k, ref)))
        finally:
            self.api.CFRelease(ref)

    def set(self, key, value):
        return self._put(self.api.SCDynamicStoreSetValue, key, value)

    def add_temporary(self, key, value):
        return self._put(self.api.SCDynamicStoreAddTemporaryValue, key, value)

    def remove(self, key):
        return self._with(key, lambda k: bool(self.api.SCDynamicStoreRemoveValue(self.ref, k)))

    def watch(self, patterns):
        """A file descriptor that can be read when a key that matches a pattern changed."""
        refs = self.api.from_python(patterns)
        fd = ctypes.c_int(-1)
        try:
            if not self.api.SCDynamicStoreSetNotificationKeys(self.ref, None, refs) or \
                    not self.api.SCDynamicStoreNotifyFileDescriptor(self.ref, 1,
                                                                    ctypes.byref(fd)):
                raise OSError("macOS does not tell about network changes")
        finally:
            self.api.CFRelease(refs)
        return fd.value

    def changed(self):
        """The keys that changed since the last call; the next change is told after it."""
        return self._taken(self.api.SCDynamicStoreCopyNotifiedKeys(self.ref), [])


# ---------- what the network says (any object with Store's methods will do) ----------

def in_use(store):
    """Ids of the network services that are up and no tunnels, the main one first."""
    found = []
    for key in sorted(store.keys(r"State:/Network/Service/[^/]+/IPv[46]")):
        m = SERVICE.match(key)
        interface = (store.get(key) or {}).get("InterfaceName", "")
        if m and m.group(1) not in found and not TUNNEL.match(interface):
            found.append(m.group(1))
    main = [(store.get(f"State:/Network/Global/{v}") or {}).get("PrimaryService")
            for v in ("IPv4", "IPv6")]
    return sorted(found, key=lambda i: main.index(i) if i in main else len(main))


def _servers(value):
    return [a for a in (value or {}).get("ServerAddresses") or [] if a not in (OURS, "::1")]


def network_servers(store, before):
    """The network's DNS servers: those entered by hand, else what the network gave. `before`
    ({key: value}) says what guard replaced."""
    out = []
    for i in in_use(store):
        setup = store.get(SETUP.format(i))
        if is_ours(setup):
            setup = before.get(SETUP.format(i))
        out += _servers(setup) or _servers(store.get(STATE.format(i)))
    return list(dict.fromkeys(out))


def is_ours(value):
    return (value or {}).get("ServerAddresses") == [OURS]


# ---------- changing it ----------

def by_key(settings):
    """{key: value} from macos_prefs.dns_settings()."""
    return {SETUP.format(i): v for i, v in settings.items()}


def take(store, record, settings):
    """Make guard's DNS the server of every network service in use. `record` ({key: the value
    before, or None}) gets what is new; `settings` are the preferences by key, for a key that a
    killed process left behind. True when everything is as wanted."""
    ok = True
    for i in in_use(store):
        key = SETUP.format(i)
        now = store.get(key)
        if is_ours(now):
            record.setdefault(key, settings.get(key))
            continue
        ours = {**(now or {}), "ServerAddresses": [OURS]}
        record[key] = now
        done = store.add_temporary(key, ours) if now is None else store.set(key, ours)
        ok = ok and done
    return ok


def give_back(store, record, settings):
    """Undo take(): only keys that still are guard's. The keys that could not be put back."""
    failed = []
    for key in sorted(set(record) | set(store.keys(SETUP.format("[^/]+")))):
        if not is_ours(store.get(key)):
            continue
        before = record.get(key, settings.get(key))
        if is_ours(before):
            continue            # somebody's own DNS server on this Mac
        if not (store.remove(key) if before is None else store.set(key, before)):
            failed.append(key)
    return failed


# ---------- the record ----------

def read_record(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def write_record(path, record, loaded):
    """{"keys": ..., "loaded": which config the DNS service runs}, and next to it the same undo
    as commands for scutil, for guard-off.sh, which needs no Python."""
    write_atomic(path, json.dumps({"keys": record, "loaded": loaded}) + "\n", 0o600)
    write_atomic(path.removesuffix(".json") + ".scutil", scutil(record), 0o600)


def drop_record(path):
    for p in (path, path.removesuffix(".json") + ".scutil"):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(p)


def _word(value):
    text = str(value)
    return text if re.fullmatch(r"[\w.:%-]+", text) else '"' + text.replace('"', "") + '"'


def scutil(record):
    lines = ["open"]
    for key, value in sorted(record.items()):
        if value is None:
            lines.append(f"remove {key}")
            continue
        lines.append("d.init")
        for name, v in value.items():
            if isinstance(v, list):
                kind = "* " if all(isinstance(x, str) for x in v) else "*# "
                lines.append(f"d.add {name} {kind}" + " ".join(map(_word, v)))
            else:
                lines.append(f"d.add {name} " + ("# " if isinstance(v, int) else "") + _word(v))
        lines.append(f"set {key}")
    return "\n".join([*lines, "quit"]) + "\n"
