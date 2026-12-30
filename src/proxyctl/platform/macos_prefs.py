"""The proxy settings of macOS's network services, read from and written to the system's own
preferences.

`networksetup` can turn a proxy on, but it cannot put back exactly what was there (a service that
never had a proxy keeps ours as its switched-off one). So the settings are changed through the
SystemConfiguration framework, which System Settings uses too: one lock, one commit, and the
system is told about it. Reading needs only the preferences file.
"""
import ctypes
import plistlib

from proxyctl.platform.base import PlatformError

FILE = "Library/Preferences/SystemConfiguration/preferences.plist"
FRAMEWORKS = "/System/Library/Frameworks/{0}.framework/{0}"
UTF8 = 0x08000100
XML = 100


def services(path):
    """{id: (name, proxies, in the current location)} from the preferences file."""
    try:
        with open(path, "rb") as f:
            prefs = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException):
        raise PlatformError("the network settings cannot be read") from None
    here = prefs
    for part in str(prefs.get("CurrentSet", "")).strip("/").split("/"):
        here = here.get(part) or {}
    current = ((here.get("Network") or {}).get("Service") or {})
    return {i: (s.get("UserDefinedName") or i, s.get("Proxies") or {}, i in current)
            for i, s in (prefs.get("NetworkServices") or {}).items()}


def dns_settings(path):
    """{id: the DNS settings entered by hand} of the network services that have some."""
    try:
        with open(path, "rb") as f:
            found = plistlib.load(f).get("NetworkServices") or {}
    except (OSError, plistlib.InvalidFileException):
        return {}
    return {i: s["DNS"] for i, s in found.items() if s.get("DNS")}


class Api:
    """The few functions needed (macos_dns.py uses it too), with their C types."""

    def __init__(self):
        p, n, b = ctypes.c_void_p, ctypes.c_long, ctypes.c_ubyte
        cf = ctypes.CDLL(FRAMEWORKS.format("CoreFoundation"))
        sc = ctypes.CDLL(FRAMEWORKS.format("SystemConfiguration"))
        for lib, name, result, args in (
                (cf, "CFStringCreateWithCString", p, [p, ctypes.c_char_p, ctypes.c_uint32]),
                (cf, "CFDataCreate", p, [p, ctypes.c_char_p, n]),
                (cf, "CFDataGetLength", n, [p]),
                (cf, "CFDataGetBytePtr", p, [p]),
                (cf, "CFPropertyListCreateWithData", p, [p, p, ctypes.c_ulong, p, p]),
                (cf, "CFPropertyListCreateData", p, [p, p, n, ctypes.c_ulong, p]),
                (cf, "CFRelease", None, [p]),
                (sc, "SCPreferencesCreate", p, [p, p, p]),
                (sc, "SCPreferencesLock", b, [p, b]),
                (sc, "SCPreferencesUnlock", b, [p]),
                (sc, "SCPreferencesPathGetValue", p, [p, p]),
                (sc, "SCPreferencesPathSetValue", b, [p, p, p]),
                (sc, "SCPreferencesPathRemoveValue", b, [p, p]),
                (sc, "SCPreferencesCommitChanges", b, [p]),
                (sc, "SCPreferencesApplyChanges", b, [p]),
                (sc, "SCDynamicStoreCreate", p, [p, p, p, p]),
                (sc, "SCDynamicStoreCopyValue", p, [p, p]),
                (sc, "SCDynamicStoreCopyKeyList", p, [p, p]),
                (sc, "SCDynamicStoreSetValue", b, [p, p, p]),
                (sc, "SCDynamicStoreAddTemporaryValue", b, [p, p, p]),
                (sc, "SCDynamicStoreRemoveValue", b, [p, p]),
                (sc, "SCDynamicStoreSetNotificationKeys", b, [p, p, p]),
                (sc, "SCDynamicStoreNotifyFileDescriptor", b, [p, ctypes.c_int32, p]),
                (sc, "SCDynamicStoreCopyNotifiedKeys", p, [p])):
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = result, args
            setattr(self, name, fn)

    def string(self, text):
        return self.CFStringCreateWithCString(None, text.encode(), UTF8)

    def to_python(self, ref):
        data = self.CFPropertyListCreateData(None, ref, XML, 0, None)
        if not data:
            raise PlatformError("the network settings cannot be read")
        try:
            return plistlib.loads(ctypes.string_at(self.CFDataGetBytePtr(data),
                                                   self.CFDataGetLength(data)))
        finally:
            self.CFRelease(data)

    def from_python(self, value):
        raw = plistlib.dumps(value)
        data = self.CFDataCreate(None, raw, len(raw))
        try:
            return self.CFPropertyListCreateWithData(None, data, 0, None, None)
        finally:
            self.CFRelease(data)


def merged(current, keys):
    """`current` with `keys` set, and those that are None taken out."""
    out = {k: v for k, v in current.items() if k not in keys}
    out.update({k: v for k, v in keys.items() if v is not None})
    return out


def change(changes):
    """Apply {service id: {key: value or None}} to the services' proxy settings."""
    api = Api()
    name = api.string("proxyctl")
    prefs = api.SCPreferencesCreate(None, name, None)
    api.CFRelease(name)
    failed = PlatformError("macOS did not take the proxy settings; nothing was changed")
    if not prefs:
        raise failed
    try:
        if not api.SCPreferencesLock(prefs, 1):
            raise failed
        try:
            for service, keys in changes.items():
                _change_one(api, prefs, f"/NetworkServices/{service}", keys, failed)
            if not api.SCPreferencesCommitChanges(prefs):
                raise failed
            if not api.SCPreferencesApplyChanges(prefs):
                raise PlatformError("the proxy settings are saved, but macOS did not start using "
                                    "them; turn Wi-Fi off and on, or restart the Mac")
        finally:
            api.SCPreferencesUnlock(prefs)
    finally:
        api.CFRelease(prefs)


def _change_one(api, prefs, service, keys, failed):
    base, path = api.string(service), api.string(service + "/Proxies")
    try:
        if not api.SCPreferencesPathGetValue(prefs, base):
            return                      # the service is gone
        now = api.SCPreferencesPathGetValue(prefs, path)       # borrowed, not released
        new = merged(api.to_python(now) if now else {}, keys)
        if not new:
            if now and not api.SCPreferencesPathRemoveValue(prefs, path):
                raise failed
            return
        value = api.from_python(new)
        if not value:
            raise failed
        try:
            if not api.SCPreferencesPathSetValue(prefs, path, value):
                raise failed
        finally:
            api.CFRelease(value)
    finally:
        api.CFRelease(base)
        api.CFRelease(path)
