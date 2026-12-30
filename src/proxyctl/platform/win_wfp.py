"""Guard's filters in the Windows Filtering Platform, through ctypes (fwpuclnt.dll).

Everything here has our provider and is in our sublayer; nothing else is ever changed. Nothing is
persistent, so a restart of Windows removes it all. guard/wfp.py says what the filters are."""
import contextlib
import ctypes
import ipaddress
import os
import uuid
from ctypes import wintypes as w

from proxyctl.guard import wfp
from proxyctl.platform.win_api import PTR, failed, fn

LIB = "fwpuclnt"
PROVIDER = "70726f78-7963-746c-0000-000000000001"     # public-ok: our own keys
SUBLAYER = "70726f78-7963-746c-0000-000000000002"     # public-ok
CLOSED = uuid.UUID("70726f78-7963-746c-0000-000000000003")     # public-ok: names of `closed` keys
# Windows's own names, from fwpmu.h
LAYERS = {4: "c38d57d1-05a7-4c33-904f-7fbceee60e82",     # public-ok: outgoing connections
          6: "4a72393b-319f-44bc-84c3-ba54dcb3b6b4"}     # public-ok
REMOTE_ADDRESS = "b235ae9a-1d64-49b8-a44c-5ff3d9095045"  # public-ok
REMOTE_PORT = "c35a604d-d22b-4e1a-91b4-68f674ee674b"     # public-ok
LOCAL_PORT = "0c1ba1af-5765-453f-af22-a8f791ac775b"      # public-ok
PROTOCOL = "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"        # public-ok
APP = "d78e1e87-8644-4ea5-9437-d809ecefc971"             # public-ok
USER = "af043a0a-b34d-4f86-979c-c90371af6e66"            # public-ok
FLAGS = "632ce23b-5167-435c-86d7-e903684aa80c"           # public-ok
IS_LOOPBACK, IS_REAUTHORIZE = 1, 4
UINT8, UINT16, UINT32, BYTES, SECURITY, NET4, NET6 = 1, 2, 3, 12, 14, 0x100, 0x101
EQUAL, ALL_SET = 0, 6
ACTIONS = {wfp.BLOCK: 0x1001, wfp.PERMIT: 0x1002}
FINAL = 8                # the block counts whatever another sublayer says
EXISTS, NO_FILTER, NO_PROVIDER, NO_SUBLAYER = 0x80320009, 0x80320003, 0x80320005, 0x80320007
KILL, LET_OUT = "closed ", "test core "


class Guid(ctypes.Structure):
    """As Windows has it: aligned to 4 bytes, which the padding around it depends on."""
    _fields_ = [("words", ctypes.c_uint32 * 4)]


def guid(text):
    return Guid.from_buffer_copy(uuid.UUID(str(text)).bytes_le)


class Display(ctypes.Structure):
    _fields_ = [("name", w.LPWSTR), ("description", w.LPWSTR)]


class Blob(ctypes.Structure):
    _fields_ = [("size", w.DWORD), ("data", PTR)]


class _Union(ctypes.Union):
    _fields_ = [("u8", ctypes.c_uint8), ("u16", ctypes.c_uint16), ("u32", ctypes.c_uint32),
                ("ptr", PTR)]


class Value(ctypes.Structure):
    _fields_ = [("type", w.DWORD), ("value", _Union)]


class Net4(ctypes.Structure):
    _fields_ = [("address", ctypes.c_uint32), ("mask", ctypes.c_uint32)]


class Net6(ctypes.Structure):
    _fields_ = [("address", ctypes.c_ubyte * 16), ("prefix", ctypes.c_uint8)]


class Condition(ctypes.Structure):
    _fields_ = [("field", Guid), ("match", w.DWORD), ("value", Value)]


class Filter(ctypes.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", w.DWORD),
                ("provider", ctypes.POINTER(Guid)), ("data", Blob), ("layer", Guid),
                ("sublayer", Guid), ("weight", Value), ("count", w.DWORD),
                ("conditions", ctypes.POINTER(Condition)), ("action", w.DWORD),
                ("callout", Guid), ("context", ctypes.c_uint64 * 2), ("reserved", PTR),
                ("id", ctypes.c_uint64), ("effective", Value)]


class Sublayer(ctypes.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", w.DWORD),
                ("provider", ctypes.POINTER(Guid)), ("data", Blob), ("weight", ctypes.c_uint16)]


class Provider(ctypes.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", w.DWORD), ("data", Blob),
                ("service", w.LPWSTR)]


class Session(ctypes.Structure):
    _fields_ = [("key", Guid), ("display", Display), ("flags", w.DWORD), ("wait", w.DWORD),
                ("pid", w.DWORD), ("sid", PTR), ("user", w.LPWSTR), ("kernel", w.BOOL)]


def call(name, *args, types, fine=()):
    """Call a function of the platform; its result must be 0 or one of `fine`."""
    code = fn(LIB, name, w.DWORD, *types)(*args)
    if code != 0 and code not in fine:
        raise failed(f"{name} did not work", code)
    return code


# ---------- conditions ----------

class _Conditions:
    """Builds the conditions of one filter, and keeps what they point at alive."""

    def __init__(self):
        self.list, self.keep, self.blobs = [], [], []

    def add(self, field, type_, value, match=EQUAL):
        v = Value()
        v.type = type_
        if type_ in (UINT8, UINT16, UINT32):
            setattr(v.value, {UINT8: "u8", UINT16: "u16", UINT32: "u32"}[type_], value)
        else:
            self.keep.append(value)
            v.value.ptr = ctypes.cast(ctypes.pointer(value), PTR).value
        self.list.append(Condition(guid(field), match, v))

    def net(self, text):
        n = ipaddress.ip_network(text, strict=False)
        if n.version == 4:
            self.add(REMOTE_ADDRESS, NET4, Net4(int(n.network_address), int(n.netmask)))
        else:
            raw = (ctypes.c_ubyte * 16)(*n.network_address.packed)
            self.add(REMOTE_ADDRESS, NET6, Net6(raw, n.prefixlen))

    def accounts(self, sids):
        """A security descriptor that gives these accounts and groups the right to match."""
        # It belongs to nobody (S-1-0-0): the owner of a descriptor always matches.
        text = "O:S-1-0-0G:S-1-0-0D:" + "".join(f"(A;;CC;;;{s})" for s in sids)
        found, size = PTR(), w.DWORD()
        if not fn("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL,
                  w.LPCWSTR, w.DWORD, PTR, PTR)(text, 1, ctypes.byref(found), ctypes.byref(size)):
            raise failed("an allowed account cannot be used")
        data = ctypes.create_string_buffer(ctypes.string_at(found, size.value), size.value)
        fn("kernel32", "LocalFree", PTR, PTR)(found)
        self.keep.append(data)
        self.add(USER, SECURITY, Blob(size.value, ctypes.addressof(data)))

    def program(self, path):
        """The name the firewall has for a program file, which must exist."""
        blob = ctypes.POINTER(Blob)()
        call("FwpmGetAppIdFromFileName0", os.path.realpath(path), ctypes.byref(blob),
             types=(w.LPCWSTR, PTR))
        size = blob.contents.size
        data = ctypes.create_string_buffer(ctypes.string_at(blob.contents.data, size), size)
        fn(LIB, "FwpmFreeMemory0", None, PTR)(ctypes.byref(blob))
        self.keep.append(data)
        self.add(APP, BYTES, Blob(size, ctypes.addressof(data)))


def conditions(f):
    c = _Conditions()
    if f.get("loopback"):
        c.add(FLAGS, UINT32, IS_LOOPBACK, ALL_SET)
    if f.get("open_before"):
        c.add(FLAGS, UINT32, IS_REAUTHORIZE, ALL_SET)
    if f.get("accounts"):
        c.accounts(f["accounts"])
    if f.get("program"):
        c.program(f["program"])
    for net in f.get("to") or []:
        c.net(net)
    if "protocol" in f:
        c.add(PROTOCOL, UINT8, f["protocol"])
    if "port" in f:
        c.add(REMOTE_PORT, UINT16, f["port"])
    if "from_port" in f:
        c.add(LOCAL_PORT, UINT16, f["from_port"])
    return c


# ---------- the engine ----------

class Engine:
    """An open connection to the platform: `with Engine() as e:`."""

    def __enter__(self):
        session, self.handle = Session(), PTR()
        session.display.name = "proxyctl"
        session.wait = 15000
        call("FwpmEngineOpen0", None, 10, None, ctypes.byref(session), ctypes.byref(self.handle),
             types=(w.LPCWSTR, w.DWORD, PTR, PTR, PTR))
        return self

    def __exit__(self, *_):
        call("FwpmEngineClose0", self.handle, types=(PTR,))

    @contextlib.contextmanager
    def together(self):
        """All the changes inside, or none."""
        call("FwpmTransactionBegin0", self.handle, 0, types=(PTR, w.DWORD))
        try:
            yield
        except BaseException:
            call("FwpmTransactionAbort0", self.handle, types=(PTR,), fine=range(1 << 32))
            raise
        call("FwpmTransactionCommit0", self.handle, types=(PTR,))

    def ours(self):
        """[(key, name)] of the filters with our provider, in every layer."""
        out, mine = [], bytes(guid(PROVIDER))
        search = PTR()
        call("FwpmFilterCreateEnumHandle0", self.handle, None, ctypes.byref(search),
             types=(PTR, PTR, PTR))
        try:
            while True:
                found, n = ctypes.POINTER(ctypes.POINTER(Filter))(), w.DWORD()
                call("FwpmFilterEnum0", self.handle, search, 500, ctypes.byref(found),
                     ctypes.byref(n), types=(PTR, PTR, w.DWORD, PTR, PTR))
                for i in range(n.value):
                    f = found[i].contents
                    if f.provider and bytes(f.provider.contents) == mine:
                        out.append((bytes(f.key), f.display.name or ""))
                if found:
                    fn(LIB, "FwpmFreeMemory0", None, PTR)(ctypes.byref(found))
                if n.value < 500:
                    return out
        finally:
            call("FwpmFilterDestroyEnumHandle0", self.handle, search, types=(PTR, PTR))

    def delete(self, key):
        g = Guid.from_buffer_copy(key)
        call("FwpmFilterDeleteByKey0", self.handle, ctypes.byref(g), types=(PTR, PTR),
             fine=(NO_FILTER,))

    def base(self):
        """Our provider and sublayer."""
        p = Provider(guid(PROVIDER), Display("proxyctl", "proxyctl guard"))
        call("FwpmProviderAdd0", self.handle, ctypes.byref(p), None, types=(PTR, PTR, PTR),
             fine=(EXISTS,))
        key = guid(PROVIDER)
        s = Sublayer(guid(SUBLAYER), Display("proxyctl", "proxyctl guard"), 0,
                     ctypes.pointer(key), Blob(), 0xFFF0)
        call("FwpmSubLayerAdd0", self.handle, ctypes.byref(s), None, types=(PTR, PTR, PTR),
             fine=(EXISTS,))

    def add(self, f, key=None):
        c = conditions(f)
        many = (Condition * len(c.list))(*c.list)
        provider = guid(PROVIDER)
        x = Filter()
        x.key = guid(key or uuid.uuid4())
        x.display = Display("proxyctl " + f["name"], None)
        x.flags = FINAL if f["action"] == wfp.BLOCK else 0
        x.provider = ctypes.pointer(provider)
        x.layer, x.sublayer = guid(LAYERS[f["ip"]]), guid(SUBLAYER)
        x.weight.type, x.weight.value.u8 = UINT8, f["weight"]
        x.count, x.conditions = len(c.list), many
        x.action = ACTIONS[f["action"]]
        call("FwpmFilterAdd0", self.handle, ctypes.byref(x), None, None,
             types=(PTR, PTR, PTR, PTR), fine=(EXISTS,))


def check(filters):
    """Raise PlatformError when Windows does not take the filters. Nothing is changed."""
    class Undo(Exception):
        pass
    with Engine() as e, contextlib.suppress(Undo), e.together():
        e.base()
        for f in filters:
            e.add(f)
        raise Undo


def apply(filters):
    """Put these filters in place of ours, in one step. The closed addresses stay."""
    with Engine() as e, e.together():
        e.base()
        for key, name in e.ours():
            if not name.startswith("proxyctl " + KILL):
                e.delete(key)
        for f in filters:
            e.add(f)


def close(addresses):
    """Close addresses to everybody who is not allowed out."""
    with Engine() as e:
        for a in addresses:
            ip = ipaddress.ip_address(a)
            e.add({"name": KILL + str(ip), "ip": ip.version, "action": wfp.BLOCK,
                   "weight": wfp.CLOSED, "to": [str(ip)]}, uuid.uuid5(CLOSED, str(ip)))
    return True


def let_out(path):
    """Let one program out, until not_out(). True when there were rules to open."""
    with Engine() as e:
        if not e.ours():
            return False
        for v in (4, 6):
            e.add({"name": LET_OUT + path, "ip": v, "action": wfp.PERMIT, "weight": wfp.ALLOWED,
                   "program": path})
    return True


def not_out(path):
    with Engine() as e:
        for key, name in e.ours():
            if name == "proxyctl " + LET_OUT + path:
                e.delete(key)


def loaded():
    """True when our rules are there."""
    with Engine() as e:
        return any(not n.startswith("proxyctl " + KILL) for _k, n in e.ours())


def closed():
    """How many addresses are closed because of a name."""
    with Engine() as e:
        return sum(n.startswith("proxyctl " + KILL) for _k, n in e.ours())


def remove():
    """Remove everything of ours. True when nothing is left."""
    with Engine() as e:
        with e.together():
            for key, _name in e.ours():
                e.delete(key)
            for name, key, fine in (("FwpmSubLayerDeleteByKey0", SUBLAYER, NO_SUBLAYER),
                                    ("FwpmProviderDeleteByKey0", PROVIDER, NO_PROVIDER)):
                g = guid(key)
                call(name, e.handle, ctypes.byref(g), types=(PTR, PTR), fine=(fine,))
        return not e.ours()

