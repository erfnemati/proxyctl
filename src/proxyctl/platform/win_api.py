"""The Windows calls the backend needs, through ctypes: rights, accounts, network adapters, the
name resolution policy and the environment. Services are in win_services.py, the firewall in
win_wfp.py.

Importing this works everywhere (the unit tests do); calling it works only on Windows.
"""
import contextlib
import ctypes
import functools
import hashlib
import ipaddress
import os
import socket
import struct
import threading
from ctypes import wintypes as w

from proxyctl.platform.base import PlatformError

try:
    import winreg
except ImportError:
    winreg = None

PTR = ctypes.c_void_p
RESOLVER = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
RESOLVER_BY_POLICY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"
RULE = "{7b0c5a52-6f0e-4d0b-9f55-70726f787963}"     # public-ok: proxyctl's own key there
RUNNING = r"SOFTWARE\proxyctl-running"
ENVIRONMENT = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
PROXY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
SYSTEM_SID, ADMINS_SID, LOCAL_SERVICE_SID = "S-1-5-18", "S-1-5-32-544", "S-1-5-19"
ETHERNET, PPP, WIFI, MOBILE = 6, 23, 71, (243, 244)


@functools.cache
def fn(library, name, restype, *argtypes):
    f = getattr(ctypes.WinDLL(library, use_last_error=True), name)
    f.restype, f.argtypes = restype, argtypes
    return f


def failed(what, code=None):
    """A PlatformError with Windows's number for what went wrong."""
    code = ctypes.get_last_error() if code is None else code
    return PlatformError(f"{what} (Windows error {code & 0xFFFFFFFF:#x})")


# ---------- this process ----------

def is_admin():
    return bool(fn("shell32", "IsUserAnAdmin", w.BOOL)())


def folder(number):
    """One of the known folders, from the system and not from a variable a user can set."""
    buf = ctypes.create_unicode_buffer(260)
    if fn("shell32", "SHGetFolderPathW", ctypes.c_long, w.HWND, ctypes.c_int, w.HANDLE, w.DWORD,
          w.LPWSTR)(None, number, None, 0, buf) != 0:
        raise PlatformError("Windows does not say where its folders are")
    return buf.value


def program_data():
    return folder(0x23)


def system_dir():
    return folder(0x25)


def colors():
    """Let an older console show colors."""
    get = fn("kernel32", "GetStdHandle", w.HANDLE, w.DWORD)
    for which in (-11, -12):
        handle, mode = get(which & 0xFFFFFFFF), w.DWORD()
        if fn("kernel32", "GetConsoleMode", w.BOOL, w.HANDLE, PTR)(handle, ctypes.byref(mode)):
            fn("kernel32", "SetConsoleMode", w.BOOL, w.HANDLE, w.DWORD)(handle, mode.value | 4)


# ---------- accounts ----------

def service_sid(name):
    """The SID of the account NT SERVICE\\name. It follows from the name alone."""
    digest = hashlib.sha1(name.upper().encode("utf-16-le")).digest()
    return "S-1-5-80-" + "-".join(str(n) for n in struct.unpack("<5I", digest))


def _sid_text(sid):
    text = w.LPWSTR()
    if not fn("advapi32", "ConvertSidToStringSidW", w.BOOL, PTR, PTR)(sid, ctypes.byref(text)):
        return None
    try:
        return text.value
    finally:
        fn("kernel32", "LocalFree", PTR, PTR)(text)


def sid_of(name):
    """The SID of a user or group (NAME, DOMAIN\\NAME or a SID itself), or None."""
    if name.upper().startswith("S-1-"):
        return name
    look = fn("advapi32", "LookupAccountNameW", w.BOOL, w.LPCWSTR, w.LPCWSTR, PTR, PTR, w.LPWSTR,
              PTR, PTR)
    size, domain, use = w.DWORD(0), w.DWORD(0), w.DWORD(0)
    look(None, name, None, ctypes.byref(size), None, ctypes.byref(domain), ctypes.byref(use))
    if not size.value:
        return None
    sid, place = ctypes.create_string_buffer(size.value), ctypes.create_unicode_buffer(
        domain.value + 1)
    if not look(None, name, sid, ctypes.byref(size), place, ctypes.byref(domain),
                ctypes.byref(use)):
        return None
    return _sid_text(sid)


def _token_sid():
    """The SID of the user this process runs as."""
    token = w.HANDLE()
    if not fn("advapi32", "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, PTR)(
            w.HANDLE(-1), 8, ctypes.byref(token)):
        raise failed("cannot read who runs this")
    try:
        size, buf = w.DWORD(), ctypes.create_string_buffer(512)
        if not fn("advapi32", "GetTokenInformation", w.BOOL, w.HANDLE, ctypes.c_int, PTR, w.DWORD,
                  PTR)(token, 1, buf, 512, ctypes.byref(size)):
            raise failed("cannot read who runs this")
        return _sid_text(ctypes.cast(buf, ctypes.POINTER(PTR))[0])
    finally:
        fn("kernel32", "CloseHandle", w.BOOL, w.HANDLE)(token)


def desktop_user():
    """(name, SID, home) of the person at the desktop. An administrator who only gave a password
    for the elevated window is somebody else."""
    session, sid = w.DWORD(), None
    fn("kernel32", "ProcessIdToSessionId", w.BOOL, w.DWORD, PTR)(os.getpid(), ctypes.byref(session))
    names = []
    ask = fn("wtsapi32", "WTSQuerySessionInformationW", w.BOOL, w.HANDLE, w.DWORD, ctypes.c_int,
             PTR, PTR)
    for what in (7, 5):                    # domain, user
        text, size = w.LPWSTR(), w.DWORD()
        if ask(None, session.value, what, ctypes.byref(text), ctypes.byref(size)):
            names.append(text.value or "")
            fn("wtsapi32", "WTSFreeMemory", None, PTR)(text)
    if len(names) == 2 and names[1]:
        sid = sid_of("\\".join(n for n in names if n))
    sid = sid or _token_sid()
    home = read_value(winreg.HKEY_LOCAL_MACHINE,
                      rf"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}",
                      "ProfileImagePath")
    home = os.path.expandvars(home[0]) if home else os.path.expanduser("~")
    return os.path.basename(home), sid, home


# ---------- access lists ----------

def access(path):
    """Owner and access list of a file or folder, in Windows's text form (SDDL)."""
    found, text = PTR(), w.LPWSTR()
    code = fn("advapi32", "GetNamedSecurityInfoW", w.DWORD, w.LPCWSTR, ctypes.c_int, w.DWORD, PTR,
              PTR, PTR, PTR, PTR)(path, 1, 1 | 4, None, None, None, None, ctypes.byref(found))
    if code != 0:
        raise failed(f"the access rights of {path} cannot be read", code)
    free = fn("kernel32", "LocalFree", PTR, PTR)
    try:
        if not fn("advapi32", "ConvertSecurityDescriptorToStringSecurityDescriptorW", w.BOOL, PTR,
                  w.DWORD, w.DWORD, PTR, PTR)(found, 1, 1 | 4, ctypes.byref(text), None):
            raise failed(f"the access rights of {path} cannot be read")
        out = text.value
        free(text)
        return out
    finally:
        free(found)


def set_access(path, entries, closed=False):
    """Give a file or folder, and what is in it, these entries (SDDL). `closed` takes nothing
    over from the folder above; otherwise the entries come on top of that."""
    found, there, dacl, default = PTR(), w.BOOL(), PTR(), w.BOOL()
    if not fn("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW", w.BOOL,
              w.LPCWSTR, w.DWORD, PTR, PTR)("D:" + entries, 1, ctypes.byref(found), None):
        raise failed(f"the access rights of {path} could not be made")
    try:
        fn("advapi32", "GetSecurityDescriptorDacl", w.BOOL, PTR, PTR, PTR, PTR)(
            found, ctypes.byref(there), ctypes.byref(dacl), ctypes.byref(default))
        what = 4 | (0x80000000 if closed else 0x20000000)
        code = fn("advapi32", "SetNamedSecurityInfoW", w.DWORD, w.LPCWSTR, ctypes.c_int, w.DWORD,
                  PTR, PTR, PTR, PTR)(path, 1, what, None, None, dacl, None)
        if code != 0:
            raise failed(f"the access rights of {path} could not be set", code)
    finally:
        fn("kernel32", "LocalFree", PTR, PTR)(found)


# ---------- registry ----------

def read_value(root, path, name):
    """(value, type), or None."""
    try:
        with winreg.OpenKey(root, path) as key:
            return winreg.QueryValueEx(key, name)
    except OSError:
        return None


def change_values(root, path, values):
    """Set values in an existing key: {name: (value, type)}, where None removes one."""
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as key:
            for name, new in values.items():
                if new is None:
                    with contextlib.suppress(FileNotFoundError):
                        winreg.DeleteValue(key, name)
                else:
                    winreg.SetValueEx(key, name, 0, new[1], new[0])
    except OSError as e:
        raise PlatformError(f"the registry could not be changed ({e.strerror})") from None


def _volatile_key(path):
    """Make a key that is gone after a restart. (handle, True when it is new)"""
    key, new = PTR(), w.DWORD()
    code = fn("advapi32", "RegCreateKeyExW", ctypes.c_long, PTR, w.LPCWSTR, w.DWORD, w.LPCWSTR,
              w.DWORD, w.DWORD, PTR, PTR, PTR)(
        winreg.HKEY_LOCAL_MACHINE, path, 0, None, 1, winreg.KEY_ALL_ACCESS, None,
        ctypes.byref(key), ctypes.byref(new))
    if code != 0:
        raise failed("the registry could not be changed", code)
    return key, new.value == 1


def first_since_start():
    """True for the first caller since Windows started. The key is volatile, so it lives exactly
    as long as the firewall filters do (a shutdown with Fast Startup ends neither)."""
    key, new = _volatile_key(RUNNING)
    fn("advapi32", "RegCloseKey", ctypes.c_long, PTR)(key)
    return new


def forget_start():
    with contextlib.suppress(OSError):
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, RUNNING)


# ---------- name resolution policy ----------

def _subkeys(path):
    """Names of the keys under a key, or None when it is not there."""
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            while True:
                try:
                    out.append(winreg.EnumKey(key, len(out)))
                except OSError:
                    return out
    except OSError:
        return None


def policy_rules():
    """How many name resolution rules the organization's group policy has. With any, Windows does
    not look at the machine's own."""
    return len(_subkeys(RESOLVER_BY_POLICY) or [])


def resolver_set():
    """The address our rule sends names to, or None."""
    found = read_value(winreg.HKEY_LOCAL_MACHINE, RESOLVER + "\\" + RULE, "GenericDNSServers")
    return found[0] if found else None


def resolver_take(address, made):
    """Send every name to `address`, with one rule of our own in a key that is gone after a
    restart. The network adapters' settings are not touched. `made()` is called before the key
    above it is created."""
    if _subkeys(RESOLVER) is None:
        made()
        winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, RESOLVER).Close()
    key, _ = _volatile_key(RESOLVER + "\\" + RULE)
    fn("advapi32", "RegCloseKey", ctypes.c_long, PTR)(key)
    change_values(winreg.HKEY_LOCAL_MACHINE, RESOLVER + "\\" + RULE, {
        "Version": (2, winreg.REG_DWORD), "Name": (["."], winreg.REG_MULTI_SZ),
        "ConfigOptions": (8, winreg.REG_DWORD), "GenericDNSServers": (address, winreg.REG_SZ),
        "Comment": ("proxyctl guard", winreg.REG_SZ)})
    flush_dns()


def resolver_back(also_parent=False):
    """Remove our rule, and the key above it when we made that and nobody else uses it."""
    try:
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, RESOLVER + "\\" + RULE)
    except FileNotFoundError:
        pass
    except OSError as e:
        raise PlatformError(f"the DNS rule could not be removed ({e.strerror})") from None
    if also_parent and _subkeys(RESOLVER) == []:
        with contextlib.suppress(OSError):
            winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, RESOLVER)
    flush_dns()


def flush_dns():
    fn("dnsapi", "DnsFlushResolverCache", w.BOOL)()


# ---------- network adapters ----------

class _SocketAddress(ctypes.Structure):
    _fields_ = [("address", PTR), ("length", ctypes.c_int)]


class _Address(ctypes.Structure):          # the start of every IP_ADAPTER_*_ADDRESS list
    pass


_Address._fields_ = [("length", w.ULONG), ("flags", w.DWORD), ("next", ctypes.POINTER(_Address)),
                     ("address", _SocketAddress)]


class _Adapter(ctypes.Structure):          # IP_ADAPTER_ADDRESSES_LH, up to the gateways
    pass


_Adapter._fields_ = [
    ("length", w.ULONG), ("index", w.DWORD), ("next", ctypes.POINTER(_Adapter)),
    ("name", ctypes.c_char_p), ("unicast", PTR), ("anycast", PTR), ("multicast", PTR),
    ("dns", ctypes.POINTER(_Address)), ("suffix", w.LPWSTR), ("description", w.LPWSTR),
    ("friendly", w.LPWSTR), ("mac", ctypes.c_ubyte * 8), ("mac_length", w.ULONG),
    ("flags", w.ULONG), ("mtu", w.ULONG), ("type", w.DWORD), ("status", ctypes.c_int),
    ("index6", w.DWORD), ("zones", w.ULONG * 16), ("prefix", PTR), ("send", ctypes.c_uint64),
    ("receive", ctypes.c_uint64), ("wins", PTR), ("gateway", ctypes.POINTER(_Address)),
    ("metric4", w.ULONG), ("metric6", w.ULONG)]


def _text(address):
    """An address from a SOCKADDR, with the scope of a link-local one."""
    raw = ctypes.string_at(address.address, address.length)
    family = struct.unpack("<H", raw[:2])[0]
    if family == socket.AF_INET:
        return str(ipaddress.IPv4Address(raw[4:8]))
    if len(raw) < 28:
        return ""
    ip = ipaddress.IPv6Address(raw[8:24])
    scope = struct.unpack("<I", raw[24:28])[0]
    return f"{ip}%{scope}" if ip.is_link_local and scope else str(ip)


def _walk(item):
    while item:
        yield item.contents
        item = item.contents.next


def adapters():
    """The network adapters that are up: [{name, type, dns, gateway, metric}]."""
    ask = fn("iphlpapi", "GetAdaptersAddresses", w.ULONG, w.ULONG, w.ULONG, PTR, PTR, PTR)
    size = w.ULONG(32768)
    for _ in range(5):
        buf = ctypes.create_string_buffer(size.value)
        code = ask(0, 0x80 | 2 | 4, None, buf, ctypes.byref(size))     # with the gateways
        if code != 111:
            break
    if code != 0:
        return []
    out = []
    for a in _walk(ctypes.cast(buf, ctypes.POINTER(_Adapter))):
        if a.status == 1:
            out.append({"name": a.friendly, "type": a.type, "metric": a.metric4,
                        "dns": [_text(x.address) for x in _walk(a.dns)],
                        "gateway": [_text(x.address) for x in _walk(a.gateway)]})
    return out


def real_server(address):
    """False for what Windows shows when it has no DNS server, and for this machine."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or address.lower().startswith("fec0:"))


def network_dns(found):
    """The DNS servers of the network itself: of cables, Wi-Fi and modems that lead somewhere,
    the preferred one first. A VPN's adapter is of another type, or has no router."""
    ours = [a for a in found if a["type"] in (ETHERNET, WIFI, *MOBILE) and a["gateway"]]
    out = [s for a in sorted(ours, key=lambda a: a["metric"]) for s in a["dns"] if real_server(s)]
    return list(dict.fromkeys(out))


def listening():
    """[(address, port)] of the listening TCP sockets, or None."""
    ask = fn("iphlpapi", "GetExtendedTcpTable", w.DWORD, PTR, PTR, w.BOOL, w.ULONG, ctypes.c_int,
             w.ULONG)
    out = []
    for family, row, at in ((socket.AF_INET, 24, 4), (socket.AF_INET6, 56, 0)):
        size = w.DWORD(0)
        for _ in range(5):
            buf = ctypes.create_string_buffer(max(4, size.value))
            code = ask(buf, ctypes.byref(size), False, family, 3, 0)    # TABLE_OWNER_PID_LISTENER
            if code != 122:
                break
        if code != 0:
            return None
        for i in range(struct.unpack("<I", buf.raw[:4])[0]):
            r = buf.raw[4 + i * row:4 + (i + 1) * row]
            if family == socket.AF_INET:
                ip, port = ipaddress.IPv4Address(r[at:at + 4]), r[8:10]
            else:
                ip, port = ipaddress.IPv6Address(r[:16]), r[20:22]
            out.append((str(ip), struct.unpack("!H", port)[0]))
    return out


# ---------- a program with fewer rights ----------

class LocalServiceProgram:
    """A program that runs as LocalService, an account that may do little on this machine. Its
    output goes to a log (win_services.Log)."""

    def __init__(self, handle, pid, stdin, stdout, log):
        self.handle, self.pid, self.stdin, self.stdout = handle, pid, stdin, stdout
        threading.Thread(target=self._copy, args=(log,), daemon=True).start()

    def _copy(self, log):
        for line in iter(self.stdout.readline, b""):
            log.write(line)

    def tell(self, data):
        self.stdin.write(data)
        self.stdin.flush()

    def running(self):
        return fn("kernel32", "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)(
            self.handle, 0) == 258

    def end(self):
        fn("kernel32", "TerminateProcess", w.BOOL, w.HANDLE, w.UINT)(self.handle, 1)


def start_as_local_service(argv, log):
    """Only Windows itself (LocalSystem) may do this, without a password."""
    import msvcrt
    import subprocess

    class Startup(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR),
                    ("title", w.LPWSTR), ("sizes", w.DWORD * 7), ("flags", w.DWORD),
                    ("show", w.WORD), ("more", w.WORD), ("more_data", PTR), ("stdin", w.HANDLE),
                    ("stdout", w.HANDLE), ("stderr", w.HANDLE)]

    class Process(ctypes.Structure):
        _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("pid", w.DWORD),
                    ("tid", w.DWORD)]
    close = fn("kernel32", "CloseHandle", w.BOOL, w.HANDLE)
    token = w.HANDLE()
    if not fn("advapi32", "LogonUserW", w.BOOL, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.DWORD, w.DWORD,
              PTR)("LocalService", "NT AUTHORITY", None, 5, 0, ctypes.byref(token)):
        raise failed("LocalService cannot be used")
    theirs_in, ours_in = os.pipe()
    ours_out, theirs_out = os.pipe()
    try:
        for f in (theirs_in, theirs_out):
            os.set_inheritable(f, True)
        start, made = Startup(), Process()
        start.size = ctypes.sizeof(Startup)
        start.desktop = ""                 # a desktop of its own; it may not use ours
        start.flags = 0x100
        start.stdin = msvcrt.get_osfhandle(theirs_in)
        start.stdout = start.stderr = msvcrt.get_osfhandle(theirs_out)
        line = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
        if not fn("advapi32", "CreateProcessAsUserW", w.BOOL, w.HANDLE, w.LPCWSTR, w.LPWSTR, PTR,
                  PTR, w.BOOL, w.DWORD, PTR, w.LPCWSTR, PTR, PTR)(
                token, None, line, None, None, True, 0x08000000, None, system_dir(),
                ctypes.byref(start), ctypes.byref(made)):
            raise failed("the DNS program does not start")
    except BaseException:
        os.close(ours_in)
        os.close(ours_out)
        raise
    finally:
        os.close(theirs_in)
        os.close(theirs_out)
        close(token)
    close(made.thread)
    return LocalServiceProgram(made.process, made.pid, os.fdopen(ours_in, "wb"),
                               os.fdopen(ours_out, "rb"), log)


# ---------- telling other programs ----------

def tell_environment():
    """New programs started from the desktop take the changed variables."""
    fn("user32", "SendMessageTimeoutW", PTR, w.HWND, w.UINT, PTR, w.LPCWSTR, w.UINT, w.UINT, PTR)(
        w.HWND(0xFFFF), 0x1A, None, "Environment", 2, 3000, None)


def tell_proxy():
    """Running programs read the user's proxy settings again."""
    tell = fn("wininet", "InternetSetOptionW", w.BOOL, PTR, w.DWORD, PTR, w.DWORD)
    for option in (39, 37):                # settings changed, refresh
        tell(None, option, None, 0)


def running_program(name):
    """The path of a running program, or None."""
    class Entry(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", PTR),
                    ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD),
                    ("priority", w.LONG), ("flags", w.DWORD), ("file", w.WCHAR * 260)]
    snap = fn("kernel32", "CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)(2, 0)
    close = fn("kernel32", "CloseHandle", w.BOOL, w.HANDLE)
    entry = Entry()
    entry.size = ctypes.sizeof(Entry)
    step = "Process32FirstW"
    try:
        while fn("kernel32", step, w.BOOL, w.HANDLE, PTR)(snap, ctypes.byref(entry)):
            step = "Process32NextW"
            if entry.file.lower() != name.lower():
                continue
            process = fn("kernel32", "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)(
                0x1000, False, entry.pid)
            if not process:
                continue
            buf, size = ctypes.create_unicode_buffer(1024), w.DWORD(1024)
            ok = fn("kernel32", "QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR,
                    PTR)(process, 0, buf, ctypes.byref(size))
            close(process)
            if ok:
                return buf.value
    finally:
        close(snap)
    return None
