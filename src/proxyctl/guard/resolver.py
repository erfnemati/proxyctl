"""Guard's own DNS service, for systems where dnsmasq cannot do the job (macOS: dnsmasq there
cannot put addresses into the firewall).

It listens on 127.0.0.1 and sends each name to the servers the plan gives it: plain DNS, or DNS
over HTTPS through the proxy. The addresses in the answer for a kill-list name are closed in the
firewall *before* the answer goes out. Nothing is cached: the system does that already.

`render()` is pure. `Resolver` answers one query; `run()` is the service around it. It opens no
socket on port 53 itself and never touches the firewall: it gets the sockets, and a function
that closes addresses, from the system's part (guard/macos.py), so it can run without root.
"""
import http.client
import ipaddress
import json
import queue
import secrets
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from proxyctl.guard.plan import DOH

FILE = "dns.json"
PLAIN, HTTPS = "plain", "https"
A, AAAA, OPT, SVCB, HTTPS_RR = 1, 28, 41, 64, 65
NOERROR, FORMERR, SERVFAIL, NXDOMAIN, NOTIMP, REFUSED = range(6)
PLAIN_TIMEOUT = 2.0
DOH_TIMEOUT = 5.0
IDLE = 25.0              # an open DoH connection older than this is not used again
CLOSED_FOR = 60.0        # after that an address is closed again, in case somebody opened it
MAX_WAITING = 512


# ---------- the config ----------

def render(p):
    """The service's config from a GuardPlan."""
    groups = {}
    for e in p.all_entries():
        groups.setdefault((tuple(e.upstreams), e.kill), []).append(e.domain)
    return json.dumps({
        "version": 1,
        "groups": [{"to": list(to), "kill": kill, "names": names}
                   for (to, kill), names in groups.items()],
        "default": list(p.default),
        "doh": [list(x) for x in p.doh],
        "proxy": p.proxy,
        "network": list(p.network),
    }, indent=1) + "\n"


class Config:
    def __init__(self, text):
        data = json.loads(text)
        if data.get("version") != 1:
            raise ValueError("another version's config")
        self.names = {}
        for g in data["groups"]:
            for name in g["names"]:
                self.names.setdefault(name, (g["to"], g["kill"]))
        self.default = data["default"]
        self.doh = [tuple(x) for x in data["doh"]]
        host, _, port = data["proxy"].rpartition(":")
        self.proxy = (host.strip("[]"), int(port))

    def which(self, name):
        """(servers, on the kill list) for a name: the most specific entry wins."""
        labels = name.split(".")
        for i in range(len(labels)):
            found = self.names.get(".".join(labels[i:]))
            if found:
                return found
        return self.default, False

    def known(self, name):
        return name in self.names


# ---------- DNS messages ----------

class BadMessage(ValueError):
    pass


def _skip_name(data, at):
    while True:
        if at >= len(data):
            raise BadMessage("cut off")
        n = data[at]
        if n == 0:
            return at + 1
        if n & 0xC0 == 0xC0:
            return at + 2
        if n & 0xC0:
            raise BadMessage("bad label")
        at += n + 1


def question(data):
    """(name, type, class, where the question ends) of a message with one question."""
    if len(data) < 12 or struct.unpack("!H", data[4:6])[0] != 1:
        raise BadMessage("not one question")
    at, labels = 12, []
    while True:
        if at >= len(data):
            raise BadMessage("cut off")
        n = data[at]
        if n == 0:
            break
        if n & 0xC0:
            raise BadMessage("bad label")
        labels.append(data[at + 1:at + 1 + n].decode("latin-1").lower())
        at += n + 1
    if at + 5 > len(data):
        raise BadMessage("cut off")
    kind, cls = struct.unpack("!HH", data[at + 1:at + 5])
    return ".".join(labels), kind, cls, at + 5


def records(data):
    """(type, class, data) of every record after the question."""
    at = question(data)[3]
    for _ in range(sum(struct.unpack("!HHH", data[6:12]))):
        at = _skip_name(data, at)
        if at + 10 > len(data):
            raise BadMessage("cut off")
        kind, cls, _ttl, n = struct.unpack("!HHIH", data[at:at + 10])
        at += 10
        if at + n > len(data):
            raise BadMessage("cut off")
        yield kind, cls, data[at:at + n]
        at += n


def addresses(data):
    """The IPv4 and IPv6 addresses in a message."""
    out = []
    for kind, _cls, value in records(data):
        if (kind, len(value)) in ((A, 4), (AAAA, 16)):
            out.append(str(ipaddress.ip_address(value)))
    return out


def reply(query, code, truncated=False):
    """An answer without records."""
    end = question(query)[3]
    flags = struct.unpack("!H", query[2:4])[0]
    flags = 0x8080 | (flags & 0x7900) | code | (0x0200 if truncated else 0)
    return query[:2] + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + query[12:end]


def udp_size(query):
    """The largest answer the asker takes over UDP."""
    try:
        for kind, size, _value in records(query):
            if kind == OPT:
                return max(512, size)
    except BadMessage:
        pass
    return 512


def _exact(sock, n):
    data = b""
    while len(data) < n:
        more = sock.recv(n - len(data))
        if not more:
            raise OSError("closed")
        data += more
    return data


# ---------- asking other servers ----------

def _address(server):
    host, _, port = server.partition("#")
    return host, int(port or 53)


def _matches(query, answer):
    """True when `answer` answers `query`: the same id and question."""
    try:
        return answer[:2] == query[:2] and answer[2] & 0x80 \
            and question(answer)[:3] == question(query)[:3]
    except (BadMessage, IndexError):
        return False


def _ask_udp(where, query, timeout):
    info = socket.getaddrinfo(*where, type=socket.SOCK_DGRAM, flags=socket.AI_NUMERICHOST)[0]
    end = time.monotonic() + timeout
    with socket.socket(info[0], socket.SOCK_DGRAM) as s:
        s.connect(info[4])          # only this server's packets come in
        s.send(query)
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError
            s.settimeout(left)
            answer = s.recv(65535)
            if _matches(query, answer):
                return answer


def _ask_tcp(where, query, timeout):
    with socket.create_connection(where, timeout=timeout) as s:
        s.sendall(struct.pack("!H", len(query)) + query)
        answer = _exact(s, struct.unpack("!H", _exact(s, 2))[0])
    if not _matches(query, answer):
        raise OSError("not the answer")
    return answer


class Doh:
    """DNS over HTTPS to one server at a fixed address, through the proxy, over connections that
    stay open."""

    def __init__(self, proxy, ip, name, context=None, port=443):
        self.proxy, self.ip, self.name, self.port = proxy, ip, name, port
        self.context = context or ssl.create_default_context()
        self.idle = queue.LifoQueue(16)

    def _connect(self):
        host = f"[{self.ip}]" if ":" in self.ip else self.ip
        s = socket.create_connection(self.proxy, timeout=DOH_TIMEOUT)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(f"CONNECT {host}:{self.port} HTTP/1.1\r\n"
                      f"Host: {host}:{self.port}\r\n\r\n".encode())
            head = b""
            while not head.endswith(b"\r\n\r\n"):
                head += _exact(s, 1)
                if len(head) > 8192:
                    raise OSError("the proxy's answer is too long")
            if head.split()[1:2] != [b"200"]:
                raise OSError("the proxy refused")
            s = self.context.wrap_socket(s, server_hostname=self.name)
        except BaseException:
            s.close()
            raise
        conn = http.client.HTTPConnection(self.name, timeout=DOH_TIMEOUT)
        conn.sock = s
        conn.auto_open = 0
        return conn

    def _post(self, conn, query):
        conn.request("POST", "/dns-query", body=query, headers={
            "Content-Type": "application/dns-message", "Accept": "application/dns-message"})
        r = conn.getresponse()
        data = r.read(65536)
        if r.status != 200:
            raise OSError(f"HTTP {r.status}")
        return data, not r.will_close

    def ask(self, query):
        while True:                 # an old connection first; it may have been closed meanwhile
            try:
                conn, since = self.idle.get_nowait()
            except queue.Empty:
                break
            if time.monotonic() - since > IDLE:
                conn.close()
                continue
            try:
                return self._done(conn, *self._post(conn, query))
            except (OSError, http.client.HTTPException):
                conn.close()
        conn = self._connect()
        try:
            return self._done(conn, *self._post(conn, query))
        except BaseException:
            conn.close()
            raise

    def _done(self, conn, answer, stays):
        try:
            if stays:
                self.idle.put_nowait((conn, time.monotonic()))
                return answer
        except queue.Full:
            pass
        conn.close()
        return answer


# ---------- one query ----------

class Resolver:
    """`close(addresses)` closes addresses in the firewall and says whether that worked."""

    def __init__(self, close, context=None):
        self.close, self.context = close, context
        self.config, self.doh = None, []
        self.closed = {}
        self.lock = threading.Lock()

    def load(self, text):
        config = Config(text)
        old = self.config
        if old is None or (old.doh, old.proxy) != (config.doh, config.proxy):
            if self.context is None:
                self.context = ssl.create_default_context()
            self.doh = [Doh(config.proxy, ip, name, self.context) for ip, name in config.doh]
        self.config = config
        with self.lock:
            self.closed = {}

    def way(self, query):
        """PLAIN or HTTPS: which kind of server will answer, so that slow ones wait apart."""
        try:
            to, _ = self.config.which(question(query)[0])
        except BadMessage:
            return PLAIN
        return HTTPS if DOH in to else PLAIN

    def answer(self, query, tcp=False):
        """The answer to a query, or None when it is not even one."""
        if len(query) < 12 or query[2] & 0x80:
            return None
        try:
            name, kind, _cls, _end = question(query)
        except BadMessage:
            return query[:2] + struct.pack("!HHHHH", 0x8080 | FORMERR, 0, 0, 0, 0)
        if query[2] & 0x78:
            return reply(query, NOTIMP)
        config = self.config
        to, kill = config.which(name)
        if kind in (A, AAAA) and "." not in name and name and not config.known(name):
            return reply(query, NXDOMAIN)       # a bare host name is nobody else's business
        if kill and kind in (SVCB, HTTPS_RR):
            return reply(query, NOERROR)        # these can carry addresses of their own
        answer = self._ask(to, query, tcp)
        if answer is None:
            return reply(query, SERVFAIL)
        if kill and not self._close(answer):
            return reply(query, SERVFAIL)
        if not tcp and len(answer) > udp_size(query):
            return reply(query, answer[3] & 0x0F, truncated=True)
        return answer

    def _ask(self, to, query, tcp):
        """The first good answer, else the last bad one, else None."""
        mine = secrets.token_bytes(2) + query[2:]
        last = None
        rounds = 1 if DOH in to else 2
        for server in to * rounds:
            for fn in self._ways(server, mine, tcp):
                try:
                    got = fn()
                except (OSError, ValueError, http.client.HTTPException):
                    continue
                if len(got) < 12:
                    continue
                last = query[:2] + got[2:]
                if got[3] & 0x0F not in (SERVFAIL, REFUSED):
                    return last
        return last

    def _ways(self, server, query, tcp):
        if server == DOH:
            return [lambda d=d: self._ask_doh(d, query) for d in self.doh]
        where = _address(server)
        if tcp:
            return [lambda: _ask_tcp(where, query, PLAIN_TIMEOUT)]
        return [lambda: _ask_udp(where, query, PLAIN_TIMEOUT)]

    @staticmethod
    def _ask_doh(doh, query):
        plain = b"\0\0" + query[2:]      # RFC 8484: 0, so that the answer can be cached
        answer = doh.ask(plain)
        if not _matches(plain, answer):
            raise OSError("not the answer")
        return answer

    def _close(self, answer):
        """Close the addresses in an answer that are not known to be closed."""
        try:
            found = [a for a in dict.fromkeys(addresses(answer)) if worth_closing(a)]
        except BadMessage:
            return False
        now = time.monotonic()
        with self.lock:
            new = [a for a in found if now - self.closed.get(a, -CLOSED_FOR) >= CLOSED_FOR]
        if not new:
            return True
        if not self.close(new):
            return False
        with self.lock:
            if len(self.closed) > 20000:
                self.closed = {}
            self.closed.update(dict.fromkeys(new, now))
        return True


def worth_closing(address):
    ip = ipaddress.ip_address(address)
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


# ---------- the service ----------

def bind(address="127.0.0.1", port=53):
    """The (UDP, TCP) sockets of the service. OSError when another program has the port."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        alone = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if alone is not None:       # Windows would let another program share the port
            for s in (udp, tcp):
                s.setsockopt(socket.SOL_SOCKET, alone, 1)
        udp.bind((address, port))
        if alone is None:
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((address, udp.getsockname()[1]))
        tcp.listen(64)
    except OSError:
        udp.close()
        tcp.close()
        raise
    return udp, tcp


class Service:
    """Threads around a Resolver. Plain DNS and DoH have their own, so that names of the local
    network still resolve when the proxy hangs."""

    def __init__(self, resolver, udp, tcp):
        self.resolver, self.udp, self.tcp = resolver, udp, tcp
        self.pools = {PLAIN: ThreadPoolExecutor(32, "plain"),
                      HTTPS: ThreadPoolExecutor(64, "https")}
        self.streams = ThreadPoolExecutor(32, "tcp")
        self.waiting = threading.BoundedSemaphore(MAX_WAITING)

    def start(self):
        for fn in (self._udp, self._tcp):
            threading.Thread(target=fn, daemon=True).start()

    def _udp(self):
        while True:
            try:
                query, asker = self.udp.recvfrom(65535)
            except OSError:
                if self.udp.fileno() < 0:
                    return
                continue
            if len(query) < 12 or not self.waiting.acquire(blocking=False):
                continue            # too many at once: the asker tries again
            self.pools[self.resolver.way(query)].submit(self._one, query, asker)

    def _one(self, query, asker):
        try:
            answer = self.resolver.answer(query)
            if answer:
                self.udp.sendto(answer, asker)
        except Exception:   # noqa: BLE001 - one bad query must not stop a thread
            pass
        finally:
            self.waiting.release()

    def _tcp(self):
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                if self.tcp.fileno() < 0:
                    return
                time.sleep(0.05)
                continue
            self.streams.submit(self._stream, conn)

    def _stream(self, conn):
        with conn:
            conn.settimeout(10)
            try:
                while True:
                    query = _exact(conn, struct.unpack("!H", _exact(conn, 2))[0])
                    answer = self.resolver.answer(query, tcp=True)
                    if not answer:
                        return
                    conn.sendall(struct.pack("!H", len(answer)) + answer)
            except Exception:   # noqa: BLE001 - closed, or nonsense
                return


class Pipe:
    """The service's side of the socket to the part with root. One JSON value per line: `close`
    goes out, `closed` and `config` come in."""

    def __init__(self, sock):
        self.sock = sock
        self.lock = threading.Lock()
        self.answers = queue.Queue()
        self.last = 0

    def send(self, value):
        self.sock.sendall(json.dumps(value).encode() + b"\n")

    def close(self, found):
        with self.lock:
            self.last += 1
            self.send({"close": found, "id": self.last})
            try:
                while True:
                    which, ok = self.answers.get(timeout=10)
                    if which == self.last:      # not a late one to an earlier question
                        return ok is True
            except queue.Empty:
                return False


def run(udp, tcp, sock):
    """The service, without root: configs come from `sock`. Returns when that closes."""
    pipe = Pipe(sock)
    resolver = Resolver(pipe.close)
    started = False
    with sock.makefile("rb") as lines:
        for line in lines:
            message = json.loads(line)
            if "closed" in message:
                pipe.answers.put((message["id"], message["closed"]))
                continue
            try:
                resolver.load(message["config"])
            except (ValueError, KeyError, OSError):
                pipe.send({"loaded": None})
                continue
            if not started:
                Service(resolver, udp, tcp).start()
                started = True
            pipe.send({"loaded": message["id"]})
