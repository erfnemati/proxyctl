#!/usr/bin/env python3
"""The fake upstream for container tests: an Xray server, a web server, a subscription server
and a release server, on a network from a documentation range, so nothing needs the internet.

Xray inbounds (all on 198.51.100.10): in-vless 10001, in-vmess 10002 (ws), in-trojan 10003,
in-ss 10004, in-sub1 10005, in-sub2 10006. Each inbound's user has the e-mail INBOUND@test,
so the access log tells which inbound carried a request.

HTTP on port 8080:
  /generate_204, /speed (30 MB), /ip (the caller's address)
  /links.txt                     share links for the first four inbounds plus a dead one
  /sub/main, /sub/json, /sub/empty   subscription answers (base64 links, JSON configs, nothing)
  /repos/XTLS/Xray-core/releases/latest, /dl/MODE/Xray-linux-64.zip   a GitHub-style release
  /repos/example/proxyctl/releases/latest, /dl/self/FILE   proxyctl's own release, 9.9.10
  /geo/VERSION/FILE[.sha256sum]  geo files; VERSION is v1, v2, extra, bad or current
  /control/KEY?v=VALUE           switch release (good|new|broken|badsum), geo (v1|v2), sub (1|2),
                                 self (none|good|badsum)
  /seen, /log                    who fetched what (JSON), and Xray's access log
  /ca.pem                        the test CA that signed the DoH server's certificate
  /apt/file, /repo.git/...       for the tools test: a download and a git repository (dumb HTTP)
  /v1/models                     401, like an API asked without a key
An sshd listens on port 22, for the ssh tool.

On macOS (tests/macos/e2e.py) it runs on the machine under test itself, on an address added to
lo0, with Xray's macOS release and without the parts only the Linux tests need: the .deb, the
sshd and the DoH server. The same on Windows (tests/windows/e2e.py), on its loopback interface.

DoH on port 443 (TLS name doh.test, certificate from a CA made at start): /dns-query answers A
queries for ai.test and its subdomains with this host's address; every query is logged in
/seen as ["client", "doh NAME"], so a test can tell that DoH went through the proxy.
"""
import base64
import hashlib
import io
import json
import os
import platform
import re
import ssl
import struct
import subprocess
import sys
import threading
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from proxyctl import geo  # noqa: E402
from proxyctl.cores.xray import Xray  # noqa: E402

HOST = "198.51.100.10"
# Links name the server by a host name: Xray refuses plain trojan to a public address.
SERVER = "up.test"
UUID = "11111111-2222-3333-4444-555555555555"
WINDOWS = os.name == "nt"
WORK = r"C:\proxyctl-test\up" if WINDOWS else "/tmp/up"
REAL_XRAY = r"C:\proxyctl-test\xray.exe" if WINDOWS else "/opt/proxyctl-test/xray"
# The image's Xray; its version is the tag of the "good" release.
XRAY_VERSION = subprocess.run([REAL_XRAY, "version"], capture_output=True,
                              text=True).stdout.split()[1]

MACOS = sys.platform == "darwin"
LINUX = not MACOS and not WINDOWS
ASSET = "Xray-linux-64.zip" if LINUX else Xray(None).release_asset(
    platform.machine(), "macos" if MACOS else "windows")
CONTROL = {"release": "good", "geo": "v1", "sub": "2", "self": "none"}
SELF_DEB = "proxyctl_9.9.10_all.deb"
SEEN = []
LOCK = threading.Lock()


def vmess_link(name, port):
    j = {"v": "2", "ps": name, "add": SERVER, "port": str(port), "id": UUID, "aid": "0",
         "scy": "auto", "net": "ws", "type": "none", "host": "", "path": "/vm", "tls": ""}
    return "vmess://" + base64.b64encode(json.dumps(j).encode()).decode()


def ss_link(name, port):
    user = base64.urlsafe_b64encode(b"aes-128-gcm:example-ss").decode().rstrip("=")
    return f"ss://{user}@{SERVER}:{port}#{name}"


# Xray refuses plain VLESS to a public address, so the VLESS inbounds use VLESS encryption;
# main() fills in a fresh key pair from `xray vlessenc`.
VLESS = {"decryption": "none", "encryption": "none"}


def vless_link(name, port):
    enc = urllib.parse.quote(VLESS["encryption"], safe="")
    return f"vless://{UUID}@{SERVER}:{port}?type=tcp&security=none&encryption={enc}#{name}"


def links():
    return [vless_link("up-vless", 10001), vmess_link("up-vmess", 10002),
            f"trojan://example-trojan@{SERVER}:10003?security=none#up-trojan",
            ss_link("up-ss", 10004), vless_link("dead", 10099)]


def sub_links():
    return [vless_link("sub-a", 10005), vless_link("sub-b", 10006)]


GEOSITE_V1 = {"private": [("full", "localhost"), ("domain", "local")],
              "openai": [("domain", "openai.test")], "ir": [("domain", "ir.test")],
              "category-ads": [("keyword", "ads")]}
GEOSITE_V2 = dict(GEOSITE_V1, streaming=[("domain", "stream.test")])
GEOIP = {"private": ["10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                     "169.254.0.0/16", "::1/128", "fc00::/7"],
         "ir": ["192.0.2.0/24"], "de": ["203.0.113.0/24"]}


def sha(data):
    return hashlib.sha256(data).hexdigest()


# Xray under another version number. "broken" does not start.
WRAPPER = """using System; using System.Diagnostics;
static class Wrapper { static int Main(string[] a) {
    if (a.Length > 0 && a[0] == "version") {
        Console.WriteLine("Xray VERSION (test wrapper)"); return 0; }
    if (BROKEN && a.Length > 1 && a[0] == "run" && a[1] != "-test") return 1;
    var s = new ProcessStartInfo(@"REAL", "\\"" + string.Join("\\" \\"", a) + "\\"");
    s.UseShellExecute = false;
    using (var p = Process.Start(s)) { p.WaitForExit(); return p.ExitCode; } } }
"""


def windows_wrapper(version, broken):
    source, exe = os.path.join(WORK, "wrapper.cs"), os.path.join(WORK, "wrapper.exe")
    with open(source, "w") as f:
        f.write(WRAPPER.replace("VERSION", version).replace("REAL", REAL_XRAY).replace(
            "BROKEN", "true" if broken else "false"))
    subprocess.run([r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe", "/nologo",
                    "/out:" + exe, source], check=True, stdout=subprocess.DEVNULL)
    with open(exe, "rb") as f:
        return f.read()


def build_files():
    files = {}
    files["geo/v1/geosite.dat"] = geo.build_geosite(GEOSITE_V1)
    files["geo/v1/geoip.dat"] = geo.build_geoip(GEOIP)
    files["geo/v2/geosite.dat"] = geo.build_geosite(GEOSITE_V2)
    files["geo/v2/geoip.dat"] = files["geo/v1/geoip.dat"]
    files["geo/extra/geosite.dat"] = geo.build_geosite({"streaming": [("domain", "stream.test")]})
    files["geo/bad/geosite.dat"] = files["geo/extra/geosite.dat"]

    with open(REAL_XRAY, "rb") as f:
        real = f.read()

    def zipped(binary, with_geo=False):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            info = zipfile.ZipInfo("xray.exe" if WINDOWS else "xray")
            info.external_attr = 0o755 << 16
            z.writestr(info, binary)
            if with_geo:
                z.writestr("geosite.dat", files["geo/v1/geosite.dat"])
                z.writestr("geoip.dat", files["geo/v1/geoip.dat"])
        return buf.getvalue()

    new = (f'#!/bin/sh\n[ "$1" = version ] && {{ echo "Xray 99.0.0 (test wrapper)"; exit 0; }}\n'
           f'exec {REAL_XRAY} "$@"\n').encode()
    broken = (f'#!/bin/sh\n[ "$1" = version ] && {{ echo "Xray 99.1.0 (test wrapper)"; exit 0; }}\n'
              f'[ "$1" = run ] && [ "$2" != -test ] && exit 1\nexec {REAL_XRAY} "$@"\n').encode()
    if WINDOWS:
        new, broken = windows_wrapper("99.0.0", False), windows_wrapper("99.1.0", True)
    files[f"dl/good/{ASSET}"] = zipped(real, with_geo=True)
    files[f"dl/new/{ASSET}"] = zipped(new)
    files[f"dl/broken/{ASSET}"] = zipped(broken)
    files[f"dl/badsum/{ASSET}"] = files[f"dl/new/{ASSET}"]
    if not LINUX:
        return files
    out = subprocess.run([sys.executable, "/src/tools/build_deb.py", "--out", WORK, "--version",
                          "9.9.10"], capture_output=True, text=True).stdout
    with open(out.split()[-1], "rb") as f:
        files["dl/self/" + SELF_DEB] = f.read()
    return files


FILES = {}
TAGS = {"new": "v99.0.0", "broken": "v99.1.0", "badsum": "v99.2.0"}


def self_release_json():
    return {"tag_name": "v9.9.10", "assets": [
        {"name": n, "browser_download_url": f"http://{HOST}:8080/dl/self/{n}"}
        for n in (SELF_DEB, "SHA256SUMS")]}


def release_json():
    mode = CONTROL["release"]
    tag = TAGS.get(mode, "v" + XRAY_VERSION)
    data = FILES[f"dl/{mode}/{ASSET}"]
    digest = sha(data) if mode != "badsum" else "0" * 64
    return {"tag_name": tag, "assets": [
        {"name": ASSET, "digest": "sha256:" + digest,
         "browser_download_url": f"http://{HOST}:8080/dl/{mode}/{ASSET}"}]}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/octet-stream"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        path, q = u.path, dict(urllib.parse.parse_qsl(u.query))
        client = self.client_address[0]
        if path.startswith(("/geo/", "/dl/", "/repos/", "/sub/")):
            with LOCK:
                SEEN.append([client, path])
        if path == "/generate_204":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/speed":
            size = 30 * 1000 * 1000
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            chunk = b"\0" * 65536
            sent = 0
            try:
                while sent < size:
                    self.wfile.write(chunk[:size - sent])
                    sent += len(chunk)
            except OSError:
                pass
        elif path == "/ip":
            self.send(200, client, "text/plain")
        elif path == "/links.txt":
            self.send(200, "\n".join(links()) + "\n", "text/plain")
        elif path == "/sub/main":
            body = "\n".join(sub_links()[:int(CONTROL["sub"])])
            self.send(200, base64.b64encode(body.encode()), "text/plain")
        elif path == "/sub/json":
            cfg = [{"remarks": "json-a", "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [
                    {"address": SERVER, "port": 10005, "users": [
                        {"id": UUID, "encryption": VLESS["encryption"]}]}]}}]}]
            self.send(200, json.dumps(cfg), "application/json")
        elif path == "/v1/models":
            self.send(401, "no key", "text/plain")
        elif path.startswith("/repo.git/") and ".." not in path:
            try:
                with open(WORK + path, "rb") as f:
                    self.send(200, f.read(), "text/plain")
            except OSError:
                self.send(404, "not found", "text/plain")
        elif path == "/sub/empty":
            self.send(200, "", "text/plain")
        elif path == "/repos/XTLS/Xray-core/releases/latest":
            self.send(200, json.dumps(release_json()), "application/json")
        elif path == "/repos/example/proxyctl/releases/latest":
            if CONTROL["self"] == "none":
                self.send(404, "{}", "application/json")
            else:
                self.send(200, json.dumps(self_release_json()), "application/json")
        elif path == "/dl/self/SHA256SUMS":
            digest = sha(FILES["dl/self/" + SELF_DEB]) if CONTROL["self"] == "good" else "0" * 64
            self.send(200, f"{digest}  ./{SELF_DEB}\n", "text/plain")
        elif path.startswith("/control/"):
            CONTROL[path[len("/control/"):]] = q.get("v", "")
            self.send(200, json.dumps(CONTROL), "application/json")
        elif path == "/seen":
            with LOCK:
                self.send(200, json.dumps(SEEN), "application/json")
        elif path == "/log":
            try:
                with open(os.path.join(WORK, "access.log")) as f:
                    self.send(200, f.read(), "text/plain")
            except FileNotFoundError:
                self.send(200, "", "text/plain")
        else:
            key = path.lstrip("/").replace("geo/current/", f"geo/{CONTROL['geo']}/")
            if key.endswith(".sha256sum"):
                base = key[:-len(".sha256sum")]
                if base in FILES:
                    digest = sha(FILES[base]) if "/bad/" not in base else "f" * 64
                    self.send(200, f"{digest}  {base.rsplit('/', 1)[-1]}\n", "text/plain")
                    return
            if key in FILES:
                self.send(200, FILES[key])
            else:
                self.send(404, "not found", "text/plain")


DOH_ANSWERS = {"ai.test": HOST}


def dns_answer(query, client):
    """A DNS response to a query: A records for the names in DOH_ANSWERS (and below them),
    an empty answer for other types, NXDOMAIN for other names."""
    qid = query[:2]
    i, labels = 12, []
    while query[i]:
        n = query[i]
        labels.append(query[i + 1:i + 1 + n].decode())
        i += 1 + n
    qtype = struct.unpack(">H", query[i + 1:i + 3])[0]
    question = query[12:i + 5]
    name = ".".join(labels).lower()
    addr = next((a for d, a in DOH_ANSWERS.items() if name == d or name.endswith("." + d)), None)
    with LOCK:
        SEEN.append([client, "doh " + name])
    rcode = 0 if addr else 3
    answers = b""
    if addr and qtype == 1:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(
            int(x) for x in addr.split("."))
    header = qid + struct.pack(">HHHHH", 0x8180 | rcode, 1, 1 if answers else 0, 0, 0)
    return header + question + answers


class DohHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, query):
        body = dns_answer(query, self.client_address[0])
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.reply(self.rfile.read(n))

    def do_GET(self):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
        data = q.get("dns", "")
        self.reply(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))


def make_certs():
    """A test CA and a certificate for doh.test signed by it (made fresh at every start)."""
    d = os.path.join(WORK, "tls")
    os.makedirs(d, exist_ok=True)

    def ssl_cmd(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

    ssl_cmd("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out",
            "ca.pem", "-days", "2", "-subj", "/CN=proxyctl test CA")
    ssl_cmd("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr",
            "-subj", "/CN=doh.test")
    with open(os.path.join(d, "ext"), "w") as f:
        f.write("subjectAltName=DNS:doh.test\n")
    ssl_cmd("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", "srv.pem", "-days", "2", "-extfile", "ext")
    with open(os.path.join(d, "ca.pem"), "rb") as f:
        FILES["ca.pem"] = f.read()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(d, "srv.pem"), os.path.join(d, "srv.key"))
    return ctx


def make_repo():
    """A bare repository with one commit, readable over plain HTTP."""
    src, bare = os.path.join(WORK, "src"), os.path.join(WORK, "repo.git")
    git = ["git", "-c", "user.name=test", "-c", "user.email=test@example.com"]
    for cmd in (["init", "-q", src], ["-C", src, "commit", "-q", "--allow-empty", "-m", "test"],
                ["clone", "-q", "--bare", src, bare], ["-C", bare, "update-server-info"]):
        subprocess.run(git + cmd, check=True, capture_output=True)


def start_sshd():
    os.makedirs("/run/sshd", exist_ok=True)
    return subprocess.Popen(["/usr/sbin/sshd", "-D", "-e"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def xray_config():
    def vless(tag, port):
        return {"tag": tag, "listen": "0.0.0.0", "port": port, "protocol": "vless",
                "settings": {"clients": [{"id": UUID, "email": f"{tag}@test"}],
                             "decryption": VLESS["decryption"]}}
    return {
        "log": {"loglevel": "warning", "access": os.path.join(WORK, "access.log")},
        "inbounds": [
            vless("in-vless", 10001),
            {"tag": "in-vmess", "listen": "0.0.0.0", "port": 10002, "protocol": "vmess",
             "settings": {"clients": [{"id": UUID, "email": "in-vmess@test"}]},
             "streamSettings": {"network": "ws", "wsSettings": {"path": "/vm"}}},
            {"tag": "in-trojan", "listen": "0.0.0.0", "port": 10003, "protocol": "trojan",
             "settings": {"clients": [{"password": "example-trojan",
                                      "email": "in-trojan@test"}]}},
            {"tag": "in-ss", "listen": "0.0.0.0", "port": 10004, "protocol": "shadowsocks",
             "settings": {"method": "aes-128-gcm", "password": "example-ss",
                          "email": "in-ss@test", "network": "tcp,udp"}},
            vless("in-sub1", 10005), vless("in-sub2", 10006),
        ],
        # Xray 26 blocks reserved targets such as the documentation ranges by default.
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": ["198.51.100.0/24"]}]}}],
    }


def main():
    os.makedirs(WORK, exist_ok=True)
    out = subprocess.run([REAL_XRAY, "vlessenc"], capture_output=True, text=True).stdout
    block = out.split("Authentication: X25519")[1].split("Authentication:")[0]
    for key in ("decryption", "encryption"):
        VLESS[key] = re.search(rf'"{key}": "([^"]+)"', block).group(1)
    FILES.update(build_files())
    FILES["apt/file"] = b"a file for apt\n"
    make_repo()
    if LINUX:
        start_sshd()
    path = os.path.join(WORK, "server.json")
    with open(path, "w") as f:
        json.dump(xray_config(), f)
    xray = subprocess.Popen([REAL_XRAY, "run", "-c", path],
                            stdout=open(os.path.join(WORK, "xray.out"), "w"),
                            stderr=subprocess.STDOUT)
    server = ThreadingHTTPServer(("0.0.0.0", 8080), Handler)
    if LINUX:
        doh = ThreadingHTTPServer(("0.0.0.0", 443), DohHandler)
        doh.socket = make_certs().wrap_socket(doh.socket, server_side=True)
        threading.Thread(target=doh.serve_forever, daemon=True).start()
    print("upstream ready", flush=True)
    try:
        server.serve_forever()
    finally:
        xray.terminate()


if __name__ == "__main__":
    main()
