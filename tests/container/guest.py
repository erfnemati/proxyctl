#!/usr/bin/env python3
"""A stand-in for a virtual machine behind the client (container tests). It routes the upstream's
address through the client (198.51.100.20), so its connections are forwarded by the client like
a VM's on virbr0 are by its host, on an interface that is not named docker* or br-*.

GET /probe makes a fresh connection to the upstream's web server and answers "ok" or "blocked".
The client asks it from guard_test.py."""
import http.server
import subprocess
import sys
import urllib.request

CLIENT = "198.51.100.20"
TARGET = "http://198.51.100.10:8080/ip"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/probe":
            self.send_error(404)
            return
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(TARGET, timeout=4) as r:
                body = b"ok" if r.status == 200 else b"blocked"
        except OSError as e:
            body = f"blocked ({type(e).__name__})".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    subprocess.run(["ip", "route", "replace", "198.51.100.10/32", "via", CLIENT], check=True)
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8081), Handler)
    print("guest ready", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
