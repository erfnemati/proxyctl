"""`python -m proxyctl.sshproxy PROXY_HOST PROXY_PORT HOST PORT`: ssh's ProxyCommand on Windows,
which has no netcat. It asks the local proxy for a connection and copies both ways."""
import os
import socket
import sys
import threading


def connect(proxy, host, port):
    """A socket to host:port through an HTTP proxy, and what already came after its answer."""
    s = socket.create_connection(proxy, timeout=20)
    name = f"[{host}]" if ":" in host else host
    s.sendall(f"CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        more = s.recv(4096)
        if not more or len(head) > 16384:
            raise OSError("the proxy closed the connection")
        head += more
    head, _, rest = head.partition(b"\r\n\r\n")
    if head.split()[1:2] != [b"200"]:
        raise OSError("the proxy refused the connection")
    s.settimeout(None)
    return s, rest


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        s, rest = connect((argv[0], int(argv[1])), argv[2], int(argv[3]))
    except (OSError, ValueError) as e:
        print(f"proxyctl: {e}", file=sys.stderr)
        return 1
    if os.name == "nt":
        import msvcrt
        for fd in (0, 1):
            msvcrt.setmode(fd, os.O_BINARY)

    def out():
        try:
            write_all(1, rest)
            while data := s.recv(65536):
                write_all(1, data)
        except OSError:
            pass
        os._exit(0)                  # the other side is gone; ssh waits for that

    threading.Thread(target=out, daemon=True).start()
    try:
        while data := os.read(0, 65536):
            s.sendall(data)
        s.shutdown(socket.SHUT_WR)
    except OSError:
        return 0
    threading.Event().wait()         # until out() ends
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
