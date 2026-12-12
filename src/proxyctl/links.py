"""Share links <-> Endpoint.

Reads vless://, trojan://, vmess:// (base64 JSON) and ss:// (SIP002 and the older all-base64
form). Every link becomes an `Endpoint` whose params use the share-link query keys, so vmess
and ss fields are mapped onto the same names (type, security, host, path, sni, ...). Errors are
`LinkError` with a short reason that never quotes the link (it holds a secret); callers count
the reasons when they skip links.
"""
import base64
import binascii
import json
import re
import urllib.parse

from proxyctl.model import Endpoint

SCHEMES = ("vless", "vmess", "trojan", "ss")


class LinkError(ValueError):
    """A link that cannot be used. The message is a reason, safe to print and count."""


def b64decode(text):
    """Base64 in any of the forms links use: standard or URL-safe, with or without padding."""
    s = re.sub(r"\s+", "", text)
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_"))


def _clean(params):
    return {k: str(v) for k, v in params.items() if v not in (None, "")}


def parse(link):
    """(remark, Endpoint) for one share link."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    if scheme not in SCHEMES:
        raise LinkError(f"'{scheme or '?'}' links are not supported")
    try:
        if scheme == "vmess":
            return _vmess(link)
        if scheme == "ss":
            return _ss(link)
        return _url_style(scheme, link)
    except LinkError:
        raise
    except Exception:
        raise LinkError(f"can't read a {scheme} link") from None


def _url_style(scheme, link):
    u = urllib.parse.urlsplit(link)
    params = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=False).items()}
    secret = urllib.parse.unquote(u.username or "")
    if not (u.hostname and u.port and secret):
        raise LinkError(f"a {scheme} link has no address, port or key")
    return urllib.parse.unquote(u.fragment), Endpoint(scheme, u.hostname, u.port, secret,
                                                      _clean(params))


def _vmess(link):
    j = json.loads(b64decode(link[len("vmess://"):]))
    if not isinstance(j, dict):
        raise LinkError("can't read a vmess link")
    net = str(j.get("net") or "tcp").lower()
    typ, path = str(j.get("type") or ""), str(j.get("path") or "")
    p = {"type": net, "security": j.get("tls") or "", "host": j.get("host"), "path": path,
         "sni": j.get("sni"), "alpn": j.get("alpn"), "fp": j.get("fp"),
         "scy": j.get("scy") or "auto"}
    if net == "grpc":
        p.update(serviceName=path, mode=typ, path="")
    elif net in ("xhttp", "splithttp"):
        p["mode"] = typ
    elif net in ("kcp", "mkcp"):
        p.update(headerType=typ, seed=path, path="")
    else:
        p["headerType"] = typ
    if typ == "none":
        p.pop("headerType", None)
    if not (j.get("add") and j.get("port") and j.get("id")):
        raise LinkError("a vmess link has no address, port or key")
    return str(j.get("ps") or ""), Endpoint("vmess", str(j["add"]), int(j["port"]), str(j["id"]),
                                            _clean(p))


def _ss(link):
    body, _, remark = link[len("ss://"):].partition("#")
    body, _, query = body.partition("?")
    if "plugin=" in query:
        raise LinkError("ss links with a plugin are not supported")
    body = body.rstrip("/")
    if "@" in body:
        userinfo, _, hostport = body.rpartition("@")
        userinfo = urllib.parse.unquote(userinfo)
        if ":" not in userinfo:
            userinfo = b64decode(userinfo).decode()
    else:
        userinfo, _, hostport = b64decode(body).decode().rpartition("@")
    method, _, password = userinfo.partition(":")
    host, _, port = hostport.rpartition(":")
    if not (method and password and host and port):
        raise LinkError("an ss link has no address, port or key")
    return urllib.parse.unquote(remark), Endpoint("shadowsocks", host.strip("[]"), int(port),
                                                  password, {"method": method})


def to_link(endpoint, remark=""):
    """A share link for an endpoint (what `conn export` prints)."""
    e = endpoint
    frag = "#" + urllib.parse.quote(remark) if remark else ""
    host = f"[{e.address}]" if ":" in e.address else e.address
    if e.protocol in ("vless", "trojan"):
        q = urllib.parse.urlencode(sorted(e.params.items()))
        return (f"{e.protocol}://{urllib.parse.quote(e.secret, safe='')}@{host}:{e.port}"
                + (f"?{q}" if q else "") + frag)
    if e.protocol == "shadowsocks":
        user = base64.urlsafe_b64encode(f"{e.params.get('method', '')}:{e.secret}".encode())
        return f"ss://{user.decode().rstrip('=')}@{host}:{e.port}{frag}"
    if e.protocol == "vmess":
        p = e.params
        net = p.get("type", "tcp")
        j = {"v": "2", "ps": remark, "add": e.address, "port": str(e.port), "id": e.secret,
             "aid": "0", "scy": p.get("scy", "auto"), "net": net,
             "type": p.get("mode" if net in ("grpc", "xhttp", "splithttp") else "headerType",
                           "none"),
             "host": p.get("host", ""),
             "path": p.get("serviceName" if net == "grpc" else
                           "seed" if net in ("kcp", "mkcp") else "path", ""),
             "tls": p.get("security", ""), "sni": p.get("sni", ""), "alpn": p.get("alpn", ""),
             "fp": p.get("fp", "")}
        return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
    raise LinkError(f"{e.protocol} connections have no share link")


def split(text):
    """Share links in a block of text: one per line or separated by spaces; a whole block of
    base64 (what many subscriptions answer) is decoded first."""
    text = text.strip()
    if "://" not in text:
        try:
            text = b64decode(text).decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            return []
    return [w for w in text.split() if "://" in w]


def add_to_state(state, link_list, origin, supports, name=None):
    """Add share links to a state as connections. Links that cannot be read, that the core
    cannot run (`supports(endpoint)` -> (ok, reason)) or whose server is already there are
    skipped and counted by reason. Returns (added names, {reason: count})."""
    from proxyctl.model import Connection, Origin, new_name

    taken = set(state.names())
    seen = {c.ident(): c.name for c in state.connections}
    added, skipped = [], {}

    def skip(why):
        skipped[why] = skipped.get(why, 0) + 1

    for link in link_list:
        try:
            remark, e = parse(link)
        except LinkError as err:
            skip(str(err))
            continue
        ok, why = supports(e)
        if not ok:
            skip(why)
            continue
        if e.ident() in seen:
            skip(f"already there as {seen[e.ident()]}")
            continue
        n = new_name(name or remark, e.protocol, taken)
        seen[e.ident()] = n
        state.connections.append(Connection(n, e, remark=remark,
                                            origin=Origin(origin.kind, origin.ref, origin.id)))
        added.append(n)
    return added, skipped
