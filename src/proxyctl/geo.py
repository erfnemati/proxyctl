"""Geo files: reading and writing the geosite.dat / geoip.dat format, and geo sources.

The files are protobuf (v2ray's GeoSiteList and GeoIPList). Only the few fields proxyctl needs
are decoded, with a small reader written here, so no protobuf library is needed:

    GeoSiteList { repeated GeoSite entry = 1; }
    GeoSite     { string country_code = 1; repeated Domain domain = 2; }
    Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
                  Type: 0 plain (keyword), 1 regex, 2 domain, 3 full
    GeoIPList   { repeated GeoIP entry = 1; }
    GeoIP       { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3; }
    CIDR        { bytes ip = 1; uint32 prefix = 2; }

A geo source is a named pair of files. "default" is geosite.dat/geoip.dat, which plain
geosite:NAME and geoip:CC use; another source NAME is geosite-NAME.dat/geoip-NAME.dat, written
geosite:NAME:CATEGORY in matchers.
"""
import ipaddress
import os

DOMAIN_TYPES = {0: "keyword", 1: "regexp", 2: "domain", 3: "full"}
TYPE_CODES = {v: k for k, v in DOMAIN_TYPES.items()}
KINDS = ("geosite", "geoip")


class GeoError(ValueError):
    """A geo file cannot be read. Safe to print."""


def file_name(kind, source):
    return f"{kind}.dat" if source in (None, "default") else f"{kind}-{source}.dat"


# ---------- protobuf, just enough ----------

def _varint(buf, i):
    shift = result = 0
    while True:
        if i >= len(buf):
            raise GeoError("the geo file is cut short")
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7
        if shift > 63:
            raise GeoError("the geo file is damaged")


def fields(buf):
    """(field number, wire type, value) of a message; length-delimited values are memoryviews."""
    i, n = 0, len(buf)
    while i < n:
        key, i = _varint(buf, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(buf, i)
        elif wt == 2:
            ln, i = _varint(buf, i)
            if i + ln > n:
                raise GeoError("the geo file is cut short")
            v, i = buf[i:i + ln], i + ln
        elif wt == 1:
            v, i = buf[i:i + 8], i + 8
        elif wt == 5:
            v, i = buf[i:i + 4], i + 4
        else:
            raise GeoError("the geo file is not in the geo format")
        yield num, wt, v


def _enc_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _enc_field(num, value):
    if isinstance(value, int):
        return _enc_varint(num << 3) + _enc_varint(value)
    if isinstance(value, str):
        value = value.encode()
    return _enc_varint(num << 3 | 2) + _enc_varint(len(value)) + bytes(value)


# ---------- reading ----------

def _read(path):
    try:
        with open(path, "rb") as f:
            return memoryview(f.read())
    except FileNotFoundError:
        raise GeoError(f"{os.path.basename(path)} is missing") from None


def entries(buf):
    """(code, entry bytes) for each entry of a GeoSiteList or GeoIPList."""
    for num, wt, v in fields(buf):
        if num == 1 and wt == 2:
            code = ""
            for n2, w2, v2 in fields(v):
                if n2 == 1 and w2 == 2:
                    code = bytes(v2).decode("utf-8", "replace")
                    break
            yield code, v


def categories(path):
    """Category names in a geosite or geoip file, lower-case, in file order."""
    return [code.lower() for code, _ in entries(_read(path))]


def geosite_domains(path, name):
    """[(type, value)] of one geosite category; type is keyword, regexp, domain or full."""
    want = name.lower()
    for code, entry in entries(_read(path)):
        if code.lower() != want:
            continue
        out = []
        for num, wt, v in fields(entry):
            if num == 2 and wt == 2:
                typ, value = 0, ""
                for n2, _w2, v2 in fields(v):
                    if n2 == 1:
                        typ = v2
                    elif n2 == 2:
                        value = bytes(v2).decode("utf-8", "replace")
                out.append((DOMAIN_TYPES.get(typ, "keyword"), value))
        return out
    raise GeoError(f"no geosite category '{name}'")


def geoip_cidrs(path, code):
    want = code.lower()
    for c, entry in entries(_read(path)):
        if c.lower() != want:
            continue
        out = []
        for num, wt, v in fields(entry):
            if num == 2 and wt == 2:
                ip, prefix = b"", 0
                for n2, _w2, v2 in fields(v):
                    if n2 == 1:
                        ip = bytes(v2)
                    elif n2 == 2:
                        prefix = v2
                out.append(str(ipaddress.ip_network((ipaddress.ip_address(ip), prefix),
                                                    strict=False)))
        return out
    raise GeoError(f"no geoip list '{code}'")


def check_file(kind, data):
    """Raise GeoError unless `data` looks like a usable geo file of that kind."""
    try:
        codes = [c for c, _ in entries(memoryview(data))]
    except GeoError:
        raise GeoError(f"that is not a {kind} file") from None
    if not codes or not all(codes):
        raise GeoError(f"that is not a {kind} file")
    return len(codes)


def search(paths, word):
    """[(source, category)] whose name contains the word, over {source: geosite path}."""
    word = word.lower()
    out = []
    for source, path in sorted(paths.items()):
        try:
            for name in categories(path):
                if word in name:
                    out.append((source, name))
        except GeoError:
            continue
    return out


# ---------- writing (tests and fixtures) ----------

def build_geosite(cats):
    """bytes of a geosite file from {name: [(type, value), ...]}."""
    out = b""
    for name, domains in cats.items():
        body = _enc_field(1, name.upper())
        for typ, value in domains:
            body += _enc_field(2, _enc_field(1, TYPE_CODES[typ]) + _enc_field(2, value))
        out += _enc_field(1, body)
    return out


def build_geoip(lists):
    """bytes of a geoip file from {code: ["192.0.2.0/24", ...]}."""
    out = b""
    for code, cidrs in lists.items():
        body = _enc_field(1, code.upper())
        for c in cidrs:
            net = ipaddress.ip_network(c, strict=False)
            body += _enc_field(2, _enc_field(1, net.network_address.packed)
                               + _enc_field(2, net.prefixlen))
        out += _enc_field(1, body)
    return out
