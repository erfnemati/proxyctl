"""Offline bundles: everything a machine without internet needs, in one file.

`create` (on a machine with access) packs the .deb, the core for the target CPU, the geo files
and, with --with-connections, the connections, subscriptions, routes, pins, DNS rules and kill
list. The target installs the .deb from the bundle (it is a plain tar file) and runs
`bundle apply`.

The bundle file is written 0600: with connections it holds their keys. `apply` reads only the
members named in bundle.json, never paths taken from the archive itself.
"""
import io
import json
import os
import platform as py_platform
import tarfile
import time
import zipfile

from proxyctl import __version__, net, pipeline, updates
from proxyctl.model import GeoFile, GeoSource, State

FORMAT = 1
# Debian architecture -> what platform.machine() says on such a machine.
DEB_ARCH = {"amd64": "x86_64", "arm64": "aarch64", "armhf": "armv7l", "i386": "i686",
            "riscv64": "riscv64"}
# The parts of state.json a bundle carries; sources and geo are machine-specific or separate.
STATE_KEYS = ("active", "connections", "subscriptions", "routes", "dns", "pins", "kill")
README = """This is a proxyctl bundle (a tar file). On the target machine, as root:

    tar -xf THIS-FILE {deb}
    apt install ./{deb}
    proxyctl init            # unless /etc/proxyctl/config.toml is there already
    proxyctl bundle apply THIS-FILE

It may hold connection keys: keep it private and delete it when done.
"""


class BundleError(Exception):
    """Safe to print."""


def deb_version(version=__version__):
    """The Debian form of a Python version: 0.1.0.dev0 -> 0.1.0~dev0."""
    import re
    return re.sub(r"\.?(dev|a|b|rc)(\d*)$", r"~\1\2", version)


def deb_name(version=__version__):
    return f"proxyctl_{deb_version(version)}_all.deb"


def local_arch():
    machine = py_platform.machine()
    for arch, m in DEB_ARCH.items():
        if m == machine or (arch == "i386" and machine in ("i386", "i686")):
            return arch
    return machine


def find_deb(given=None, cwd=None):
    if given:
        if not os.path.isfile(given):
            raise BundleError(f"no such file: {given}")
        return given
    for d in (cwd or os.getcwd(), "/var/cache/apt/archives"):
        path = os.path.join(d, deb_name())
        if os.path.isfile(path):
            return path
    raise BundleError(f"{deb_name()} was not found here or in /var/cache/apt/archives; "
                      "give it with --deb FILE")


def _core_for(ctx, arch):
    """(name in the bundle, bytes, version) of the core for a Debian architecture."""
    core = ctx.core
    machine = DEB_ARCH.get(arch)
    name = core.release_asset(machine) if machine else None
    if not name:
        raise BundleError(f"no {core.kind} build is known for {arch}")
    if arch == local_arch() and core.installed():
        # The installed binary, packed the way a release is, so `core install` takes it.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z, \
                open(core.binary(), "rb") as f:
            info = zipfile.ZipInfo(core.binary_name)
            info.external_attr = 0o755 << 16
            z.writestr(info, f.read())
        return f"core/{name}", buf.getvalue(), core.linked_version()
    tag, assets = net.latest_release(ctx, ctx.settings.core.releases)
    if name not in assets:
        raise BundleError(f"release {tag} has no {name}")
    return f"core/{name}", net.download_asset(ctx, assets[name], assets), tag.lstrip("v")


def _add(tar, name, data, mode=0o600):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, int(time.time())
    info.uname = info.gname = "root"
    tar.addfile(info, io.BytesIO(data))


def create(ctx, state, path, arch=None, with_connections=False, deb=None):
    """Write a bundle to `path`. Returns lines to print."""
    arch = arch or local_arch()
    deb_path = find_deb(deb)
    with open(deb_path, "rb") as f:
        deb_data = f.read()
    meta = {"format": FORMAT, "proxyctl": __version__, "arch": arch, "deb": os.path.basename(
        deb_path), "core": None, "geo": {}, "state": None}
    members = {}
    if ctx.settings.managed:
        name, data, version = _core_for(ctx, arch)
        meta["core"] = {"kind": ctx.core.kind, "version": version, "file": name,
                        "sha256": net.sha256(data)}
        members[name] = data
    for source, gs in sorted(state.geo.items()):
        entry = {}
        for kind in ("geosite", "geoip"):
            gf = getattr(gs, kind)
            file = os.path.join(ctx.paths.geo, _geo_name(kind, source))
            if gf is None or not os.path.isfile(file):
                continue
            with open(file, "rb") as f:
                data = f.read()
            member = f"geo/{_geo_name(kind, source)}"
            members[member] = data
            entry[kind] = {"file": member, "url": gf.url, "version": gf.version,
                           "sha256": net.sha256(data)}
        if entry:
            meta["geo"][source] = entry
    if with_connections:
        if not state.connections:
            raise BundleError("there are no connections to bundle")
        d = state.to_dict()
        members["state.json"] = json.dumps({k: d[k] for k in STATE_KEYS}, indent=2,
                                           ensure_ascii=False).encode()
        meta["state"] = "state.json"
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f, tarfile.open(fileobj=f, mode="w") as tar:
        _add(tar, "README.txt", README.format(deb=meta["deb"]).encode(), 0o644)
        _add(tar, meta["deb"], deb_data, 0o644)
        _add(tar, "bundle.json", json.dumps(meta, indent=2).encode())
        for name, data in members.items():
            _add(tar, name, data)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    lines = [f"bundle written: {path} ({arch})", f"package: {meta['deb']}"]
    if meta["core"]:
        lines.append(f"core: {meta['core']['kind']} {meta['core']['version']}")
    lines.append("geo sources: " + (", ".join(meta["geo"]) or "none"))
    if with_connections:
        lines.append(f"connections: {len(state.connections)} (the file holds their keys; keep "
                     "it private)")
    return lines


def _geo_name(kind, source):
    from proxyctl import geo
    return geo.file_name(kind, source)


def read(path):
    """(meta, {member: bytes}) of a bundle, checking every member against bundle.json."""
    try:
        tar = tarfile.open(path, mode="r:*")
    except (OSError, tarfile.TarError):
        raise BundleError(f"{path} is not a proxyctl bundle") from None
    with tar:
        def member(name):
            try:
                m = tar.getmember(name)
            except KeyError:
                raise BundleError(f"the bundle has no {name}") from None
            if not m.isfile():
                raise BundleError(f"{name} in the bundle is not a file")
            return tar.extractfile(m).read()
        try:
            meta = json.loads(member("bundle.json"))
        except ValueError:
            raise BundleError("bundle.json is not JSON") from None
        if not isinstance(meta, dict) or meta.get("format") != FORMAT:
            raise BundleError("this bundle is from another proxyctl version")
        data = {}
        core = meta.get("core")
        if core:
            data[core["file"]] = member(core["file"])
            if net.sha256(data[core["file"]]) != core.get("sha256"):
                raise BundleError("the core in the bundle does not match its checksum")
        for entry in (meta.get("geo") or {}).values():
            for kind, f in entry.items():
                data[f["file"]] = member(f["file"])
                if net.sha256(data[f["file"]]) != f.get("sha256"):
                    raise BundleError(f"the {kind} file in the bundle does not match its "
                                      "checksum")
        if meta.get("state"):
            data["state.json"] = member("state.json")
    return meta, data


def apply(ctx, state, path):
    """Install what a bundle holds; changes `state` (the caller holds the lock and saves).
    Returns lines to print."""
    meta, data = read(path)
    if meta.get("arch") != local_arch():
        raise BundleError(f"this bundle is for {meta.get('arch')}, this machine is "
                          f"{local_arch()}")
    lines = []
    # geo files first: the core install and the first apply need them
    os.makedirs(ctx.paths.geo, mode=0o755, exist_ok=True)
    for source, entry in sorted((meta.get("geo") or {}).items()):
        if source in state.geo:
            lines.append(f"geo {source}: this machine has its own, kept")
            continue
        gs = GeoSource()
        for kind, f in entry.items():
            dest = os.path.join(ctx.paths.geo, _geo_name(kind, source))
            tmp = dest + ".tmp"
            with open(tmp, "wb") as out:
                out.write(data[f["file"]])
            os.chmod(tmp, 0o644)
            os.replace(tmp, dest)
            setattr(gs, kind, GeoFile(f.get("url"), f.get("version"), f.get("sha256")))
        state.geo[source] = gs
        lines.append(f"geo {source}: installed")
    taken = False
    if meta.get("state"):
        if state.connections:
            lines.append("connections: this machine has its own, so the bundle's are not "
                         "taken (remove them first to take the bundle's)")
        else:
            try:
                d = json.loads(data["state.json"])
                d.update(version=state.version, sources={},
                         geo={k: v.to_dict() for k, v in state.geo.items()})
                new = State.from_dict(d)
            except Exception as e:   # noqa: BLE001 - Invalid, ValueError
                raise BundleError(f"the connections in the bundle cannot be used ({e})") \
                    from None
            for key in STATE_KEYS:
                setattr(state, key, getattr(new, key))
            taken = True
            lines.append(f"connections: {len(state.connections)} taken from the bundle")
    core = meta.get("core")
    if core and ctx.settings.managed:
        if core.get("kind") != ctx.core.kind:
            raise BundleError(f"the bundle's core is {core.get('kind')}, config.toml wants "
                              f"{ctx.core.kind}")
        lines += updates.install_core(ctx, state, data[core["file"]]).splitlines()
    elif core:
        lines.append('core: not installed (mode is "external")')
    if taken and ctx.settings.managed and ctx.core.installed() \
            and not pipeline.core_running(ctx):
        lines.append(pipeline.apply(ctx, state, force_restart=True))
    return lines
