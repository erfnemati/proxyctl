"""Core and geo installs and updates: download through the proxy, check the SHA-256, test
against the current config, swap, restart, and roll back if the core does not come up.

Core versions sit side by side (see cores/base.py); `current` and `previous` are symlinks, so
`core rollback` is one more swap. Functions here change `state` (geo sources) in memory; the
caller saves it.
"""
import contextlib
import os
import platform as py_platform
import shutil
import tempfile

from proxyctl import geo, net, pipeline
from proxyctl.cores.base import CoreError
from proxyctl.model import GeoFile, GeoSource
from proxyctl.pipeline import ApplyError


def _machine():
    return py_platform.machine()


def _need_managed(ctx):
    if not ctx.settings.managed:
        raise CoreError('mode is "external": another app runs the proxy, so proxyctl has no '
                        'core to install')


def _link_swap(ctx, which, version):
    """Point `current` (or `previous`) at a version through swap_files, so a core that does
    not start brings the old link back."""
    core = ctx.core
    tmp = core.link(which) + ".new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(version, tmp)
    pipeline.swap_files(ctx, {core.link(which): tmp}, restart=(which == "current"))


# ---------- core ----------

def install_core(ctx, state, data, force=False):
    """Install a core from a release file's bytes (zip or bare binary). Returns a verdict."""
    _need_managed(ctx)
    core = ctx.core
    ctx.platform.ensure_system_user(ctx.settings.core.user)
    os.makedirs(core.home, mode=0o755, exist_ok=True)
    staging = tempfile.mkdtemp(dir=core.home, prefix=".new-")
    try:
        core.unpack(data, staging)
        os.chmod(staging, 0o755)
        new_bin = os.path.join(staging, core.binary_name)
        version = core.version(new_bin)
        if not version:
            raise CoreError("the new core does not run on this machine")
        current = core.linked_version()
        if version == current and not force:
            return f"{core.kind} {version} is already installed"
        if os.path.exists(ctx.paths.core_config) and not core.check(
                ctx.paths.core_config, binary=new_bin):
            raise CoreError(f"{core.kind} {version} rejects the current config, not installing")
        seeded = _seed_geo(ctx, state, staging, version)
        dest = core.version_dir(version)
        replaced = None
        if os.path.exists(dest):
            replaced = dest + ".replaced"
            shutil.rmtree(replaced, ignore_errors=True)
            os.rename(dest, replaced)
        os.rename(staging, dest)
        staging = None
    finally:
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
    try:
        if version != current or replaced:
            _link_swap(ctx, "current", version)
    except ApplyError:
        shutil.rmtree(dest, ignore_errors=True)
        if replaced:
            os.rename(replaced, dest)
        raise
    if replaced:
        shutil.rmtree(replaced, ignore_errors=True)
    if current and current != version:
        core.point("previous", current)
    core.prune(keep=3)
    pipeline.ensure_unit(ctx)
    lines = [f"{core.kind}: {current or 'none'} -> {version}"]
    if seeded:
        lines.append("geo files: the ones bundled with the core (proxyctl geo list)")
    if state.connections and not pipeline.core_running(ctx):
        lines.append(pipeline.apply(ctx, state, force_restart=True))
    return "\n".join(lines)


def _seed_geo(ctx, state, staging, version):
    """First install: take the geo files bundled with the core when there are none yet."""
    os.makedirs(ctx.paths.geo, mode=0o755, exist_ok=True)
    seeded = False
    src = state.geo.get("default") or GeoSource()
    for kind in geo.KINDS:
        name = geo.file_name(kind, None)
        bundled, dest = os.path.join(staging, name), os.path.join(ctx.paths.geo, name)
        if os.path.exists(bundled) and not os.path.exists(dest):
            with open(bundled, "rb") as f:
                data = f.read()
            _write(dest, data)
            setattr(src, kind, GeoFile(None, f"bundled with {ctx.core.kind} {version}",
                                       net.sha256(data)))
            seeded = True
    if seeded:
        state.geo["default"] = src
    return seeded


def _write(path, data, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def latest_core(ctx):
    """(version, asset, assets) of the newest release for this machine."""
    tag, assets = net.latest_release(ctx, ctx.settings.core.releases)
    name = ctx.core.release_asset(_machine())
    if not name:
        raise CoreError(f"no {ctx.core.kind} build is known for {_machine()}")
    if name not in assets:
        raise CoreError(f"release {tag} has no {name}")
    return tag.lstrip("v"), assets[name], assets


def update_core(ctx, state, force=False):
    _need_managed(ctx)
    version, asset, assets = latest_core(ctx)
    current = ctx.core.linked_version()
    if version == current and not force:
        return f"{ctx.core.kind}: {current} is the latest"
    data = net.download_asset(ctx, asset, assets)
    return install_core(ctx, state, data, force=force)


def rollback_core(ctx):
    _need_managed(ctx)
    core = ctx.core
    prev, cur = core.linked_version("previous"), core.linked_version()
    if not prev or not os.path.isdir(core.version_dir(prev)):
        raise CoreError("there is no previous version to go back to")
    if os.path.exists(ctx.paths.core_config) and not core.check(ctx.paths.core_config,
                                                                 binary=core.binary("previous")):
        raise CoreError(f"{core.kind} {prev} rejects the current config, staying on {cur}")
    _link_swap(ctx, "current", prev)
    core.point("previous", cur)
    return f"{core.kind}: {cur} -> {prev}"


# ---------- geo ----------

def _is_url(text):
    return "://" in text


def _get_geo(ctx, kind, where, old, force):
    """(data, GeoFile) for a URL or a file, or (None, old) when the URL has not changed."""
    if not _is_url(where):
        try:
            with open(os.path.expanduser(where), "rb") as f:
                data = f.read()
        except OSError as e:
            raise geo.GeoError(f"can't read {where}: {e.strerror}") from None
        geo.check_file(kind, data)
        return data, GeoFile(None, "file", net.sha256(data))
    sha, version = net.url_checksum(ctx, where)
    if not sha:
        raise net.NetError(f"no checksum is published for that {kind} file; download it "
                           "yourself and give the file instead")
    if old and old.url == where and old.sha256 == sha and not force:
        return None, old
    data = net.verify(net.fetch(ctx, where, timeout=300), sha, f"{kind} file")
    geo.check_file(kind, data)
    return data, GeoFile(where, version or sha[:12], sha)


def _require(ctx, source, data, require):
    """Refuse geo files that lack a category the rules about to be added name."""
    for kind, needed in require.items():
        if not needed:
            continue
        blob = data.get(kind)
        try:
            if blob is None:
                have = set(geo.categories(os.path.join(ctx.paths.geo,
                                                       geo.file_name(kind, source))))
            else:
                have = {c.lower() for c, _ in geo.entries(memoryview(blob))}
        except geo.GeoError:
            raise geo.GeoError(f"geo {source}: there is no usable {kind} file") from None
        missing = [n for n in needed if n.lower() not in have]
        if missing:
            raise geo.GeoError(f"the {kind} file of {source} has no category "
                               f"{', '.join(missing)}; not installing it")


def install_geo(ctx, state, source, wanted, force=False, require=None):
    """Install or update a geo source. `wanted` maps "geosite"/"geoip" to a URL or a file.
    Returns verdict lines. The new files are tested with the current config before the swap."""
    old = state.geo.get(source) or GeoSource()
    new, data = GeoSource(old.geosite, old.geoip), {}
    for kind, where in wanted.items():
        if not where:
            continue
        d, gf = _get_geo(ctx, kind, where, getattr(old, kind), force)
        setattr(new, kind, gf)
        if d is not None:
            data[kind] = d
    _require(ctx, source, data, require or {})
    if not data:
        state.geo[source] = new
        return [f"geo {source}: up to date"]
    os.makedirs(ctx.paths.geo, mode=0o755, exist_ok=True)
    if ctx.settings.managed and ctx.core.installed() and os.path.exists(ctx.paths.core_config):
        with tempfile.TemporaryDirectory() as d:
            for name in os.listdir(ctx.paths.geo):
                if name.endswith(".dat"):
                    shutil.copy2(os.path.join(ctx.paths.geo, name), d)
            for kind, blob in data.items():
                _write(os.path.join(d, geo.file_name(kind, source)), blob)
            if not ctx.core.check(ctx.paths.core_config, assets=d):
                raise ApplyError(f"the new geo files of {source} do not fit the current config, "
                                 "not installing them")
    files = {}
    for kind, blob in data.items():
        dest = os.path.join(ctx.paths.geo, geo.file_name(kind, source))
        _write(dest + ".new", blob)
        files[dest] = dest + ".new"
    pipeline.swap_files(ctx, files, restart=ctx.settings.managed)
    state.geo[source] = new
    return [f"geo {source} {kind}: {getattr(new, kind).version}" for kind in data]


def update_geo(ctx, state, sources=None, force=False):
    """Update geo sources that have URLs. Returns verdict lines."""
    lines = []
    for name in sources or sorted(state.geo):
        src = state.geo.get(name)
        if src is None:
            raise geo.GeoError(f"no geo source named {name} (see: proxyctl geo list)")
        wanted = {k: getattr(src, k).url for k in geo.KINDS
                  if getattr(src, k) is not None and getattr(src, k).url}
        if not wanted:
            lines.append(f"geo {name}: no URL to update from (set one with: proxyctl geo add "
                         f"{name} --geosite URL)")
            continue
        lines += install_geo(ctx, state, name, wanted, force)
    return lines


def remove_geo(ctx, state, source):
    from proxyctl import match
    if source == "default":
        raise geo.GeoError("the default geo source cannot be removed; replace it with: "
                           "proxyctl geo add default --geosite URL --geoip URL")
    if source not in state.geo:
        raise geo.GeoError(f"no geo source named {source}")
    for i, r in enumerate(state.routes, 1):
        if source in match.sources(r.match):
            raise geo.GeoError(f"route {i} uses {source}; remove or change it first")
    del state.geo[source]
    for kind in geo.KINDS:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(ctx.paths.geo, geo.file_name(kind, source)))
