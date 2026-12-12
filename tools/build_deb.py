#!/usr/bin/env python3
"""Build the Debian package from the repository, with the standard library only.

    python3 tools/build_deb.py [--out DIR] [--version VERSION]

Writes DIR/proxyctl_<version>_all.deb (default DIR: dist/) and prints its path. The archive is
reproducible: every file is owned by root, and every time stamp is SOURCE_DATE_EPOCH (default:
the last commit's time). Nothing of proxyctl runs, apart from importing its version and
reading the generated files.

Layout of the package:
    /usr/bin/proxyctl                         a launcher (python3 -I)
    /usr/share/proxyctl/proxyctl/             the Python package, presets and example config
    /usr/share/man/man8/proxyctl*.8.gz        the man pages (docs/man/)
    /usr/share/bash-completion/completions/proxyctl, /usr/share/zsh/vendor-completions/_proxyctl,
    /usr/share/fish/vendor_completions.d/proxyctl.fish
    /usr/share/doc/proxyctl/copyright, README.md, CHANGELOG.md, LICENSE
    /usr/share/doc/proxyctl/docs/*.md         the guides, so README's links work offline

The Markdown files stay uncompressed (Debian compresses large docs) so their links between each
other keep working, also for someone locked out with no internet.
"""
import argparse
import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from proxyctl import __version__  # noqa: E402
from proxyctl.bundle import deb_version  # noqa: E402

DEBIAN = os.path.join(ROOT, "packaging", "debian")
LAUNCHER = """#!/usr/bin/python3 -I
# proxyctl launcher (installed by the Debian package)
import sys

sys.path.insert(0, "/usr/share/proxyctl")
from proxyctl.cli import main  # noqa: E402

sys.exit(main())
"""
DOC_FILES = ("README.md", "CHANGELOG.md", "LICENSE")   # next to copyright; README links them
COMPLETIONS = {"proxyctl.bash": "usr/share/bash-completion/completions/proxyctl",
               "_proxyctl": "usr/share/zsh/vendor-completions/_proxyctl",
               "proxyctl.fish": "usr/share/fish/vendor_completions.d/proxyctl.fish"}


def epoch():
    if os.environ.get("SOURCE_DATE_EPOCH"):
        return int(os.environ["SOURCE_DATE_EPOCH"])
    try:
        out = subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=ROOT, capture_output=True,
                             text=True, check=True).stdout.strip()
        return int(out)
    except (OSError, subprocess.CalledProcessError, ValueError):
        return 0


def read(path):
    with open(path, "rb") as f:
        return f.read()


def gz(data, mtime):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=9, mtime=mtime) as f:
        f.write(data)
    return buf.getvalue()


def payload(mtime):
    """{path in the package (no leading /): (bytes, mode)}."""
    files = {"usr/bin/proxyctl": (LAUNCHER.encode(), 0o755)}
    src = os.path.join(ROOT, "src", "proxyctl")
    for d, dirs, names in os.walk(src):
        dirs[:] = sorted(x for x in dirs if x != "__pycache__")
        for n in sorted(names):
            if n.endswith((".pyc", ".pyo")):
                continue
            rel = os.path.relpath(os.path.join(d, n), src)
            files[f"usr/share/proxyctl/proxyctl/{rel}"] = (read(os.path.join(d, n)), 0o644)
    man = os.path.join(ROOT, "docs", "man")
    for n in sorted(os.listdir(man)):
        if n.endswith(".8"):
            files[f"usr/share/man/man8/{n}.gz"] = (gz(read(os.path.join(man, n)), mtime), 0o644)
    for n, dest in COMPLETIONS.items():
        files[dest] = (read(os.path.join(ROOT, "packaging", "completion", n)), 0o644)
    files["usr/share/doc/proxyctl/copyright"] = (read(os.path.join(DEBIAN, "copyright")), 0o644)
    for n in DOC_FILES:
        files[f"usr/share/doc/proxyctl/{n}"] = (read(os.path.join(ROOT, n)), 0o644)
    docs = os.path.join(ROOT, "docs")
    for n in sorted(os.listdir(docs)):
        if n.endswith(".md"):
            files[f"usr/share/doc/proxyctl/docs/{n}"] = (read(os.path.join(docs, n)), 0o644)
    return files


def tar(entries, mtime):
    """A gzip'd tar of {path: (bytes or None for a directory, mode)}, sorted, owned by root."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        for path in sorted(entries):
            data, mode = entries[path]
            info = tarfile.TarInfo("./" + path if path else ".")
            info.mtime, info.uid, info.gid, info.uname, info.gname = mtime, 0, 0, "root", "root"
            info.mode = mode
            if data is None:
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            else:
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
    return gz(buf.getvalue(), mtime)


def with_dirs(files):
    entries = {"": (None, 0o755)}
    for path in files:
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            entries["/".join(parts[:i]) + "/"] = (None, 0o755)
    entries.update(files)
    return entries


def ar(members, mtime):
    """A Debian ar archive: [(name, bytes)]."""
    out = [b"!<arch>\n"]
    for name, data in members:
        head = (f"{name:<16}{mtime:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n").encode()
        assert len(head) == 60
        out += [head, data, b"\n" if len(data) % 2 else b""]
    return b"".join(out)


def build(out_dir, version=None):
    mtime = epoch()
    version = deb_version(version or __version__)
    files = payload(mtime)
    size_kb = (sum(len(d) for d, _ in files.values()) + 1023) // 1024
    control = read(os.path.join(DEBIAN, "control")).decode()
    control = control.replace("@VERSION@", version).replace("@SIZE@", str(size_kb))
    md5 = "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, (d, _) in sorted(files.items()))
    ctrl = {"control": (control.encode(), 0o644), "md5sums": (md5.encode(), 0o644)}
    for script in ("postinst", "prerm", "postrm"):
        ctrl[script] = (read(os.path.join(DEBIAN, script)), 0o755)
    deb = ar([("debian-binary", b"2.0\n"),
              ("control.tar.gz", tar(dict(ctrl, **{"": (None, 0o755)}), mtime)),
              ("data.tar.gz", tar(with_dirs(files), mtime))], mtime)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"proxyctl_{version}_all.deb")
    with open(path, "wb") as f:
        f.write(deb)
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the proxyctl .deb")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"), help="output directory")
    ap.add_argument("--version", help="package version (default: proxyctl.__version__)")
    args = ap.parse_args(argv)
    print(build(args.out, args.version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
