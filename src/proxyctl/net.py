"""Downloads, through the local proxy when it runs.

Errors are `NetError` with a short reason and never the URL: subscription URLs carry tokens.
Checksums come from the release API (GitHub's `digest` field), a `.dgst`/`.sha256sum` asset
published next to the file, or a `.sha256sum`/`.sha256` file at the same URL.
"""
import hashlib
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = "proxyctl"
MAX_BYTES = 512 * 1024 * 1024
_SHA = re.compile(r"\b[0-9a-fA-F]{64}\b")


class NetError(Exception):
    """A download failed. Safe to print: no URL in it. `status` is the HTTP status, if any."""

    def __init__(self, text, status=None):
        super().__init__(text)
        self.status = status


def proxy_url(ctx):
    """The local proxy as an http:// URL when it answers, else None."""
    p = ctx.settings.proxy
    if ctx.platform.port_open(p.port, p.address):
        host = f"[{p.address}]" if ":" in p.address else p.address
        return f"http://{host}:{p.port}"
    return None


def opener(ctx, use_proxy=True):
    """Through the local proxy when it runs; otherwise as the environment says."""
    url = proxy_url(ctx) if use_proxy else None
    if url:
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": url,
                                                                       "https": url}))
    return urllib.request.build_opener()


def fetch(ctx, url, timeout=30, user_agent=None, use_proxy=True, limit=MAX_BYTES):
    req = urllib.request.Request(url, headers={"User-Agent": user_agent or USER_AGENT})

    def read():
        with opener(ctx, use_proxy).open(req, timeout=timeout) as r:
            return r.read(limit + 1)
    try:
        try:
            data = read()
        except urllib.error.URLError as e:
            if not isinstance(e.reason, ssl.SSLCertVerificationError) \
                    or not ctx.platform.learn_roots(url, proxy_url(ctx) if use_proxy else None):
                raise
            data = read()
    except urllib.error.HTTPError as e:
        raise NetError(f"download failed: HTTP {e.code}", e.code) from None
    except Exception as e:
        reason = "timed out" if "timed out" in str(e) else type(e).__name__
        raise NetError(f"download failed: {reason}") from None
    if len(data) > limit:
        raise NetError("download failed: the file is too large")
    return data


def fetch_json(ctx, url, **kw):
    try:
        return json.loads(fetch(ctx, url, **kw))
    except ValueError:
        raise NetError("the answer is not JSON") from None


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def find_sha(text, name=None):
    """A SHA-256 in a checksum file; with several lines, the one naming `name`."""
    lines = text.splitlines()
    if name and len(lines) > 1:
        for line in lines:
            if name in line and _SHA.search(line):
                return _SHA.search(line).group(0).lower()
    m = _SHA.search(text)
    return m.group(0).lower() if m else None


def listed_sha(text, name):
    """The SHA-256 a SHA256SUMS file gives for exactly this file name, or None."""
    for line in text.splitlines():
        sha, _, file = line.strip().partition(" ")
        if _SHA.fullmatch(sha) and file.strip().lstrip("*").removeprefix("./") == name:
            return sha.lower()
    return None


def verify(data, want, what):
    if not want:
        raise NetError(f"{what}: no checksum published, not installing it")
    if sha256(data) != want.lower():
        raise NetError(f"{what}: checksum mismatch, not installing it")
    return data


# ---------- GitHub-style release APIs ----------

def latest_release(ctx, releases_url):
    """(tag, {asset name: asset}) of the latest release, from a GitHub-style API URL such as
    https://api.github.com/repos/OWNER/REPO/releases."""
    j = fetch_json(ctx, releases_url.rstrip("/") + "/latest")
    try:
        return str(j["tag_name"]), {a["name"]: a for a in j["assets"]}
    except (KeyError, TypeError):
        raise NetError("the release API answered something unexpected") from None


def asset_checksum(ctx, asset, assets):
    """The SHA-256 of a release asset: its `digest`, or a checksum asset next to it."""
    digest = asset.get("digest") or ""
    if digest.startswith("sha256:"):
        return digest[len("sha256:"):].lower()
    for extra in (asset["name"] + ".dgst", asset["name"] + ".sha256sum",
                  asset["name"] + ".sha256"):
        if extra in assets:
            text = fetch(ctx, assets[extra]["browser_download_url"]).decode("utf-8", "replace")
            # .dgst files list several hashes, one per line ("SHA2-256= ...")
            for line in text.splitlines():
                if ("256" in line.split("=")[0] or "=" not in line) and _SHA.search(line):
                    return _SHA.search(line).group(0).lower()
    return None


def download_asset(ctx, asset, assets, timeout=300):
    want = asset_checksum(ctx, asset, assets)
    if not want:
        raise NetError(f"{asset['name']}: no checksum published, not installing it")
    data = fetch(ctx, asset["browser_download_url"], timeout=timeout)
    return verify(data, want, asset["name"])


_GH_DL = re.compile(r"https://github\.com/([^/]+)/([^/]+)/releases/"  # public-ok
                    r"(?:latest/download|download/([^/]+))/([^/?#]+)$")


def url_checksum(ctx, url):
    """(sha256, version) published for a plain file URL, or (None, None).

    A GitHub release download link is looked up in the release API; anything else is tried
    with a .sha256sum or .sha256 file at the same URL."""
    m = _GH_DL.match(url)
    if m:
        owner, repo, tag, name = m.groups()
        api = f"https://api.github.com/repos/{owner}/{repo}/releases"
        try:
            j = fetch_json(ctx, f"{api}/tags/{tag}" if tag else f"{api}/latest")
            assets = {a["name"]: a for a in j["assets"]}
            if name in assets:
                return asset_checksum(ctx, assets[name], assets), str(j.get("tag_name"))
        except (NetError, KeyError, TypeError):
            pass
    base = url.split("?", 1)[0].split("#", 1)[0]
    name = urllib.parse.unquote(base.rsplit("/", 1)[-1])
    for suffix in (".sha256sum", ".sha256"):
        try:
            text = fetch(ctx, base + suffix, limit=1 << 16).decode("utf-8", "replace")
        except NetError:
            continue
        sha = find_sha(text, name)
        if sha:
            return sha, None
    return None, None
