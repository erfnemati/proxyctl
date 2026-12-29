"""`proxyctl test`: latency and speed through a separate, temporary core.

Live traffic is not touched: the temporary core has its own local port per connection. As root
it runs as the core's own user, so a kill switch that lets only that user out lets the test out
too. Latency is probed in parallel; speed one connection at a time, so the downloads do not
share the line.
"""
import contextlib
import json
import os
import subprocess
import tempfile
import threading
import time
import urllib.request

from proxyctl.cores.base import CoreError
from proxyctl.model import TestResult


def _opener(port):
    p = f"http://127.0.0.1:{port}"
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": p, "https": p}))


def latency(port, url, timeout):
    """One probe through a test port."""
    t = time.monotonic()
    try:
        with _opener(port).open(url, timeout=timeout) as r:
            if r.status != 204:
                return TestResult(False, why="wrong answer")
        return TestResult(True, ms=int((time.monotonic() - t) * 1000))
    except Exception as e:
        return TestResult(False, why="timeout" if "timed out" in str(e) else type(e).__name__)


def speed(port, url, mb, timeout):
    """MB/s downloading up to `mb` megabytes or for `timeout` seconds; None when nothing came."""
    got, start = 0, None
    try:
        with _opener(port).open(url, timeout=timeout) as r:
            start = time.monotonic()
            while got < mb * 1e6 and time.monotonic() - start < timeout:
                chunk = r.read(65536)
                if not chunk:
                    break
                got += len(chunk)
    except Exception:
        pass
    secs = time.monotonic() - start if start else 0
    return round(got / 1e6 / secs, 2) if got and secs > 0 else None


@contextlib.contextmanager
def temporary_core(ctx, conns):
    """Run a temporary core with one HTTP port per connection; yields {name: port}."""
    core = ctx.core
    if not core.installed():
        raise CoreError("the core is not installed (proxyctl core install)")
    ports = {c.name: ctx.platform.free_port() for c in conns}
    cfg = core.test_config(conns, ports)
    ids = None
    if ctx.platform.is_root():
        ids = ctx.platform.user_ids(ctx.settings.core.user)
    with tempfile.TemporaryDirectory(prefix="proxyctl-test-", dir=ctx.platform.temp_dir) as d:
        path = os.path.join(d, "test.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        kw = {}
        if ids:
            os.chown(d, *ids)
            os.chown(path, *ids)
            kw = {"user": ids[0], "group": ids[1], "extra_groups": []}
        proc = subprocess.Popen(core.run_command(path), cwd=d, env=core.env(),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    raise CoreError("the test core did not start")
                if all(ctx.platform.port_open(p) for p in ports.values()):
                    break
                time.sleep(0.25)
            yield ports
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def run(ctx, conns, timeout=10.0, speed_mb=None, say=print):
    """Test connections; returns {name: TestResult} with `at` set."""
    results = {}
    usable = []
    for c in conns:
        ok, why = ctx.core.supports(c.endpoint) if c.endpoint else (True, None)
        if ok:
            usable.append(c)
        else:
            results[c.name] = TestResult(False, why="not supported")
    if usable:
        with temporary_core(ctx, usable) as ports:
            def probe(name, port):
                results[name] = latency(port, ctx.settings.core.probe_url, timeout)

            threads = [threading.Thread(target=probe, args=item) for item in ports.items()]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            if speed_mb:
                good = sorted((n for n in ports if results[n].ok), key=lambda n: results[n].ms)
                say(f"speed: up to {speed_mb:g} MB or {timeout:g} s through each of the "
                    f"{len(good)} working connections, one at a time")
                for n in good:
                    mbs = speed(ports[n], ctx.settings.core.speed_url, speed_mb, timeout)
                    results[n].mbs = mbs
                    results[n].speed_failed = mbs is None
    stamp = time.strftime("%Y-%m-%d %H:%M")
    for r in results.values():
        r.at = stamp
    return results
