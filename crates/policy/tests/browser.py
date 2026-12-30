#!/usr/bin/env python3
"""Run from the standalone crate or workspace with browsers installed in a sandbox.

Usage: python3 tests/browser.py /absolute/path/to/target/debug/examples/pac_fixture
"""

from base64 import b64decode
from collections import defaultdict
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

CRATE = Path(__file__).resolve().parents[1]
CASE = {
    "index.test": "proxy",
    "docs.test": "proxy",
    "deceptiveoffice.test": "proxy",
    "guard.printer.test": "proxy",
    "x.guard.printer.test": "proxy",
    "printer.test": "origin",
    "x.printer.test": "origin",
    "notprinter.test": "proxy",
    "xn--bcher-kva.test": "origin",
    "any.browser-skip.test": "origin",
    "local.browser-skip.test": "proxy",
}
PNG = b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aL30AAAAASUVORK5CYII=")


def verify(browser, exporter, expired=False):
    events = defaultdict(set)
    lock = threading.Lock()
    root = ""
    pac = b""

    def handler(role):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def send(self, body, mime="text/plain", status=200):
                self.send_response(status)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                path = urlsplit(self.path).path
                with lock:
                    if path.startswith("/case/"):
                        events[path.split("/", 2)[2]].add((role, urlsplit(self.path).scheme == "http"))
                    elif path == "/proxy.pac":
                        events["PAC"].add((role, False))
                if path == "/proxy.pac" and role == "origin":
                    self.send(pac, "application/x-ns-proxy-autoconfig")
                elif path == "/case/index.test":
                    self.send(root.encode(), "text/html")
                elif path.startswith("/case/"):
                    self.send(PNG, "image/png")
                else:
                    self.send(b"not a fixture URL", status=404)
        return Handler

    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="browser-pac-", dir=Path.cwd())))
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler("origin")))
        proxy = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler("proxy")))
        proxy_port, origin_port = proxy.server_port, origin.server_port
        root = '<!doctype html><meta charset="utf-8"><title>PAC checks</title>' + "".join(
            f'<img src="http://{host}:{origin_port}/case/{host}" alt="{host}">'
            for host in CASE if host != "index.test"
        )
        cfg = temp / "cases.toml"
        text = (CRATE / "tests/fixtures/browser.toml").read_text().replace("127.0.0.1:8080", f"127.0.0.1:{proxy_port}")
        if expired:
            text = text.replace('direct = "skip"', 'direct = "skip"\nmax_age_seconds = 1')
        cfg.write_text(text)
        args = [exporter, str(cfg), *(["--expire-fixture"] if expired else []), *CASE]
        output = subprocess.run(args, cwd=CRATE, capture_output=True, check=True)
        pac = output.stdout
        rust = dict(line.split("\t") for line in output.stderr.decode().splitlines())
        intended = dict(CASE)
        if expired:
            intended["any.browser-skip.test"] = "proxy"
        assert rust == intended, rust
        for server in (origin, proxy):
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        pac_url = f"http://127.0.0.1:{origin_port}/proxy.pac"
        target = f"http://index.test:{origin_port}/case/index.test"
        profile = temp / "profile"
        profile.mkdir()
        env = {"PATH": os.environ["PATH"], "HOME": str(temp), "LANG": "C.UTF-8"}
        if browser == "chromium":
            args = [
                "--headless", "--disable-gpu", "--disable-dev-shm-usage", "--disable-background-networking",
                "--disable-component-update", "--no-first-run", "--disable-quic", "--no-default-browser-check",
                "--host-resolver-rules=MAP *.test 127.0.0.1", f"--proxy-pac-url={pac_url}",
                f"--user-data-dir={profile}", "--dump-dom", target,
            ]
            if os.getuid() == 0:
                args.insert(0, "--no-sandbox")  # OpenSandbox already isolates this test.
        else:
            prefs = {
                "network.proxy.type": 2,
                "network.proxy.autoconfig_url": pac_url,
                "network.proxy.no_proxies_on": "",
                "network.dns.localDomains": ",".join(CASE),
                "network.trr.mode": 5,
                "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False,
                "network.dns.disablePrefetch": True,
                "network.prefetch-next": False,
                "app.update.enabled": False,
                "browser.safebrowsing.downloads.enabled": False,
                "browser.safebrowsing.malware.enabled": False,
                "browser.safebrowsing.phishing.enabled": False,
                "datareporting.healthreport.uploadEnabled": False,
                "toolkit.telemetry.enabled": False,
            }
            (profile / "user.js").write_text("\n".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});" for k, v in prefs.items()))
            args = ["--headless", "--no-remote", "--profile", str(profile), "--screenshot", str(temp / "page.png"), target]
        executable = shutil.which(browser)
        if executable is None:
            raise RuntimeError(f"missing browser: {browser}")
        log = temp / "browser.log"
        with log.open("wb") as writer:
            process = subprocess.Popen([executable, *args], env=env, stdout=writer, stderr=writer, start_new_session=True)
            try:
                deadline = time.monotonic() + 30
                while process.poll() is None and time.monotonic() < deadline:
                    with lock:
                        if all(h in events for h in CASE):
                            break
                    time.sleep(0.1)
                with lock:
                    observed = dict(events)
                expected = {host: {(role, role == "proxy")} for host, role in rust.items()}
                expected["PAC"] = {("origin", False)}
                if observed != expected:
                    raise AssertionError(f"{browser}: expected {expected}, observed {observed}\n{log.read_text(errors='replace')[-1500:]}")
                print(f"{browser} ({'expired feed' if expired else 'fresh feeds'}): "
                      f"{len(rust)} routes agreed with Rust; PAC loaded over HTTP; "
                      f"{list(rust.values()).count('origin')} direct and {list(rust.values()).count('proxy')} proxy requests")
            finally:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    for name in ("chromium", "firefox-esr"):
        verify(name, executable)
        verify(name, executable, expired=True)
