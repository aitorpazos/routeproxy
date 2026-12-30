#!/usr/bin/env python3
"""Opt-in PAC smoke using a public httpbingo-compatible HTTPS fixture service.

Usage: python3 tests/https_smoke.py /path/to/pac_fixture https://fixture-server
Sends only the synthetic PAC and test requests below, never a project profile.
"""

from base64 import b64encode
from pathlib import Path
from urllib.parse import quote
import os
import subprocess
import sys
import tempfile

CRATE = Path(__file__).resolve().parents[1]
BASE = (CRATE / "tests/fixtures/browser.toml").read_text().split("[exits.bypass]", 1)[0]


def main(exporter, service):
    sample = b"function FindProxyForURL(url, host) { return 'DIRECT'; }"
    encoded = quote(b64encode(sample).decode(), safe="")
    target = service.rstrip("/")
    scenarios = [
        ("required HTTPS import", f"{target}/base64/{encoded}", None),
        ("redirect rejected", f"{target}/redirect-to?url={quote('/base64/' + encoded, safe='')}", "returned HTTP 302"),
        ("body cap enforced", f"{target}/bytes/70000", "exceeds 64 KiB"),
        ("bootstrap IP rejected", "https://127.0.0.1/fixture.pac", "public unicast"),
    ]
    with tempfile.TemporaryDirectory(prefix="https-pac-", dir=Path.cwd()) as temp:
        profile = Path(temp) / "test.toml"
        for name, url, expected_error in scenarios:
            profile.write_text(f'{BASE}\n[[pac.sources]]\nurl = "{url}"\ndirect = "skip"\n')
            env = dict(os.environ, HTTPS_PROXY="http://127.0.0.1:1", ALL_PROXY="http://127.0.0.1:1")
            result = subprocess.run([exporter, str(profile), "example.test"], cwd=CRATE, env=env, text=True, capture_output=True, timeout=15)
            if expected_error is None:
                assert not result.returncode and result.stderr == "example.test\torigin\n", result.stderr
                assert "getTime() <" in result.stdout, result.stdout
            else:
                assert result.returncode and expected_error in result.stderr, result.stderr
                assert not result.stdout
            print(f"{name}: passed")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()), sys.argv[2])
