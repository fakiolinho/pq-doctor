#!/usr/bin/env python3
"""Service hygiene acceptance tests: headers, errors, docs CSP, metrics
isolation, readiness 503 on a short-lived leaf, timeouts, ALPN, rate-limit
exemptions, 1000-connection privacy check and configuration refusal."""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")


def parse_config(path: Path) -> tuple[int, Path, Path, Path, Path]:
    text = path.read_text(encoding="utf-8")
    port = int(re.search(r'listen\s*=\s*"[^"]*:(\d+)"', text).group(1))
    roots = Path(re.search(r'roots_dir\s*=\s*"([^"]+)"', text).group(1))
    state = Path(re.search(r'counters_file\s*=\s*"([^"]+)"', text).group(1)).parent
    mldsa65 = Path(re.search(r'mldsa65_cert\s*=\s*"([^"]+)"', text).group(1))
    ca = mldsa65.parent.parent.parent
    return port, roots, state, ca, mldsa65.parent


def wait_port(port: int, timeout: float = 10) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError("service did not start")


def openssl_request(
    port: int, sni: str, root: Path, path: str, method: str = "GET", groups: str | None = None
) -> tuple[int, dict[str, str], bytes]:
    if groups is None:
        groups = "X25519" if sni.startswith("classical.") else "X25519MLKEM768"
    req = f"{method} {path} HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode()
    cmd = [
        OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}",
        "-servername", sni, "-CAfile", str(root),
        "-groups", groups, "-tls1_3", "-quiet",
    ]
    proc = subprocess.run(cmd, input=req, capture_output=True, timeout=15)
    out = proc.stdout
    idx = out.find(b"HTTP/1.1 ")
    if idx < 0:
        raise AssertionError(
            f"no HTTP response for {sni}{path}: {proc.stderr.decode('latin1')[-300:]}"
        )
    head, _, body = out[idx:].partition(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    m = re.match(r"HTTP/1\.1 (\d+)", lines[0])
    assert m, lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return int(m.group(1)), headers, body


class Service:
    def __init__(self, binary: str, config: Path, tmp: Path):
        self.binary = binary
        self.config = config
        self.out = open(tmp / "service.out", "w")
        self.err = open(tmp / "service.err", "w")
        self.proc = subprocess.Popen(
            [binary, "--config", str(config)], stdout=self.out, stderr=self.err
        )

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.out.close()
        self.err.close()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=str(ROOT / "target" / "debug" / "pq-lab"))
    ap.add_argument("--config", default=str(ROOT / "lab" / ".dev" / "config.toml"))
    args = ap.parse_args()
    binary = args.binary
    config = Path(args.config)
    port, roots, state, ca_dir, mldsa65_leaf = parse_config(config)
    tmp = Path(tempfile.mkdtemp(prefix="pq-lab-hygiene-"))
    failures: list[str] = []

    def check(name: str, fn) -> None:
        try:
            fn()
            print(f"ok   {name}")
        except Exception as e:  # noqa: BLE001
            failures.append(f"{name}: {e}")
            print(f"FAIL {name}: {e}")

    # --- Config validation: unknown key, missing cert, public metrics refused
    def config_cases() -> None:
        base = config.read_text(encoding="utf-8")
        cases = {
            "unknown-key": base + "\nunknown_key = 1\n",
            "missing-cert": re.sub(
                r'public_cert = "[^"]+"', 'public_cert = "/nonexistent/fullchain.pem"', base
            ),
            "public-metrics": re.sub(
                r'metrics_listen = "[^"]+"', 'metrics_listen = "0.0.0.0:9101"', base
            ),
        }
        for name, text in cases.items():
            p = tmp / f"{name}.toml"
            p.write_text(text, encoding="utf-8")
            proc = subprocess.run(
                [binary, "--config", str(p)], capture_output=True, text=True, timeout=5
            )
            assert proc.returncode != 0, f"{name} should refuse to start"
            assert "pq-lab listening" not in proc.stderr, f"{name} started"

    check("configuration refusal (unknown key, missing cert, public metrics)", config_cases)

    svc = Service(binary, config, tmp)
    try:
        wait_port(port)
        pub = roots / "public.pem"

        def headers_and_errors() -> None:
            st, h, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/hello.json")
            assert st == 200, st
            for k, v in {
                "x-content-type-options": "nosniff",
                "referrer-policy": "no-referrer",
                "cache-control": "no-store",
                "access-control-allow-origin": "*",
            }.items():
                assert h.get(k) == v, (k, h.get(k))
            assert "strict-transport-security" not in h
            assert "x-request-id" in h and len(h["x-request-id"]) >= 16
            assert "ratelimit-limit" in h and h["ratelimit-limit"] == "360"
            assert json.loads(body)["endpoint"] == "hello"
            # base HSTS without includeSubDomains
            st, h, base_body = openssl_request(port, "lab.postquantumindex.org", pub, "/", groups="X25519MLKEM768")
            assert st == 200 and h.get("content-type", "").startswith("text/html")
            assert h.get("strict-transport-security") == "max-age=31536000"
            assert "includeSubDomains" not in h["strict-transport-security"]
            csp = h.get("content-security-policy", "")
            assert "default-src 'self'" in csp and "script-src 'self'" in csp
            base_text = base_body.decode("utf-8", "replace")
            assert "/assets/landing.js" in base_text
            assert "/assets/mark.svg" in base_text
            assert "/assets/hammer-control.svg" in base_text
            assert 'class="brand"' in base_text
            assert 'class="site-footer"' in base_text
            assert "Hammer Control" in base_text
            assert "https://hammercontrol.com/?utm_source=pq-index" in base_text
            assert "handshake-result" in base_text
            assert 'class="copy-btn"' in base_text
            assert 'class="language-shell"' in base_text
            assert 'aria-label="Copy curl command"' in base_text
            for anchor in re.findall(r"<a\b[^>]*>.*?</a>", base_text, re.S):
                tag = re.match(r"<a\b[^>]*>", anchor).group(0)
                href = re.search(r'href="([^"]+)"', tag)
                if href and href.group(1).startswith(("http://", "https://")) and "lab.postquantumindex.org" not in href.group(1):
                    assert 'target="_blank"' in tag and 'rel="noopener"' in tag, tag
                    assert '<span aria-hidden="true">↗</span>' in anchor, anchor
            st, h, svg = openssl_request(port, "lab.postquantumindex.org", pub, "/assets/mark.svg")
            assert st == 200 and svg.startswith(b"<svg") and "image/svg+xml" in h.get("content-type", "")
            st, h, svg = openssl_request(port, "lab.postquantumindex.org", pub, "/assets/hammer-control.svg")
            assert st == 200 and svg.startswith(b"<svg") and "image/svg+xml" in h.get("content-type", "")
            st, h, css_body = openssl_request(port, "lab.postquantumindex.org", pub, "/assets/landing.css")
            assert st == 200 and "text/css" in h.get("content-type", "")
            css_text = css_body.decode("utf-8")
            assert "@media (max-width: 720px)" in css_text
            assert ".sponsor-card" in css_text and ".footer-grid" in css_text
            assert ".copy-btn" in css_text and ".tok-cmd" in css_text
            st, h, js_body = openssl_request(port, "lab.postquantumindex.org", pub, "/assets/landing.js")
            assert st == 200 and "javascript" in h.get("content-type", "")
            js_text = js_body.decode("utf-8")
            assert "function highlightShell" in js_text
            assert "function copyCommand" in js_text
            assert "navigator.clipboard" in js_text
            # readyz never leaks filesystem paths
            st, _, rbody = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/readyz")
            assert st == 200
            rtext = rbody.decode("utf-8")
            assert "counters store is writable" in rtext
            for bad in ("/var/lib", "/etc/pq-lab", "/Users/", "/home/", "macos"):
                assert bad not in rtext, f"readyz leaks {bad}: {rtext}"
            # landing page and llms.txt contain the check guide, roots and limits
            st, h, body = openssl_request(port, "lab.postquantumindex.org", pub, "/", groups="X25519MLKEM768")
            html = body.decode("utf-8")
            assert "Trust the test roots" in html
            assert "10.5281/zenodo.25835401" in html
            assert "Port 80 is closed by design" in html
            assert "not_triggered" in html or "K3" in html
            assert "360 connections" in html and "Retry-After" in html
            assert "p384-only.lab.postquantumindex.org" in html
            assert "C6" in html and "Interim path" in html
            assert "Without the hybrid your client would fall back to" in js_text
            assert "Classical signature schemes your client accepts:" in js_text
            assert "NIST timelines" in html and "nist-catalog-version" in html
            assert "Test CA key types" in html
            assert "EC P-384 (secp384r1)" in html
            st, _, body = openssl_request(port, "lab.postquantumindex.org", pub, "/llms.txt", groups="X25519MLKEM768")
            assert st == 200
            llms = body.decode("utf-8")
            for hn in ("hello.lab.postquantumindex.org", "mldsa87.lab.postquantumindex.org", "mixed.lab.postquantumindex.org"):
                assert hn in llms
            assert "own handshake" in llms and "360 connections" in llms
            assert "C6" in llms and "p384-only" in llms
            assert "check_notes.C4" in llms
            assert "fallback_exercised" in llms
            # direct root PEM download
            st, h, body = openssl_request(port, "lab.postquantumindex.org", pub, "/roots/mldsa65.pem", groups="X25519MLKEM768")
            assert st == 200 and body.startswith(b"-----BEGIN CERTIFICATE-----")
            assert "application/x-pem-file" in h.get("content-type", "")
            # HEAD allowed, no body; POST 405; unknown path 404 JSON
            st, h, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/hello.json", "HEAD")
            assert st == 200 and body == b"" and int(h["content-length"]) > 0
            st, _, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/hello.json", "POST")
            assert st == 405 and json.loads(body)["code"] == "method_not_allowed"
            st, _, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/nope")
            assert st == 404 and json.loads(body)["code"] == "not_found"
            # public listener must not serve metrics; loopback listener must
            st, _, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/metrics")
            assert st == 404
            raw = subprocess.run(
                ["curl", "-sS", "--max-time", "3", "http://127.0.0.1:9101/metrics"],
                capture_output=True, text=True,
            )
            assert raw.returncode == 0 and "pq_lab_handshakes_total" in raw.stdout
            # docs page: own files only
            st, h, body = openssl_request(port, "lab.postquantumindex.org", pub, "/docs")
            assert st == 200 and b"/assets/redoc.standalone.js" in body
            html = body.decode("utf-8")
            for attr in re.findall(r'src="([^"]+)"', html):
                assert attr.startswith("/") or attr.startswith("#"), f"external docs asset {attr}"
            for attr in re.findall(r'href="([^"]+)"', html):
                if attr.startswith("http"):
                    assert attr.startswith((
                        "https://postquantumindex.org/",
                        "https://github.com/fakiolinho/",
                        "https://helloworldpc.com/",
                        "https://hammercontrol.com/",
                    )), f"unexpected external docs link {attr}"
                else:
                    assert attr.startswith(("/", "#")), f"unexpected docs link {attr}"
            assert "default-src 'self'" in h.get("content-security-policy", "")
            assert "/assets/mark.svg" in html and "Sponsor: Hammer Control" in html
            assert 'class="docs-footer"' in html
            for anchor in re.findall(r"<a\b[^>]*>.*?</a>", html, re.S):
                tag = re.match(r"<a\b[^>]*>", anchor).group(0)
                href = re.search(r'href="([^"]+)"', tag)
                if href and href.group(1).startswith(("http://", "https://")) and "lab.postquantumindex.org" not in href.group(1):
                    assert 'target="_blank"' in tag and 'rel="noopener"' in tag, tag
                    assert '<span aria-hidden="true">↗</span>' in anchor, anchor

        check("headers, errors, HEAD, CSP, metrics isolation", headers_and_errors)

        def k2_client_shapes() -> None:
            # PQ-only offer: completes on pq-only (K2 pass), pq_only_offer true.
            st, _, body = openssl_request(
                port, "pq-only.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519MLKEM768",
            )
            assert st == 200, st
            d = json.loads(body)
            assert d["checks"].get("K2") == "pass", d["checks"]
            assert d["pq_only_offer"] is True, d["pq_only_offer"]
            # Mixed offer: also completes on pq-only (K2 pass), pq_only_offer false.
            st, _, body = openssl_request(
                port, "pq-only.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519MLKEM768:X25519",
            )
            assert st == 200, st
            d = json.loads(body)
            assert d["checks"].get("K2") == "pass", d["checks"]
            assert d["pq_only_offer"] is False, d["pq_only_offer"]
            # Public hello also reports the offer shape.
            st, _, body = openssl_request(
                port, "hello.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519MLKEM768",
            )
            assert json.loads(body)["pq_only_offer"] is True
            st, _, body = openssl_request(
                port, "hello.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519MLKEM768:X25519",
            )
            assert json.loads(body)["pq_only_offer"] is False
            # Classical tier object: negotiated group, server signature, fallback, offers.
            st, _, body = openssl_request(
                port, "classical.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519:secp256r1:secp384r1",
            )
            d = json.loads(body)
            assert d["classical"]["negotiated_group"]["identifier"] == "X25519", d["classical"]
            assert d["classical"]["negotiated_group"]["status"] == "not_in_nist_catalog"
            assert d["classical"]["server_signature"]["identifier"] == "ecdsa_secp384r1_sha384"
            assert d["classical"]["server_signature"]["status"] == "acceptable"
            assert d["classical"]["client_fallback"]["identifier"] == "X25519"
            assert d["checks"].get("C4") == "fail", d["checks"]
            assert "C6" not in d["checks"], d["checks"]
            assert "fallback_exercised" not in d["classical"], d["classical"]
            note = d["check_notes"].get("C4", "")
            assert "client supported_groups order: X25519, secp256r1, secp384r1" in note, note
            assert "group chosen: X25519" in note, note
            assert d["classical"]["nist_catalog"]["dataset_version"] == "0.1.0"
            assert len(d["classical"]["nist_catalog"]["sha256"]) == 64
            assert d["classical"]["as_of"]
            offers = d["classical"]["client_signature_offers"]
            assert any(o["identifier"] == "ecdsa_secp384r1_sha384" and o["status"] == "acceptable" for o in offers)
            assert any(o["identifier"] == "ecdsa_secp256r1_sha256" and o["status"] == "deprecated" and o.get("note") for o in offers)
            # Classical control honors client order: P-384 first passes C4.
            st, _, body = openssl_request(
                port, "classical.lab.postquantumindex.org", pub, "/hello.json",
                groups="secp384r1:X25519:secp256r1",
            )
            d = json.loads(body)
            assert d["classical"]["negotiated_group"]["identifier"] == "secp384r1", d["classical"]
            assert d["checks"].get("C4") == "pass", d["checks"]
            assert "group chosen: secp384r1" in d["check_notes"].get("C4", ""), d["check_notes"]
            # p384-only host completes with hybrid groups and reports C6 pass,
            # not C4, with fallback_exercised false.
            st, _, body = openssl_request(
                port, "p384-only.lab.postquantumindex.org", pub, "/hello.json",
                groups="X25519MLKEM768",
            )
            assert st == 200, st
            d = json.loads(body)
            assert d["checks"].get("C6") == "pass", d["checks"]
            assert "C4" not in d["checks"], d["checks"]
            assert d["classical"]["negotiated_group"]["identifier"] == "X25519MLKEM768"
            assert d["classical"]["fallback_exercised"] is False, d["classical"]
            assert "C4" not in d["check_notes"], d["check_notes"]
            # p384-only with only secp384r1 exercises the classical fallback.
            st, _, body = openssl_request(
                port, "p384-only.lab.postquantumindex.org", pub, "/hello.json",
                groups="secp384r1",
            )
            assert st == 200, st
            d = json.loads(body)
            assert d["checks"].get("C6") == "pass", d["checks"]
            assert "C4" not in d["checks"], d["checks"]
            assert d["classical"]["negotiated_group"]["identifier"] == "secp384r1"
            assert d["classical"]["fallback_exercised"] is True, d["classical"]
            # Other hosts do not report C4 or C6 and omit fallback_exercised.
            for sni, groups in (
                ("hello.lab.postquantumindex.org", "X25519MLKEM768"),
                ("pq-only.lab.postquantumindex.org", "X25519MLKEM768"),
            ):
                st, _, body = openssl_request(port, sni, pub, "/hello.json", groups=groups)
                assert st == 200, (sni, st)
                other = json.loads(body)
                assert "C4" not in other["checks"] and "C6" not in other["checks"], other["checks"]
                assert "fallback_exercised" not in other["classical"], other["classical"]
            # A classical-only offer is rejected by pq-only with handshake_failure.
            req = b"GET /hello.json HTTP/1.1\r\nHost: pq-only.lab.postquantumindex.org\r\nConnection: close\r\n\r\n"
            proc = subprocess.run(
                [
                    OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}",
                    "-servername", "pq-only.lab.postquantumindex.org",
                    "-CAfile", str(pub), "-groups", "X25519", "-tls1_3",
                ],
                input=req, capture_output=True, timeout=15,
            )
            text = (proc.stdout + proc.stderr).decode("latin1", "replace")
            assert "handshake failure" in text or "alert" in text, text[-400:]

        check("K2 client shapes: PQ-only and mixed offers report pq_only_offer and K2", k2_client_shapes)

        def readyz_503() -> None:
            full = mldsa65_leaf / "fullchain.pem"
            key = mldsa65_leaf / "privkey.pem"
            full_bak, key_bak = full.read_bytes(), key.read_bytes()
            try:
                # sign a 3-day leaf with the dev intermediate (same key type)
                short_key = tmp / "short.key"
                short_csr = tmp / "short.csr"
                short_pem = tmp / "short.pem"
                short_ext = tmp / "short.ext"
                subprocess.run([OPENSSL, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(short_key)], check=True, capture_output=True)
                subprocess.run([
                    OPENSSL, "req", "-new", "-key", str(short_key), "-out", str(short_csr),
                    "-subj", "/O=HelloWorld PC TEST/OU=ML-DSA-65/CN=TEST mldsa65.lab.postquantumindex.org",
                ], check=True, capture_output=True)
                short_ext.write_text(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:mldsa65.lab.postquantumindex.org\n"
                )
                int_dir = ca_dir / "intermediates"
                subprocess.run([
                    OPENSSL, "x509", "-req", "-in", str(short_csr),
                    "-CA", str(int_dir / "mldsa65-int.pem"),
                    "-CAkey", str(int_dir / "mldsa65-int.key"), "-CAcreateserial",
                    "-CAserial", str(tmp / "ca.srl"),
                    "-out", str(short_pem), "-days", "3", "-extfile", str(short_ext),
                ], check=True, capture_output=True)
                short_full = short_pem.read_bytes() + (int_dir / "mldsa65-int.pem").read_bytes()
                full.write_bytes(short_full)
                key.write_bytes(short_key.read_bytes())
                svc.proc.send_signal(signal.SIGHUP)
                deadline = time.time() + 8
                st = 200
                while time.time() < deadline:
                    st, _, body = openssl_request(port, "lab.postquantumindex.org", pub, "/readyz")
                    if st == 503:
                        break
                    time.sleep(0.3)
                assert st == 503, f"expected 503, got {st}"
                data = json.loads(body)
                assert data["ready"] is False
                certs = [c for c in data["checks"] if c["name"] == "certificates"][0]
                assert certs["ok"] is False and "mldsa65" in certs["detail"]
                # restore and expect reload back to 200
                full.write_bytes(full_bak)
                key.write_bytes(key_bak)
                svc.proc.send_signal(signal.SIGHUP)
                deadline = time.time() + 8
                while time.time() < deadline:
                    st, _, body = openssl_request(port, "lab.postquantumindex.org", pub, "/readyz")
                    if st == 200:
                        break
                    time.sleep(0.3)
                assert st == 200, f"expected 200 after restore, got {st}"
            finally:
                full.write_bytes(full_bak)
                key.write_bytes(key_bak)

        check("readyz 503 for a 3-day leaf, 200 after restore", readyz_503)

        def readyz_public_leaf_key() -> None:
            cfg_text = config.read_text(encoding="utf-8")
            import re as _re
            pub_cert = Path(_re.search(r'public_cert\s*=\s*"([^"]+)"', cfg_text).group(1))
            pub_key = Path(_re.search(r'public_key\s*=\s*"([^"]+)"', cfg_text).group(1))
            cert_bak, key_bak = pub_cert.read_bytes(), pub_key.read_bytes()
            try:
                short_key = tmp / "pub-p256.key"
                short_csr = tmp / "pub-p256.csr"
                short_pem = tmp / "pub-p256.pem"
                short_ext = tmp / "pub-p256.ext"
                subprocess.run([OPENSSL, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(short_key)], check=True, capture_output=True)
                subprocess.run([
                    OPENSSL, "req", "-new", "-key", str(short_key), "-out", str(short_csr),
                    "-subj", "/O=HelloWorld PC TEST/OU=EC P-256/CN=TEST lab.postquantumindex.org",
                ], check=True, capture_output=True)
                short_ext.write_text(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                    "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:lab.postquantumindex.org,DNS:*.lab.postquantumindex.org\n"
                )
                int_dir = ca_dir / "intermediates"
                subprocess.run([
                    OPENSSL, "x509", "-req", "-in", str(short_csr),
                    "-CA", str(int_dir / "public-int.pem"),
                    "-CAkey", str(int_dir / "public-int.key"), "-CAcreateserial",
                    "-CAserial", str(tmp / "pub-ca.srl"),
                    "-out", str(short_pem), "-days", "30", "-extfile", str(short_ext),
                ], check=True, capture_output=True)
                pub_cert.write_bytes(short_pem.read_bytes() + (int_dir / "public-int.pem").read_bytes())
                pub_key.write_bytes(short_key.read_bytes())
                svc.proc.send_signal(signal.SIGHUP)
                deadline = time.time() + 8
                st = 200
                while time.time() < deadline:
                    st, _, body = openssl_request(port, "lab.postquantumindex.org", pub, "/readyz")
                    if st == 503:
                        break
                    time.sleep(0.3)
                assert st == 503, f"expected 503 for P-256 public leaf, got {st}"
                data = json.loads(body)
                check_row = [c for c in data["checks"] if c["name"] == "public_leaf_key"][0]
                assert check_row["ok"] is False and "384" in check_row["detail"], check_row
                pub_cert.write_bytes(cert_bak)
                pub_key.write_bytes(key_bak)
                svc.proc.send_signal(signal.SIGHUP)
                deadline = time.time() + 8
                while time.time() < deadline:
                    st, _, body = openssl_request(port, "lab.postquantumindex.org", pub, "/readyz")
                    if st == 200:
                        break
                    time.sleep(0.3)
                assert st == 200, f"expected 200 after restore, got {st}"
            finally:
                pub_cert.write_bytes(cert_bak)
                pub_key.write_bytes(key_bak)

        check("readyz public_leaf_key fails for a P-256 public leaf and recovers", readyz_public_leaf_key)

        def timeouts() -> None:
            # Handshake timeout: a TCP connection that sends nothing closes in <= 2 s.
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            t0 = time.time()
            s.settimeout(5)
            try:
                data = s.recv(16)
            except (ConnectionResetError, socket.timeout):
                data = b""
            elapsed = time.time() - t0
            s.close()
            assert elapsed <= 3.0, f"handshake timeout took {elapsed:.2f}s"
            assert data == b""
            # Total connection timeout: complete a TLS handshake, send no HTTP
            # request, and the server closes the connection within 5 s.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(cafile=str(pub))
            raw = socket.create_connection(("127.0.0.1", port), timeout=5)
            t0 = time.time()
            with ctx.wrap_socket(raw, server_hostname="hello.lab.postquantumindex.org") as tls:
                tls.settimeout(6)
                try:
                    tls.recv(16)
                except (ConnectionResetError, socket.timeout, ssl.SSLError):
                    pass
            elapsed = time.time() - t0
            assert elapsed <= 5.6, f"idle connection lasted {elapsed:.2f}s"

        check("2 s handshake timeout and 5 s connection cap", timeouts)

        def alpn_and_http11() -> None:
            req = b"GET /healthz HTTP/1.1\r\nHost: hello.lab.postquantumindex.org\r\nConnection: close\r\n\r\n"
            cmd = [
                OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}",
                "-servername", "hello.lab.postquantumindex.org", "-CAfile", str(pub),
                "-groups", "X25519MLKEM768", "-tls1_3", "-alpn", "h2,http/1.1",
            ]
            proc = subprocess.run(cmd, input=req, capture_output=True, timeout=15)
            text = (proc.stdout + proc.stderr).decode("latin1", "replace")
            assert "ALPN protocol: http/1.1" in text, text[-800:]
            assert "New, TLSv1.3" in text
            cmd[cmd.index("h2,http/1.1")] = "h2"
            proc = subprocess.run(cmd, input=req, capture_output=True, timeout=15)
            text = (proc.stdout + proc.stderr).decode("latin1", "replace")
            assert "ALPN protocol: h2" not in text, "server must not select h2"
            assert "New, TLSv1.3" in text

        check("ALPN selects http/1.1 explicitly and never h2", alpn_and_http11)

        def privacy_1000() -> None:
            # 1,000 test connections from the same loopback address. They are
            # counted by the in-memory rate limiter (no address on disk).
            for _ in range(1000):
                s = socket.create_connection(("127.0.0.1", port), timeout=2)
                s.close()
            time.sleep(0.5)
            # Stop gracefully so counters flush to their one file.
        check("1000 test connections", privacy_1000)

    finally:
        svc.stop()

    # After shutdown, no runtime file may contain the visitor address.
    def no_visitor_address() -> None:
        log = (tmp / "service.out").read_text(encoding="utf-8", errors="replace")
        assert "127.0.0" not in log, "structured log contains a visitor address"
        assert "signature_algorithms" not in log, "structured log contains hello contents"
        for p in state.rglob("*"):
            if p.is_file():
                text = p.read_text(encoding="utf-8", errors="replace")
                if p.name == "roots.json":
                    continue
                assert "127.0.0" not in text, f"{p} contains a visitor address"
        counters = json.loads((state / "counters.json").read_text(encoding="utf-8"))
        assert "endpoints" in counters and "offered_hybrid" in counters
        assert counters["offered_hybrid"] >= 1
        # structured log lines have the documented fields only
        lines = [l for l in log.splitlines() if l.strip()]
        assert lines, "no structured log lines"
        for line in lines[:20]:
            obj = json.loads(line)
            assert set(obj) == {"time", "endpoint", "status", "duration_ms", "handshake"}, obj

    check("privacy: no visitor address or hello contents on disk/in logs", no_visitor_address)

    # Loopback and /healthz are exempt from the rate limit. External-IP bucket
    # behaviour (IPv4 /32, IPv6 /64, 360/min, 429 Retry-After, hard cap) is
    # covered by Rust unit tests in lab/src/state.rs.
    tmp2 = Path(tempfile.mkdtemp(prefix="pq-lab-rate-"))
    svc2 = Service(binary, config, tmp2)
    try:
        wait_port(port)
        pub = roots / "public.pem"
        for _ in range(400):
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            s.close()
        time.sleep(0.3)

        def rate_exempt() -> None:
            st, h, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/hello.json")
            assert st == 200, f"loopback should be exempt, got {st}"
            assert h.get("ratelimit-limit") == "360"
            assert h.get("ratelimit-remaining") == "360", h
            st, _, body = openssl_request(port, "hello.lab.postquantumindex.org", pub, "/healthz")
            assert st == 200 and body == b"ok"

        check("rate limit: loopback and /healthz are exempt; limit 360/min headers", rate_exempt)
    finally:
        svc2.stop()

    if failures:
        print(f"hygiene test FAILED ({len(failures)} failures)", file=sys.stderr)
        return 1
    print("hygiene test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
