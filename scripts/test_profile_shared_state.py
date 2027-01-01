#!/usr/bin/env python3
"""Shared-state isolation test for two fast-pass workers.

Two worker labs run the same client row concurrently for 20 rounds with two
different certificate fixtures (ML-DSA-44 and ML-DSA-87).  Each worker has its
own persistent client container, TLS fixture upload, proxy container, network
and server cache.  Every attempt must see only its own fixture's server cert.
"""
from __future__ import annotations

import base64
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import index_lib as lib  # noqa: E402
import measure_profile_checks as mpc  # noqa: E402
import profile_1_1_overlay as overlay  # noqa: E402


def pem_der_hex(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    body = "".join(
        line.strip() for line in text.splitlines() if line and not line.startswith("-----")
    )
    return base64.b64decode(body).hex()


def log_hex_bytes(text: str) -> str:
    parts: list[str] = []
    for line in text.splitlines():
        if line.startswith("    "):
            parts.append("".join(re.findall(r"[0-9a-fA-F]{2}", line)).lower())
    return "".join(parts)


class SharedStateFixtureTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("docker"), "docker is required for shared-state fixture test")
    def test_two_workers_same_row_different_certificate_fixtures_20_rounds(self) -> None:
        row_key = "node/22/client/default/alpine"
        product, case = lib.find_case(lib.load_products(), row_key)
        image = mpc.ensure_image(str(case["platform"]))
        client_command = str(case["client_command"])
        fixtures = [
            ROOT / "index" / "harness" / "tls" / "mldsa44",
            ROOT / "index" / "harness" / "tls" / "mldsa87",
        ]
        leaf_hex = [pem_der_hex(path / "leaf.crt") for path in fixtures]
        self.assertNotEqual(leaf_hex[0], leaf_hex[1])

        tmp_dirs = [Path(tempfile.mkdtemp(prefix=f"pq-shared-state-{idx}-")) for idx in range(2)]
        for tmp_dir in tmp_dirs:
            self.addCleanup(shutil.rmtree, tmp_dir, True)
        results: dict[int, list[tuple[int, int, dict]]] = {0: [], 1: []}
        errors: list[tuple[int, str]] = []
        barrier = threading.Barrier(2)
        rounds = 20

        def worker(idx: int) -> None:
            mpc.CLIENT_PERSISTENT.set(True)
            mpc.CLIENT_PHASE.set_limits({"start": 5.0, "connect": 5.0, "handshake": 15.0})
            mpc.CLIENT_EXTRA_MOUNTS.set([])
            mpc.CLIENT_COMMAND_OVERRIDES.set({})
            lab = mpc.DockerLab(
                tmp_dirs[idx],
                worker_id=f"shared-{os.getpid()}-{idx}",
            )
            try:
                lab.current_cell = row_key
                for round_idx in range(rounds):
                    barrier.wait(timeout=60)
                    fixture_idx = (round_idx + idx) % 2
                    cert_dir = fixtures[fixture_idx]
                    lab.out_dir = tmp_dirs[idx] / f"round-{round_idx}"
                    outcome = mpc.run_handshake(
                        lab,
                        check_id="K2",
                        peer="openssl",
                        client_image=image,
                        client_command=client_command,
                        cert_dir=cert_dir,
                        ca=cert_dir / "ca.crt",
                        mode="pqonly",
                        groups="X25519MLKEM768",
                        repeats=2,
                        expected_group="X25519MLKEM768",
                        timeout=60,
                    )
                    results[idx].append((round_idx, fixture_idx, outcome))
            except Exception as exc:  # noqa: BLE001
                errors.append((idx, repr(exc)))
                try:
                    barrier.abort()
                except Exception:
                    pass
            finally:
                lab.close()

        threads = [threading.Thread(target=worker, args=(idx,), name=f"fixture-worker-{idx}") for idx in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=600)
        self.assertFalse(any(thread.is_alive() for thread in threads), "worker test thread hung")
        self.assertEqual(errors, [])
        for idx in (0, 1):
            self.assertEqual(len(results[idx]), rounds, f"worker {idx} did not complete {rounds} rounds")
            for round_idx, fixture_idx, outcome in results[idx]:
                self.assertEqual(outcome.get("result"), "pass", (idx, round_idx, outcome.get("reason")))
                own_hex = leaf_hex[fixture_idx]
                other_hex = leaf_hex[1 - fixture_idx]
                self.assertEqual(outcome.get("peer"), "openssl")
                self.assertEqual(len(outcome.get("runs") or []), 2)
                for run_item in (outcome.get("runs") or []):
                    attempt_id = str(run_item.get("attempt_id") or "")
                    self.assertTrue(attempt_id.startswith("a-"))
                    self.assertEqual(run_item.get("outcome"), "pass", (idx, round_idx, run_item.get("reason")))
                    probe = run_item.get("probe_output") or {}
                    client_stdout = (ROOT / str(probe.get("stdout") or "")).read_text(encoding="utf-8", errors="replace")
                    client_stderr = (ROOT / str(probe.get("stderr") or "")).read_text(encoding="utf-8", errors="replace")
                    server_log = (ROOT / str(probe.get("server_log") or "")).read_text(encoding="utf-8", errors="replace")
                    self.assertIn("kex=reference", client_stdout)
                    self.assertIn(attempt_id, client_stdout + client_stderr)
                    self.assertIn(attempt_id, server_log)
                    self.assertIn("proxy_accept", server_log)
                    raw = overlay._raw_server_log(server_log, attempt_id)
                    self.assertIsNotNone(raw)
                    cert_bytes = log_hex_bytes(str(raw))
                    self.assertIn(own_hex, cert_bytes, f"worker {idx} round {round_idx} attempt {attempt_id} missing its fixture cert")
                    self.assertNotIn(other_hex, cert_bytes, f"worker {idx} round {round_idx} attempt {attempt_id} saw the other fixture cert")


if __name__ == "__main__":
    unittest.main()
