"""Offline tests for environment/images.lock.json, frozen TCP sources, and provenance."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import unittest

from environment import verify

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_DIR = REPO_ROOT / "environment"


class ImageLockTests(unittest.TestCase):
    def test_lock_loads_and_covers_all_required_images(self) -> None:
        lock = verify.load_lock(ENV_DIR / "images.lock.json")
        self.assertEqual(set(lock.keys()), set(verify.REQUIRED_IMAGES))

        pull_keys = {"containernet", "quic-go", "neqo", "picoquic", "ngtcp2"}
        build_keys = {"tcp", "quic-go-patched", "picoquic-updated"}
        for key in pull_keys:
            self.assertIn("pull", lock[key])
            self.assertNotIn("build", lock[key])
            self.assertRegex(lock[key]["pull"], verify.DIGEST_REF_RE)
        for key in build_keys:
            self.assertIn("build", lock[key])
            self.assertIn("verify", lock[key])
            self.assertTrue((ENV_DIR / lock[key]["build"] / "Dockerfile").is_file())

    def test_frozen_tcp_sources_match_reference_manifest(self) -> None:
        lock = verify.load_lock(ENV_DIR / "images.lock.json")
        manifest_path = ENV_DIR / lock["tcp"]["verify"]["manifest"]
        manifest_bytes = manifest_path.read_bytes()
        self.assertEqual(
            hashlib.sha256(manifest_bytes).hexdigest(),
            lock["tcp"]["verify"]["manifest_sha256"],
        )
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        self.assertEqual(len(manifest["packages"]), 128)

        tcp_root = REPO_ROOT / "experiments" / "endpoints" / "tcp"
        app_map = {
            "opt/trp/trp/__init__.py": tcp_root / "trp/__init__.py",
            "opt/trp/trp/pageload.py": tcp_root / "trp/pageload.py",
            "opt/trp/trp/schema.py": tcp_root / "trp/schema.py",
            "opt/trp/trp/storage.py": tcp_root / "trp/storage.py",
            "opt/trp/trp/sweep.py": tcp_root / "trp/sweep.py",
            "opt/trp/trp/validation.py": tcp_root / "trp/validation.py",
            "opt/trp/tests/__init__.py": tcp_root / "tests/__init__.py",
            "opt/trp/tests/adapter_conformance.py": tcp_root / "tests/adapter_conformance.py",
            "opt/trp/tests/loopback_quiche.py": tcp_root / "tests/loopback_quiche.py",
            "opt/trp/tests/loopback_tcp.py": tcp_root / "tests/loopback_tcp.py",
            "opt/trp/clients/tcp-adapter/trp-tcp-adapter": tcp_root / "clients/tcp-adapter/trp-tcp-adapter",
            "opt/trp/clients/tcp-adapter/plan.py": tcp_root / "clients/tcp-adapter/plan.py",
            "opt/trp/clients/tcp-adapter/wire.py": tcp_root / "clients/tcp-adapter/wire.py",
            "etc/trp/tcp-nginx.conf": tcp_root / "clients/tcp-adapter/nginx.conf",
        }
        self.assertEqual(len(app_map), 14)
        for image_path, src_path in app_map.items():
            self.assertTrue(src_path.is_file(), f"missing {src_path}")
            actual_sha = hashlib.sha256(src_path.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, manifest[image_path], f"hash mismatch for {image_path}")

    def test_dockerfiles_match_lock_pins(self) -> None:
        lock = verify.load_lock(ENV_DIR / "images.lock.json")

        tcp_df = (ENV_DIR / "docker/tcp/Dockerfile").read_text(encoding="utf-8")
        self.assertIn(lock["tcp"]["ubuntu_base"], tcp_df)
        self.assertIn(lock["tcp"]["ubuntu_snapshot"], tcp_df)

        go_df = (ENV_DIR / "docker/quic-go/Dockerfile").read_text(encoding="utf-8")
        self.assertIn(lock["quic-go"]["pull"], go_df)
        self.assertTrue((ENV_DIR / lock["quic-go-patched"]["source"]["patch"]).is_file())

        pico_df = (ENV_DIR / "docker/picoquic/Dockerfile").read_text(encoding="utf-8")
        self.assertIn(lock["picoquic"]["pull"], pico_df)
        self.assertIn(lock["picoquic-updated"]["source"]["builder_base"], pico_df)
        self.assertIn(lock["picoquic-updated"]["source"]["ubuntu_snapshot"], pico_df)
        self.assertIn(lock["picoquic-updated"]["source"]["commit"], pico_df)
        self.assertIn(lock["picoquic-updated"]["source"]["picotls_commit"], pico_df)

    def test_original_locks_match_expected_hashes(self) -> None:
        lock = verify.load_lock(ENV_DIR / "images.lock.json")
        orig_dir = ENV_DIR / "study-host/original-locks"
        self.assertTrue((orig_dir / "README.md").is_file())

        e1 = json.loads((orig_dir / "images.e1.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(e1["server_sha256"], lock["quic-go-patched"]["verify"]["files"]["/quic-go/server"])
        self.assertEqual(e1["base"], lock["quic-go"]["pull"])

        e4 = json.loads((orig_dir / "images.e4.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(e4["server_sha256"], lock["picoquic-updated"]["verify"]["files"]["/picoquic/picoquicdemo"])
        self.assertEqual(e4["base"], lock["picoquic"]["pull"])

        base_lock = json.loads((orig_dir / "images.lock.json").read_text(encoding="utf-8"))
        self.assertEqual(base_lock["containernet"], lock["containernet"]["pull"])

    def test_validate_lock_rejects_invalid_structures(self) -> None:
        valid = verify.load_lock(ENV_DIR / "images.lock.json")

        missing_key = copy.deepcopy(valid)
        del missing_key["neqo"]
        with self.assertRaises(verify.VerificationError):
            verify.validate_lock(missing_key, base_dir=ENV_DIR)

        unpinned_pull = copy.deepcopy(valid)
        unpinned_pull["neqo"]["pull"] = "ghcr.io/mozilla/neqo-qns:latest"
        with self.assertRaises(verify.VerificationError):
            verify.validate_lock(unpinned_pull, base_dir=ENV_DIR)

        both_pull_build = copy.deepcopy(valid)
        both_pull_build["neqo"]["build"] = "docker/tcp"
        with self.assertRaises(verify.VerificationError):
            verify.validate_lock(both_pull_build, base_dir=ENV_DIR)

        bad_hash = copy.deepcopy(valid)
        bad_hash["quic-go-patched"]["verify"]["files"]["/quic-go/server"] = "not-a-sha256"
        with self.assertRaises(verify.VerificationError):
            verify.validate_lock(bad_hash, base_dir=ENV_DIR)

        bad_base = copy.deepcopy(valid)
        bad_base["quic-go-patched"]["base"] = "nonexistent"
        with self.assertRaises(verify.VerificationError):
            verify.validate_lock(bad_base, base_dir=ENV_DIR)


if __name__ == "__main__":
    unittest.main()
