"""Offline unit tests for environment/verify.py using fake Docker responses."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from environment import verify

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_DIR = REPO_ROOT / "environment"


def _make_tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_docker_save_stream(layer_files: list[tuple[str, dict[str, bytes]]]) -> io.BytesIO:
    outer: dict[str, bytes] = {}
    layer_names: list[str] = []
    for layer_name, contents in layer_files:
        layer_names.append(layer_name)
        outer[layer_name] = _make_tar_bytes(contents)
    outer["manifest.json"] = json.dumps([{"Layers": layer_names}]).encode("utf-8")
    return io.BytesIO(_make_tar_bytes(outer))


class FakeDockerClient(verify.DockerClient):
    def __init__(
        self,
        inspected: dict[str, dict],
        files: dict[tuple[str, str], bytes] | None = None,
        scan_streams: dict[str, bytes] | None = None,
    ) -> None:
        super().__init__(command=("fake-docker",))
        self.inspected = inspected
        self.files = files or {}
        self.scan_streams = scan_streams or {}

    def inspect_image(self, ref: str) -> dict:
        if ref not in self.inspected:
            raise verify.VerificationError(f"Error: No such image: {ref}")
        return self.inspected[ref]

    def extract_file(self, ref: str, path: str) -> bytes:
        key = (ref, path)
        if key not in self.files:
            raise verify.VerificationError(f"missing fake file {key}")
        return self.files[key]

    def scan_image(self, ref: str, scanner):
        if ref not in self.scan_streams:
            raise verify.VerificationError(f"missing fake save stream for {ref}")
        return scanner(io.BytesIO(self.scan_streams[ref]))


class VerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lock = verify.load_lock(ENV_DIR / "images.lock.json")

    def test_verify_pulled_image_accepts_containerd_id_and_repo_digest(self) -> None:
        ref = self.lock["neqo"]["pull"]
        digest = ref.split("@", 1)[1]

        client_containerd = FakeDockerClient(
            {ref: {"Id": digest, "Os": "linux", "Architecture": "amd64", "RepoDigests": []}}
        )
        res = verify.verify_pulled_image("neqo", self.lock["neqo"], client_containerd)
        self.assertEqual(res["id"], digest)

        config_id = "sha256:" + ("a" * 64)
        client_overlay = FakeDockerClient(
            {ref: {"Id": config_id, "Os": "linux", "Architecture": "amd64", "RepoDigests": [ref]}}
        )
        res2 = verify.verify_pulled_image("neqo", self.lock["neqo"], client_overlay)
        self.assertEqual(res2["id"], config_id)

    def test_verify_pulled_image_rejects_wrong_digest_or_arch(self) -> None:
        ref = self.lock["neqo"]["pull"]
        wrong_id = "sha256:" + ("0" * 64)
        client_bad_digest = FakeDockerClient(
            {ref: {"Id": wrong_id, "Os": "linux", "Architecture": "amd64", "RepoDigests": []}}
        )
        with self.assertRaises(verify.VerificationError):
            verify.verify_pulled_image("neqo", self.lock["neqo"], client_bad_digest)

        digest = ref.split("@", 1)[1]
        client_arm = FakeDockerClient(
            {ref: {"Id": digest, "Os": "linux", "Architecture": "arm64", "RepoDigests": [ref]}}
        )
        with self.assertRaises(verify.VerificationError):
            verify.verify_pulled_image("neqo", self.lock["neqo"], client_arm)

    def test_verify_binary_overlay_checks_layers_and_exact_hash(self) -> None:
        base_ref = self.lock["quic-go"]["pull"]
        tag = self.lock["quic-go-patched"]["tag"]
        base_layers = [f"sha256:{i:064x}" for i in range(10)]
        img_id = "sha256:" + ("b" * 64)
        binary = b"fake-quic-go-server-binary"
        expected_hash = hashlib.sha256(binary).hexdigest()

        custom_lock = json.loads(json.dumps(self.lock))
        custom_lock["quic-go-patched"]["verify"]["files"]["/quic-go/server"] = expected_hash

        client = FakeDockerClient(
            inspected={
                base_ref: {"Id": base_ref.split("@", 1)[1], "Os": "linux", "Architecture": "amd64", "RootFS": {"Layers": base_layers}},
                tag: {"Id": img_id, "Os": "linux", "Architecture": "amd64", "RootFS": {"Layers": base_layers + ["sha256:" + ("f" * 64)]}},
            },
            files={(img_id, "/quic-go/server"): binary},
        )
        res = verify.verify_binary_overlay("quic-go-patched", custom_lock["quic-go-patched"], custom_lock, client)
        self.assertEqual(res["id"], img_id)

        # Wrong binary hash fails
        client_bad_bin = FakeDockerClient(
            inspected=client.inspected,
            files={(img_id, "/quic-go/server"): b"tampered-binary"},
        )
        with self.assertRaises(verify.VerificationError):
            verify.verify_binary_overlay("quic-go-patched", custom_lock["quic-go-patched"], custom_lock, client_bad_bin)

        # Extra layer count mismatch fails
        bad_layers = dict(client.inspected)
        bad_layers[tag] = {
            "Id": img_id,
            "Os": "linux",
            "Architecture": "amd64",
            "RootFS": {"Layers": base_layers + ["sha256:" + ("1" * 64), "sha256:" + ("2" * 64)]},
        }
        with self.assertRaises(verify.VerificationError):
            verify.verify_binary_overlay(
                "quic-go-patched",
                custom_lock["quic-go-patched"],
                custom_lock,
                FakeDockerClient(bad_layers, files=client.files),
            )

    def test_scan_tcp_image_stream_and_compare_manifest(self) -> None:
        dpkg_v1 = b"Package: nginx\nStatus: install ok installed\nVersion: 1.0-1\n\nPackage: openssl\nVersion: 3.0.1\n\n"
        dpkg_v2 = b"Package: nginx\nStatus: install ok installed\nVersion: 1.24.0-2ubuntu7.21\n\nPackage: openssl\nVersion: 3.0.13-0ubuntu3.16\n\n"
        stream = _make_docker_save_stream(
            [
                (
                    "layer1/layer.tar",
                    {
                        "var/lib/dpkg/status": dpkg_v1,
                        "usr/sbin/nginx": b"old-nginx",
                        "ignored/file.txt": b"ignore-me",
                    },
                ),
                (
                    "layer2/layer.tar",
                    {
                        "var/lib/dpkg/status": dpkg_v2,
                        "usr/sbin/nginx": b"new-nginx",
                        "opt/trp/trp/__init__.py": b"# trp\n",
                        "etc/trp/tcp-nginx.conf": b"worker_processes 1;\n",
                    },
                ),
            ]
        )
        scanned = verify.scan_tcp_image_stream(stream)
        self.assertEqual(scanned["packages"]["nginx"], "1.24.0-2ubuntu7.21")
        self.assertEqual(scanned["packages"]["openssl"], "3.0.13-0ubuntu3.16")
        self.assertEqual(scanned["usr/sbin/nginx"], hashlib.sha256(b"new-nginx").hexdigest())
        self.assertEqual(scanned["opt/trp/trp/__init__.py"], hashlib.sha256(b"# trp\n").hexdigest())
        self.assertNotIn("ignored/file.txt", scanned)

        summary = verify.compare_tcp_manifest(scanned, dict(scanned))
        self.assertEqual(summary["application_files"], {"matched": 2, "total": 2})
        self.assertEqual(summary["package_versions"], {"matched": 2, "total": 2})
        self.assertEqual(summary["runtime_files"], {"matched": 1, "total": 1})

        changed = json.loads(json.dumps(scanned))
        changed["packages"]["nginx"] = "1.24.0-2ubuntu7.22"
        with self.assertRaises(verify.VerificationError) as ctx:
            verify.compare_tcp_manifest(scanned, changed)
        self.assertIn("Package versions", str(ctx.exception))

    def test_verify_all_writes_local_json_and_local_images_rechecks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Create minimal valid lock and docker directory in temp dir
            for sub in ("docker/tcp", "docker/quic-go", "docker/picoquic"):
                (tmp_dir / sub).mkdir(parents=True, exist_ok=True)
                (tmp_dir / sub / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")

            tcp_save = _make_docker_save_stream(
                [
                    (
                        "layer1/layer.tar",
                        {
                            "var/lib/dpkg/status": b"Package: nginx\nVersion: 1.24\n\n",
                            "opt/trp/trp/__init__.py": b"ok",
                            "etc/trp/tcp-nginx.conf": b"cfg",
                            "usr/sbin/nginx": b"bin",
                        },
                    )
                ]
            ).getvalue()
            tcp_manifest = verify.scan_tcp_image_stream(io.BytesIO(tcp_save))
            manifest_path = tmp_dir / "docker/tcp/manifest.json"
            manifest_bytes = (json.dumps(tcp_manifest, sort_keys=True, indent=2) + "\n").encode("utf-8")
            manifest_path.write_bytes(manifest_bytes)

            go_bin = b"go-server"
            pico_bin = b"pico-server"
            lock_data = json.loads(json.dumps(self.lock))
            lock_data["tcp"]["verify"]["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
            lock_data["quic-go-patched"]["verify"]["files"]["/quic-go/server"] = hashlib.sha256(go_bin).hexdigest()
            lock_data["picoquic-updated"]["verify"]["files"]["/picoquic/picoquicdemo"] = hashlib.sha256(
                pico_bin
            ).hexdigest()

            lock_path = tmp_dir / "images.lock.json"
            local_path = tmp_dir / "images.local.json"
            lock_path.write_text(json.dumps(lock_data, indent=2), encoding="utf-8")

            inspected: dict[str, dict] = {}
            base_layers = [f"sha256:{i:064x}" for i in range(10)]
            for key in ("containernet", "quic-go", "neqo", "picoquic", "ngtcp2"):
                ref = lock_data[key]["pull"]
                digest = ref.split("@", 1)[1]
                entry = {
                    "Id": digest,
                    "Os": "linux",
                    "Architecture": "amd64",
                    "RepoDigests": [ref],
                    "RootFS": {"Layers": base_layers},
                }
                inspected[ref] = entry
                inspected[digest] = entry

            built_ids = {
                "tcp": "sha256:" + ("1" * 64),
                "quic-go-patched": "sha256:" + ("2" * 64),
                "picoquic-updated": "sha256:" + ("3" * 64),
            }
            for key, img_id in built_ids.items():
                tag = lock_data[key]["tag"]
                entry = {
                    "Id": img_id,
                    "Os": "linux",
                    "Architecture": "amd64",
                    "RootFS": {"Layers": base_layers + ["sha256:" + ("e" * 64)]},
                }
                inspected[tag] = entry
                inspected[img_id] = entry

            client = FakeDockerClient(
                inspected=inspected,
                files={
                    (built_ids["quic-go-patched"], "/quic-go/server"): go_bin,
                    (built_ids["picoquic-updated"], "/picoquic/picoquicdemo"): pico_bin,
                },
                scan_streams={built_ids["tcp"]: tcp_save},
            )

            written = verify.verify_all(lock_path=lock_path, output_path=local_path, docker=client)
            self.assertEqual(set(written.keys()), set(verify.REQUIRED_IMAGES))
            self.assertTrue(local_path.is_file())

            loaded = verify.local_images(local_path=local_path, lock_path=lock_path, docker=client, recheck=True)
            self.assertEqual(loaded["tcp"]["id"], built_ids["tcp"])

            # Delete one image ID from fake Docker and confirm local_images() fails with fix command
            del inspected[built_ids["tcp"]]
            with self.assertRaises(verify.LocalImagesError) as ctx:
                verify.local_images(local_path=local_path, lock_path=lock_path, docker=client, recheck=True)
            self.assertIn("./setup.sh", str(ctx.exception))
            self.assertIn("tcp", str(ctx.exception))

            # Missing images.local.json fails with fix command
            local_path.unlink()
            with self.assertRaises(verify.LocalImagesError) as ctx2:
                verify.local_images(local_path=local_path, lock_path=lock_path, docker=client, recheck=True)
            self.assertIn("./setup.sh", str(ctx2.exception))


if __name__ == "__main__":
    unittest.main()
