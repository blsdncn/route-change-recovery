"""Verify pulled and built Docker images against environment/images.lock.json.

Standard library only so setup and doctor work before any Python virtual
environment is created.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Mapping, Sequence

ENV_DIR = Path(__file__).resolve().parent
REPO_ROOT = ENV_DIR.parent
DEFAULT_LOCK_PATH = ENV_DIR / "images.lock.json"
DEFAULT_LOCAL_PATH = ENV_DIR / "images.local.json"

REQUIRED_IMAGES = (
    "tcp",
    "quic-go",
    "quic-go-patched",
    "neqo",
    "picoquic",
    "picoquic-updated",
    "ngtcp2",
    "containernet",
)

DIGEST_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DPKG_ENTRY_RE = re.compile(r"^Package: (\S+).*?\nVersion: (\S+)", re.S | re.M)

TCP_SCAN_PREFIXES = (
    "opt/trp/",
    "etc/trp/",
    "usr/bin/python3.",
    "usr/lib/python3/dist-packages/h2/",
    "usr/sbin/nginx",
    "usr/lib/x86_64-linux-gnu/libssl.so",
    "usr/lib/x86_64-linux-gnu/libcrypto.so",
    "usr/bin/openssl",
)


class VerificationError(RuntimeError):
    """Raised when an image lock or Docker image fails verification."""


class LocalImagesError(VerificationError):
    """Raised when images.local.json is missing, invalid, or out of sync."""


class DockerClient:
    """Thin wrapper around the docker CLI for inspect, save, and file copy."""

    def __init__(self, command: Sequence[str] = ("docker",)) -> None:
        self.command = tuple(command)

    def _run(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
        try:
            proc = subprocess.run(
                [*self.command, *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise VerificationError(
                f"Docker command not found ({self.command[0]}). Run ./setup.sh to install Docker."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise VerificationError(f"Docker command timed out: {' '.join(args)}") from exc
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", errors="replace").strip() or proc.stdout.decode(
                "utf-8", errors="replace"
            ).strip()
            raise VerificationError(f"docker {' '.join(args)} failed: {detail}")
        return proc

    def inspect_image(self, ref: str) -> dict[str, Any]:
        proc = self._run("image", "inspect", ref, timeout=30)
        try:
            rows = json.loads(proc.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VerificationError(f"Invalid docker inspect output for {ref}: {exc}") from exc
        if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
            raise VerificationError(f"Unexpected docker inspect result for {ref}")
        return rows[0]

    def image_id(self, ref: str) -> str:
        info = self.inspect_image(ref)
        image_id = str(info.get("Id") or "").strip()
        if not IMAGE_ID_RE.fullmatch(image_id):
            raise VerificationError(f"Unexpected Docker image ID for {ref}: {image_id!r}")
        return image_id

    def extract_file(self, ref: str, path: str) -> bytes:
        create_proc = self._run("create", "--network", "none", "--entrypoint", path, ref, "--help", timeout=30)
        container_id = create_proc.stdout.decode("utf-8").strip()
        if not container_id:
            raise VerificationError(f"docker create returned an empty container ID for {ref}")
        try:
            cp_proc = self._run("cp", f"{container_id}:{path}", "-", timeout=120)
        finally:
            try:
                self._run("rm", "-f", container_id, timeout=30)
            except VerificationError:
                pass
        return _extract_single_file_from_tar(cp_proc.stdout, path)

    def scan_image(self, ref: str, scanner: Callable[[io.BufferedIOBase], dict[str, Any]]) -> dict[str, Any]:
        try:
            proc = subprocess.Popen(
                [*self.command, "image", "save", ref],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise VerificationError(
                f"Docker command not found ({self.command[0]}). Run ./setup.sh to install Docker."
            ) from exc
        assert proc.stdout is not None and proc.stderr is not None
        try:
            result = scanner(proc.stdout)
        finally:
            proc.stdout.close()
        stderr = proc.stderr.read().decode("utf-8", errors="replace").strip()
        proc.stderr.close()
        returncode = proc.wait(timeout=120)
        if returncode != 0:
            raise VerificationError(f"docker image save {ref} failed: {stderr}")
        return result


def _extract_single_file_from_tar(tar_bytes: bytes, expected_path: str) -> bytes:
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as archive:
            for member in archive:
                if member.isfile():
                    extracted = archive.extractfile(member)
                    if extracted is not None:
                        return extracted.read()
    except tarfile.TarError as exc:
        raise VerificationError(f"Could not read copied file {expected_path}: {exc}") from exc
    raise VerificationError(f"File {expected_path} was not found in container archive")


def validate_lock(lock: Mapping[str, Any], base_dir: Path = ENV_DIR) -> dict[str, Any]:
    """Validate the structure of images.lock.json and return a plain dict."""
    if not isinstance(lock, Mapping):
        raise VerificationError("images.lock.json must be a JSON object")
    missing_keys = [name for name in REQUIRED_IMAGES if name not in lock]
    if missing_keys:
        raise VerificationError(f"images.lock.json is missing required entries: {', '.join(missing_keys)}")

    validated: dict[str, Any] = {}
    for name, spec in lock.items():
        if not isinstance(spec, Mapping):
            raise VerificationError(f"Lock entry {name!r} must be an object")
        has_pull = "pull" in spec
        has_build = "build" in spec
        if has_pull == has_build:
            raise VerificationError(f"Lock entry {name!r} must define exactly one of 'pull' or 'build'")
        if has_pull:
            ref = spec["pull"]
            if not isinstance(ref, str) or not DIGEST_REF_RE.fullmatch(ref):
                raise VerificationError(f"Pull entry {name!r} must be pinned by sha256 digest: {ref!r}")
        else:
            build_rel = spec["build"]
            if not isinstance(build_rel, str) or not build_rel:
                raise VerificationError(f"Build entry {name!r} has invalid 'build' path: {build_rel!r}")
            dockerfile = base_dir / build_rel / "Dockerfile"
            if not dockerfile.is_file():
                raise VerificationError(f"Build entry {name!r} is missing Dockerfile at {dockerfile}")
            tag = spec.get("tag")
            if not isinstance(tag, str) or not tag:
                raise VerificationError(f"Build entry {name!r} must define a local 'tag'")
            base_key = spec.get("base")
            if base_key is not None:
                if base_key not in lock or "pull" not in lock[base_key]:
                    raise VerificationError(
                        f"Build entry {name!r} references unknown or non-pull base {base_key!r}"
                    )
            verify = spec.get("verify")
            if not isinstance(verify, Mapping):
                raise VerificationError(f"Build entry {name!r} must define a 'verify' object")
            _validate_verify_spec(name, verify, lock, base_dir)
        validated[name] = dict(spec)
    return validated


def _validate_verify_spec(
    name: str, verify: Mapping[str, Any], lock: Mapping[str, Any], base_dir: Path
) -> None:
    kind = verify.get("kind")
    if kind == "manifest":
        manifest_rel = verify.get("manifest")
        manifest_sha = verify.get("manifest_sha256")
        if not isinstance(manifest_rel, str) or not (base_dir / manifest_rel).is_file():
            raise VerificationError(f"Build entry {name!r} is missing verification manifest {manifest_rel!r}")
        if manifest_sha is not None and (
            not isinstance(manifest_sha, str) or not SHA256_HEX_RE.fullmatch(manifest_sha)
        ):
            raise VerificationError(f"Build entry {name!r} has invalid manifest_sha256")
    elif kind == "binary_overlay":
        base_key = verify.get("base")
        if not isinstance(base_key, str) or base_key not in lock or "pull" not in lock[base_key]:
            raise VerificationError(f"Build entry {name!r} verify.base must reference a pull entry")
        extra_layers = verify.get("extra_layers")
        if not isinstance(extra_layers, int) or extra_layers < 1:
            raise VerificationError(f"Build entry {name!r} verify.extra_layers must be a positive integer")
        files = verify.get("files")
        if not isinstance(files, Mapping) or not files:
            raise VerificationError(f"Build entry {name!r} verify.files must map at least one file path to sha256")
        for path, digest in files.items():
            if not isinstance(path, str) or not path.startswith("/"):
                raise VerificationError(f"Build entry {name!r} has invalid verified file path {path!r}")
            if not isinstance(digest, str) or not SHA256_HEX_RE.fullmatch(digest):
                raise VerificationError(f"Build entry {name!r} has invalid sha256 for {path!r}: {digest!r}")
    else:
        raise VerificationError(f"Build entry {name!r} has unsupported verify.kind {kind!r}")


def load_lock(lock_path: Path = DEFAULT_LOCK_PATH) -> dict[str, Any]:
    path = Path(lock_path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise VerificationError(f"Could not read image lock {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise VerificationError(f"Invalid JSON in image lock {path}: {exc}") from exc
    return validate_lock(raw, base_dir=path.parent)


def scan_tcp_image_stream(stream: io.BufferedIOBase) -> dict[str, Any]:
    """Scan a `docker image save` tar stream for TCP application, package, and runtime files."""
    manifest: dict[str, Any] | None = None
    layers: dict[str, dict[str, Any]] = {}

    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for blob in archive:
            if not blob.isfile():
                continue
            extracted = archive.extractfile(blob)
            if extracted is None:
                continue
            blob_name = blob.name.removeprefix("./")
            if blob_name == "manifest.json":
                manifest_rows = json.load(extracted)
                if not isinstance(manifest_rows, list) or not manifest_rows:
                    raise VerificationError("Saved Docker image has an empty manifest.json")
                manifest = manifest_rows[0]
                continue
            if blob.size < 512:
                continue
            layer_data = _scan_layer_tar(extracted)
            if layer_data is not None:
                layers[blob_name] = layer_data

    if manifest is None or not isinstance(manifest.get("Layers"), list):
        raise VerificationError("Saved Docker image is missing manifest.json Layers")

    merged: dict[str, Any] = {}
    for layer_name in manifest["Layers"]:
        normalized = str(layer_name).removeprefix("./")
        merged.update(layers.get(normalized, {}))
    if "packages" not in merged:
        raise VerificationError("Saved TCP image did not contain var/lib/dpkg/status")
    return merged


def _scan_layer_tar(layer_stream: Any) -> dict[str, Any] | None:
    entries: dict[str, Any] = {}
    try:
        with tarfile.open(fileobj=layer_stream, mode="r|*") as layer:
            for item in layer:
                if not item.isfile():
                    continue
                name = item.name.removeprefix("./")
                if name != "var/lib/dpkg/status" and not name.startswith(TCP_SCAN_PREFIXES):
                    continue
                handle = layer.extractfile(item)
                if handle is None:
                    continue
                data = handle.read()
                if name == "var/lib/dpkg/status":
                    entries["packages"] = parse_dpkg_status(data.decode("utf-8", errors="replace"))
                else:
                    entries[name] = hashlib.sha256(data).hexdigest()
    except tarfile.ReadError:
        return None
    return entries


def parse_dpkg_status(text: str) -> dict[str, str]:
    packages: dict[str, str] = {}
    for stanza in text.split("\n\n"):
        match = DPKG_ENTRY_RE.search(stanza)
        if match:
            packages[match.group(1)] = match.group(2)
    return packages


def compare_tcp_manifest(
    expected: Mapping[str, Any], actual: Mapping[str, Any]
) -> dict[str, dict[str, int]]:
    """Compare scanned TCP image contents against the pinned study manifest."""
    expected_copy = dict(expected)
    actual_copy = dict(actual)
    expected_pkgs = expected_copy.pop("packages", None)
    actual_pkgs = actual_copy.pop("packages", None)
    if not isinstance(expected_pkgs, Mapping) or not isinstance(actual_pkgs, Mapping):
        raise VerificationError("TCP manifest comparison requires 'packages' in both reference and image")

    app_keys = {k for k in expected_copy.keys() | actual_copy.keys() if k.startswith(("opt/", "etc/"))}
    runtime_keys = (expected_copy.keys() | actual_copy.keys()) - app_keys
    pkg_keys = set(expected_pkgs.keys()) | set(actual_pkgs.keys())

    groups = (
        ("application_files", "Application and configuration files", app_keys, expected_copy, actual_copy),
        ("package_versions", "Package versions", pkg_keys, expected_pkgs, actual_pkgs),
        ("runtime_files", "Selected runtime files", runtime_keys, expected_copy, actual_copy),
    )

    summary: dict[str, dict[str, int]] = {}
    failures: list[str] = []
    for key, label, keys, exp_map, act_map in groups:
        diffs = [item for item in sorted(keys) if exp_map.get(item) != act_map.get(item)]
        summary[key] = {"matched": len(keys) - len(diffs), "total": len(keys)}
        if diffs:
            preview = "; ".join(f"{item}: expected {exp_map.get(item)}, got {act_map.get(item)}" for item in diffs[:5])
            extra = f" (and {len(diffs) - 5} more)" if len(diffs) > 5 else ""
            failures.append(f"{label} matched {len(keys) - len(diffs)}/{len(keys)}: {preview}{extra}")

    if failures:
        raise VerificationError("TCP image content mismatch:\n  " + "\n  ".join(failures))
    return summary


def _check_platform(name: str, info: Mapping[str, Any], expected_platform: str | None) -> None:
    if not expected_platform:
        return
    exp_os, _, exp_arch = expected_platform.partition("/")
    actual_os = info.get("Os")
    actual_arch = info.get("Architecture")
    if actual_os and actual_os != exp_os:
        raise VerificationError(f"Image {name} has OS {actual_os!r}, expected {exp_os!r}")
    if actual_arch and actual_arch != exp_arch:
        raise VerificationError(f"Image {name} has architecture {actual_arch!r}, expected {exp_arch!r}")


def verify_pulled_image(name: str, spec: Mapping[str, Any], docker: DockerClient) -> dict[str, str]:
    ref = spec["pull"]
    expected_digest = ref.split("@", 1)[1]
    info = docker.inspect_image(ref)
    image_id = str(info.get("Id") or "").strip()
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise VerificationError(f"Pulled image {name} ({ref}) has invalid ID: {image_id!r}")
    _check_platform(name, info, spec.get("platform"))

    repo_digests = info.get("RepoDigests") or []
    digest_matches = image_id == expected_digest or any(
        isinstance(item, str) and item.endswith("@" + expected_digest) for item in repo_digests
    )
    if not digest_matches:
        raise VerificationError(
            f"Local image {name} does not match pinned digest {expected_digest} "
            f"(Id={image_id}, RepoDigests={repo_digests})"
        )
    return {"id": image_id, "ref": ref}


def verify_binary_overlay(
    name: str, spec: Mapping[str, Any], lock: Mapping[str, Any], docker: DockerClient
) -> dict[str, Any]:
    verify = spec["verify"]
    base_ref = lock[verify["base"]]["pull"]
    tag = spec["tag"]

    base_info = docker.inspect_image(base_ref)
    image_info = docker.inspect_image(tag)
    image_id = str(image_info.get("Id") or "").strip()
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise VerificationError(f"Built image {name} ({tag}) has invalid ID: {image_id!r}")
    _check_platform(name, image_info, spec.get("platform"))

    base_layers = (base_info.get("RootFS") or {}).get("Layers")
    image_layers = (image_info.get("RootFS") or {}).get("Layers")
    if not isinstance(base_layers, list) or not isinstance(image_layers, list) or not base_layers:
        raise VerificationError(f"Could not inspect RootFS layers for {name} ({tag}) or base {base_ref}")

    extra_layers = int(verify["extra_layers"])
    expected_count = len(base_layers) + extra_layers
    if len(image_layers) != expected_count or image_layers[: len(base_layers)] != base_layers:
        raise VerificationError(
            f"Image {name} ({tag}) layer stack does not match base {base_ref} plus {extra_layers} layer(s): "
            f"base has {len(base_layers)}, built image has {len(image_layers)}"
        )

    for path, expected_sha in verify["files"].items():
        content = docker.extract_file(image_id, path)
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != expected_sha:
            raise VerificationError(
                f"Binary hash mismatch in {name} ({tag}) for {path}: "
                f"expected {expected_sha}, got {actual_sha}"
            )
    return {"id": image_id, "ref": tag}


def verify_manifest_image(
    name: str, spec: Mapping[str, Any], base_dir: Path, docker: DockerClient
) -> dict[str, Any]:
    verify = spec["verify"]
    tag = spec["tag"]
    info = docker.inspect_image(tag)
    image_id = str(info.get("Id") or "").strip()
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise VerificationError(f"Built image {name} ({tag}) has invalid ID: {image_id!r}")
    _check_platform(name, info, spec.get("platform"))

    manifest_path = base_dir / verify["manifest"]
    manifest_bytes = manifest_path.read_bytes()
    expected_manifest_sha = verify.get("manifest_sha256")
    if expected_manifest_sha:
        actual_manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        if actual_manifest_sha != expected_manifest_sha:
            raise VerificationError(
                f"Reference manifest {manifest_path} changed: "
                f"expected sha256 {expected_manifest_sha}, got {actual_manifest_sha}"
            )
    expected_manifest = json.loads(manifest_bytes.decode("utf-8"))
    actual_manifest = docker.scan_image(image_id, scan_tcp_image_stream)
    compare_tcp_manifest(expected_manifest, actual_manifest)
    return {"id": image_id, "ref": tag}


def verify_image(
    name: str,
    lock: Mapping[str, Any],
    docker: DockerClient | None = None,
    base_dir: Path = ENV_DIR,
) -> dict[str, str]:
    """Verify one lock entry against the local Docker daemon."""
    if name not in lock:
        raise VerificationError(f"Unknown image key {name!r}; expected one of {', '.join(sorted(lock))}")
    client = docker or DockerClient()
    spec = lock[name]
    if "pull" in spec:
        return verify_pulled_image(name, spec, client)
    kind = spec["verify"]["kind"]
    if kind == "binary_overlay":
        return verify_binary_overlay(name, spec, lock, client)
    if kind == "manifest":
        return verify_manifest_image(name, spec, base_dir, client)
    raise VerificationError(f"Unsupported verification kind {kind!r} for {name}")


def _write_json_atomic(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def verify_all(
    lock_path: Path = DEFAULT_LOCK_PATH,
    output_path: Path | None = DEFAULT_LOCAL_PATH,
    docker: DockerClient | None = None,
) -> dict[str, dict[str, str]]:
    """Verify every image in images.lock.json and write environment/images.local.json."""
    lock = load_lock(lock_path)
    client = docker or DockerClient()
    base_dir = Path(lock_path).parent
    results: dict[str, dict[str, str]] = {}
    for name in lock:
        results[name] = verify_image(name, lock, docker=client, base_dir=base_dir)
    if output_path is not None:
        _write_json_atomic(Path(output_path), results)
    return results


def local_images(
    local_path: Path = DEFAULT_LOCAL_PATH,
    lock_path: Path = DEFAULT_LOCK_PATH,
    docker: DockerClient | None = None,
    recheck: bool = True,
) -> dict[str, dict[str, str]]:
    """Return verified local image IDs from images.local.json.

    Rechecks that every recorded ID still exists in the local Docker daemon.
    Raises LocalImagesError with the recovery command if anything is missing.
    """
    fix_hint = "Run ./setup.sh (or python3 -m environment.verify) to prepare and verify images."
    lock = load_lock(lock_path)
    path = Path(local_path)
    if not path.is_file():
        raise LocalImagesError(f"Missing {path}. {fix_hint}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise LocalImagesError(f"Could not read {path}: {exc}. {fix_hint}") from exc
    if not isinstance(data, dict):
        raise LocalImagesError(f"Invalid format in {path}: expected a JSON object. {fix_hint}")

    missing = [name for name in lock if name not in data]
    if missing:
        raise LocalImagesError(f"{path} is missing images: {', '.join(missing)}. {fix_hint}")

    mapping: dict[str, dict[str, str]] = {}
    for name in lock:
        entry = data[name]
        if not isinstance(entry, dict) or not IMAGE_ID_RE.fullmatch(str(entry.get("id") or "")):
            raise LocalImagesError(f"{path} has an invalid image ID for {name!r}. {fix_hint}")
        record = {"id": str(entry["id"])}
        if isinstance(entry.get("ref"), str) and entry["ref"]:
            record["ref"] = entry["ref"]
        mapping[name] = record

    if recheck:
        client = docker or DockerClient()
        stale: list[str] = []
        for name, record in mapping.items():
            try:
                actual_id = client.image_id(record["id"])
            except VerificationError as exc:
                if "not found" in str(exc).lower() or "no such" in str(exc).lower():
                    stale.append(name)
                    continue
                raise LocalImagesError(
                    f"Could not verify local image {name} ({record['id']}): {exc}. {fix_hint}"
                ) from exc
            if actual_id != record["id"]:
                stale.append(name)
        if stale:
            raise LocalImagesError(
                f"Recorded local image IDs no longer exist in Docker for: {', '.join(stale)}. {fix_hint}"
            )
    return mapping


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify pulled and built Docker images against images.lock.json.")
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK_PATH, help="Path to images.lock.json")
    parser.add_argument("--output", type=Path, default=DEFAULT_LOCAL_PATH, help="Path to write images.local.json")
    parser.add_argument("--only", help="Verify only one image key without rewriting images.local.json")
    parser.add_argument(
        "--check-local",
        action="store_true",
        help="Check that environment/images.local.json exists and every recorded ID is present in Docker",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress success messages")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        if args.check_local:
            mapping = local_images(local_path=args.output, lock_path=args.lock, recheck=True)
            if not args.quiet:
                print(f"Verified {len(mapping)} local images in {args.output}")
            return 0
        if args.only:
            lock = load_lock(args.lock)
            result = verify_image(args.only, lock, base_dir=args.lock.parent)
            if not args.quiet:
                print(f"{args.only}: OK ({result['id']})")
            return 0
        results = verify_all(lock_path=args.lock, output_path=args.output)
        if not args.quiet:
            for name, entry in results.items():
                print(f"{name}: OK ({entry['id']})")
            print(f"Wrote {args.output}")
        return 0
    except VerificationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
