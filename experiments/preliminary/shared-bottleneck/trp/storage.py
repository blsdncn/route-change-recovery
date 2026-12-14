"""Strict JSON and durable no-overwrite publication on a local POSIX filesystem."""

import hashlib
import json
import os
from pathlib import Path
import tempfile

from .validation import ValidationError


def _unique_object(pairs):
    data = {}
    for key, value in pairs:
        if key in data:
            raise ValidationError("duplicate JSON key {!r}".format(key))
        data[key] = value
    return data


def _bad_constant(value):
    raise ValidationError("{} is not valid JSON".format(value))


def decode(raw, source):
    try:
        return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_bad_constant)
    except (ValueError, RecursionError) as exc:
        raise ValidationError("{}: {}".format(source, exc)) from exc


def read_json(path):
    path = Path(path)
    return decode(path.read_bytes().decode("utf-8", errors="strict"), path)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def json_sha256(value):
    return hashlib.sha256(encode(value).encode("ascii")).hexdigest()


def file_sha256(path):
    checksum = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def sync_directory(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish_json(path, value):
    """Publish a complete JSON file once. Existing names (even symlinks) collide."""
    path = Path(path)
    raw = encode(value) + "\n"
    fd, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic same-directory publication without overwriting immutable evidence.
        os.link(temporary, str(path))
    finally:
        os.unlink(temporary)
    sync_directory(path.parent)


def replace_json(path, value):
    """Atomically write or replace a live status JSON file; never use for immutable attempt evidence."""
    path = Path(path)
    raw = encode(value) + "\n"
    fd, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(path))
    except BaseException:
        if os.path.lexists(temporary):
            os.unlink(temporary)
        raise
    sync_directory(path.parent)
