"""Stage and verify the committed source for a pre-registered VM run."""

import hashlib
import io
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile


class PreregistrationError(RuntimeError):
    """A pre-registered dev campaign failed a provenance check."""


def _git_tree(path):
    # Git tree entries are sorted as if directory names ended in '/'.
    entries = []
    for child in path.iterdir():
        name = os.fsencode(child.name)
        info = child.lstat()
        if stat.S_ISDIR(info.st_mode):
            mode, digest, key = b"40000", _git_tree(child), name + b"/"
        elif stat.S_ISREG(info.st_mode):
            mode = b"100755" if info.st_mode & stat.S_IXUSR else b"100644"
            blob = hashlib.sha1(b"blob %d\0" % info.st_size)
            with child.open("rb") as stream:
                for chunk in iter(lambda: stream.read(65536), b""):
                    blob.update(chunk)
            digest, key = blob.digest(), name
        else:
            raise PreregistrationError("unsupported source entry: {}".format(child))
        entries.append((key, mode + b" " + name + b"\0" + digest))
    data = b"".join(entry for _, entry in sorted(entries))
    return hashlib.sha1(b"tree %d\0" % len(data) + data).digest()


def verify_tree(path, expected):
    if not re.fullmatch(r"[0-9a-f]{40}", expected or ""):
        raise PreregistrationError("missing or invalid --source-tree; launch via ops/vm/dev_run.sh")
    try:
        actual = _git_tree(Path(path)).hex()
    except OSError as error:
        raise PreregistrationError("cannot read source tree: {}".format(error)) from error
    if actual != expected:
        raise PreregistrationError("source tree mismatch: expected {}, got {}".format(expected, actual))


def stage_source(repo, dest):
    def git(*args, check=True):
        return subprocess.run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE,
                              check=check, timeout=30)

    if git("status", "--porcelain", "--untracked-files=all").stdout:
        raise PreregistrationError("source tree is dirty: {}".format(repo))
    commit = git("rev-parse", "HEAD").stdout.decode("ascii").strip()
    ref = "origin/final-project"
    if git("merge-base", "--is-ancestor", commit, ref, check=False).returncode:
        raise PreregistrationError("commit {} is not an ancestor of {}".format(commit, ref))
    tree = git("rev-parse", commit + "^{tree}").stdout.decode("ascii").strip()
    if any(Path(dest).iterdir()):
        raise PreregistrationError("staging directory is not empty: {}".format(dest))
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", commit).stdout)) as archive:
        members = archive.getmembers()
        if any(not (m.isdir() or m.isfile()) for m in members):
            raise PreregistrationError("source archive contains an unsupported entry")
        archive.extractall(str(dest), members=members)
    # Check the archive against the original tree, including any export attributes.
    verify_tree(dest, tree)
    return commit, tree


if __name__ == "__main__":
    try:
        print(*stage_source(*sys.argv[1:]))
    except (PreregistrationError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
        sys.exit("refusing preregistered_dev campaign: {}".format(error))
