"""Download one study's raw recordings, check them and unpack them.

    python -m analysis.measurements.fetch --study quicgo-reset

writes <runs>/downloads/quicgo-reset/. An interrupted download continues where it stopped.
The address, size and checksum come from data/recordings.json.
"""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

RECORDINGS = Path(__file__).resolve().parents[2] / "data" / "recordings.json"
CHUNK = 1 << 20
TIMEOUT_S = 60


def gigabytes(size):
    return "%.1f GB" % (size / 1e9)


def entry_for(study, recordings=RECORDINGS):
    entries = json.loads(Path(recordings).read_text())
    if not study:
        raise ValueError("Which study? For example: make download STUDY=picoquic-c4\nStudies: " + ", ".join(entries))
    if study not in entries:
        raise ValueError("Unknown study %r. Choose from: %s" % (study, ", ".join(entries)))
    entry = entries[study]
    if entry["url"] is None:
        raise ValueError("The raw recordings of %s are not published yet, so there is nothing to download.\n"
                         "The published measurements are in data/. `make reproduce` needs nothing else." % study)
    if not entry["url"].startswith(("https://", "file://")) or not entry["bytes"] or not entry["sha256"]:
        raise ValueError("data/recordings.json has no safe address, size or checksum for %s" % study)
    return entry


def download(url, size, partial, log=print):
    """Fetch into `partial`, continuing after the bytes that are already there."""
    have = partial.stat().st_size if partial.is_file() else 0
    if have > size:
        partial.unlink()
        have = 0
    if have == size:
        return
    request = urllib.request.Request(url, headers={"Range": "bytes=%d-" % have} if have else {})
    with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
        if response.headers.get_content_type() == "text/html":  # Google Drive does this when a file is too busy
            raise ValueError("The server sent a web page instead of the archive. Run the same command again later.\n"
                             "Or open this address in a browser, save the archive as %s\n"
                             "and run the same command again:\n%s" % (partial, url))
        if have and getattr(response, "status", None) != 206:
            log("The server cannot continue a download. Starting again.")
            have = 0
        elif have:
            log("Continuing after %s" % gigabytes(have))
        step = max(size // 20, 1)
        with open(partial, "ab" if have else "wb") as out:
            while chunk := response.read(CHUNK):
                if (have + len(chunk)) // step > have // step:
                    log("%3d%% of %s" % (100 * (have + len(chunk)) // size, gigabytes(size)))
                have += len(chunk)
                if have > size:
                    raise ValueError("The server sent more than the expected %d bytes" % size)
                out.write(chunk)
    if have < size:
        raise ValueError("The download stopped early. Run the same command again to continue.")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def safe_path(folder, name):
    """Where an archive entry goes, or an error if it would leave `folder`."""
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or "\0" in name:
        raise ValueError("Refusing to unpack %r: it points outside the folder" % name)
    return folder.joinpath(*path.parts)


def unpack(archive, folder):
    """Unpack a .tar.zst. Only plain files and folders are accepted, so no link can lead elsewhere."""
    if shutil.which("zstd") is None:
        raise ValueError("zstd is missing. Install it with: sudo apt install zstd")
    process = subprocess.Popen(["zstd", "-dc", "--", str(archive)], stdout=subprocess.PIPE)
    try:
        with tarfile.open(fileobj=process.stdout, mode="r|") as tar:
            for member in tar:
                target = safe_path(folder, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as source, open(target, "xb") as out:
                        shutil.copyfileobj(source, out, CHUNK)
                else:
                    raise ValueError("Refusing to unpack %r: it is a link or a special file" % member.name)
        process.stdout.close()
        if process.wait():
            raise ValueError("zstd could not read the archive")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def fetch(study, runs, recordings=RECORDINGS, log=print):
    """Return the folder with one study's unpacked recordings."""
    entry = entry_for(study, recordings)
    folder = Path(runs) / "downloads" / study
    done = folder.with_name(folder.name + ".sha256")
    if folder.is_dir() and done.is_file() and done.read_text().strip() == entry["sha256"]:
        log("%s is already there, and its checksum was verified" % folder)
        return folder
    if folder.exists():
        raise ValueError("%s exists but did not come from this archive. Move it away first." % folder)
    folder.parent.mkdir(parents=True, exist_ok=True)
    partial = folder.with_name(folder.name + ".tar.zst.part")
    have = partial.stat().st_size if partial.is_file() else 0
    needed = entry["bytes"] - have + (entry.get("unpacked_bytes") or 0)
    free = shutil.disk_usage(folder.parent).free
    if free < needed:
        raise ValueError("%s needs %s of free disk space here, and there is %s. Use RUNS= to pick another disk."
                         % (study, gigabytes(needed), gigabytes(free)))
    log("Downloading %s (%s)" % (study, gigabytes(entry["bytes"])))
    download(entry["url"], entry["bytes"], partial, log)
    log("Checking SHA-256")
    if sha256(partial) != entry["sha256"]:
        partial.unlink()
        raise ValueError("The archive does not match its checksum and was deleted. Run the command again.")
    log("Unpacking to %s" % folder)
    unpacking = folder.with_name(folder.name + ".unpacking")
    shutil.rmtree(unpacking, ignore_errors=True)  # left over from an interrupted run
    unpacking.mkdir()
    unpack(partial, unpacking)
    unpacking.rename(folder)
    done.write_text(entry["sha256"] + "\n")
    partial.unlink()  # verified and unpacked, so the archive would only double the space
    log("Done. Next: make extract STUDY=%s" % study)
    return folder


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m analysis.measurements.fetch", description=__doc__.splitlines()[0])
    parser.add_argument("--study", required=True, help="a study name, such as quicgo-reset")
    parser.add_argument("--runs", default="runs", help="folder for downloads and results. Default: runs")
    args = parser.parse_args(argv)
    try:
        fetch(args.study, Path(args.runs).expanduser())
    except (ValueError, OSError, tarfile.TarError, urllib.error.URLError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
