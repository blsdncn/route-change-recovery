"""The run folder: strict JSON, the record of each attempt, ownership, and the end-of-run report.

    runs/<study>-<UTC time>/
      config.yaml       the study, policy, senders and routes as they were run
      plan.json         every planned download, in order
      environment.json  commit, local changes, plan hash, kernel, CPU, Docker and image IDs
      warnings.json     one entry per kept download that has a warning
      report.md         what happened
      raw/<run_id>/attempt-<n>/   the recordings of every attempt, and its summary.json
      measurements/     written afterwards by analysis.measurements
"""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import subprocess
import tempfile

import yaml

REPO = Path(__file__).resolve().parents[2]


class StorageError(ValueError):
    """A record that is not strict JSON, or a run folder that cannot be used."""


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def json_sha256(value):
    return hashlib.sha256(encode(value).encode("ascii")).hexdigest()


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise StorageError("the same key appears twice")
    return data


def _constant(value):
    raise StorageError(f"{value} is not valid JSON")


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, RecursionError) as error:
        raise StorageError(f"{Path(path).name}: {error}") from error


def write_new(path, text):
    """Write a complete file once. Never replace an existing one."""
    path = Path(path)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def write_json(path, value):
    write_new(path, json.dumps(value, indent=1, sort_keys=True, allow_nan=False) + "\n")


def folder_bytes(folder):
    return sum(path.lstat().st_size for path in Path(folder).rglob("*") if path.is_file())


def new_run_folder(runs, study, now=None):
    """Create runs/<study>-<UTC time>."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    runs = Path(runs).absolute()
    if set(str(runs)) & set(":,\n"):
        raise StorageError(f"Docker cannot mount a folder with a colon or comma in its path: {runs}")
    runs.mkdir(parents=True, exist_ok=True)
    folder = runs.resolve() / f"{study}-{stamp}"
    folder.mkdir()
    (folder / "raw").mkdir()
    return folder


def _output(*argv):
    try:
        return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=30,
                              check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def environment(plan_sha256, images):
    """What ran where. Recorded, never required to have a particular value."""
    # sudo makes us another user than the owner of the checkout, which git refuses by default.
    git = ("git", "-c", f"safe.directory={REPO}", "-C", str(REPO))
    changes = _output(*git, "status", "--porcelain")
    try:
        cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                   if line.startswith("model name"))
    except (OSError, StopIteration):
        cpu = None
    return dict(
        commit=_output(*git, "rev-parse", "HEAD"),
        local_changes=None if changes is None else changes.splitlines(),
        local_diff_sha256=(hashlib.sha256((_output(*git, "diff", "HEAD") or "").encode()).hexdigest()
                           if changes else None),
        plan_sha256=plan_sha256, images=images, kernel=platform.release(), architecture=platform.machine(), cpu=cpu,
        cpu_count=os.cpu_count(), memory_bytes=os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"),
        virtualization=_output("systemd-detect-virt") or "none or unknown",
        docker_version=_output("docker", "version", "--format", "{{.Server.Version}}"),
        python=platform.python_version(),
        started_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


def start_run(folder, plan, policy, images, wanted):
    """Write everything that is known before the first download."""
    document = dict(plan.document(), policy=policy)
    write_json(folder / "plan.json", document)
    write_new(folder / "config.yaml", yaml.safe_dump(
        dict(study=plan.study, demonstration=plan.study == "demo", requested=wanted, policy=policy,
             senders=plan.senders, routes=plan.routes), sort_keys=False))
    write_json(folder / "environment.json", environment(json_sha256(document), images))


def attempt_summary(request, number, verdict, started_utc, paper_excludes):
    """summary.json of one attempt. The first block has the field names of our original recordings."""
    state = "invalid_infrastructure" if not verdict.accepted else (
        "completed_valid" if verdict.finished else "completed_with_outcomes")
    return dict(
        run_id=request["identity"]["run_id"], attempt_id=request["identity"]["attempt_id"], attempt=number,
        state=state, state_reason=verdict.reason, infrastructure_failure_class=verdict.failure,
        extensions={key: request[key] for key in ("tcp_deadline_ms",) if key in request},
        accepted=verdict.accepted, finished=verdict.finished, started_utc=started_utc,
        problems=[dict(failure=failure, reason=reason) for failure, reason in verdict.problems],
        warnings=[dict(kind=kind, message=message) for kind, message in verdict.warnings],
        paper_policy_excludes=paper_excludes)


def finish_run(folder, plan, policy, results, stopped=None):
    """Write warnings.json and report.md. Returns the report text."""
    warnings = [dict(run_id=result.download.run_id, kind=kind, message=message,
                     paper_policy_excludes=result.paper_excludes)
                for result in results if result.accepted for kind, message in result.warnings]
    write_json(folder / "warnings.json", warnings)
    text = report(folder.name, plan, policy, results, stopped)
    write_new(folder / "report.md", text)
    return text


def _section(title, lines):
    return [f"\n{title}:"] + [f"- {line}" for line in lines] if lines else []


def report(name, plan, policy, results, stopped=None):
    """The end-of-run report. `results` are execution.Result objects in run order."""
    accepted = [result for result in results if result.accepted]
    finished = [result for result in accepted if result.finished]
    stalled = [result for result in accepted if any(kind == "timing_stall" for kind, _ in result.warnings)]
    excluded = [result for result in accepted if result.paper_excludes]
    invalid = [result for result in results if not result.accepted]
    rejected = Counter(failure for result in results for failure in result.failures)
    lines = [f"# {name}", ""]
    if plan.study == "demo":
        lines += ["This is a demonstration with one download per condition. It is not a study.", ""]
    if stopped:
        lines += [f"**The run stopped early.** {stopped}", ""]
    lines += [
        f"- Downloads planned: {len(plan.downloads)}",
        f"- Completed and verified: {len(finished)}",
        f"- Kept with a timing warning: {len(stalled)}",
        f"- Did not finish within 30 s of the switch: {len(accepted) - len(finished)}",
        f"- Invalid measurements: {len(invalid)}",
        f"- Not run: {len(plan.downloads) - len(results)}",
        f"- Attempts rejected: {sum(rejected.values())}"
        + (f" ({', '.join(f'{kind} {count}' for kind, count in sorted(rejected.items()))})" if rejected else ""),
        f"- Policy: {policy}. The paper policy would have excluded {len(excluded)} of the {len(accepted)} "
        "kept downloads.",
    ]
    lines += _section("Warnings", [f"{result.download.run_id}: {message}"
                                   for result in accepted for _, message in result.warnings])
    lines += _section("Did not finish", [result.download.run_id for result in accepted if not result.finished])
    lines += _section("Invalid", [f"{result.download.run_id}: {result.failures[-1]}, {result.reason}"
                                  for result in invalid])
    return "\n".join(lines) + "\n"


def hand_back(folder, uid, gid):
    """Give a finished run to the user who called sudo. Never follow links, never leave this filesystem."""
    top = os.open(str(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        device = os.fstat(top).st_dev
        for _, _, files, directory in os.fwalk(".", topdown=False, follow_symlinks=False, dir_fd=top):
            if os.fstat(directory).st_dev != device:
                raise StorageError("another filesystem is mounted inside the run folder")
            for name in files:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if info.st_dev != device or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                try:
                    actual = os.fstat(fd)
                    if not os.path.samestat(info, actual) or actual.st_nlink != 1:
                        raise StorageError(f"{name} changed while we handed the run over")
                    os.fchmod(fd, 0o644)
                    os.fchown(fd, uid, gid)
                finally:
                    os.close(fd)
            os.fchmod(directory, 0o755)
            os.fchown(directory, uid, gid)
    finally:
        os.close(top)
