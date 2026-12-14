"""Go through the planned downloads, retry when the policy allows it, and stop when cleanup fails."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import shutil
import time
import uuid

from experiments.instrumentation import taps
from experiments.runner import planning, storage, validation

ORIGIN_DELAY_NS = planning.SETUP_NS  # building the network and starting the server must fit in here
MAX_INVALID_IN_A_ROW = 3


@dataclass
class Result:
    """What became of one planned download."""
    download: planning.Download
    accepted: bool = False
    finished: bool = False
    attempts: int = 0
    failures: list = field(default_factory=list)  # one name per rejected attempt
    reason: str = None  # of the last rejection
    warnings: tuple = ()
    paper_excludes: bool = False


def disk_problem(folder, downloads, usage=shutil.disk_usage):
    """Text when the disk cannot hold these downloads plus the reserve, else None."""
    needed = sum(d.allowance_bytes for d in downloads) + taps.RESERVE_BYTES + taps.SCRATCH_BYTES
    free = usage(folder).free
    if free >= needed:
        return None
    return (f"not enough disk space: {len(downloads)} download(s) need up to {needed / 1e9:.1f} GB, including a "
            f"{taps.RESERVE_BYTES / 1e9:.1f} GB reserve, and {folder} has {free / 1e9:.1f} GB free. "
            "Use RUNS= to put the runs on another disk, or ask for fewer with SENDER= or ROUNDS=.")


def run_attempt(folder, plan, download, number, policy, paper, images, launch):
    """One attempt: request, launch, inspect, judge, record. Returns (verdict, paper_excludes)."""
    attempt_dir = folder / "raw" / download.run_id / f"attempt-{number}"
    attempt_dir.mkdir(parents=True)
    attempt_id = uuid.uuid4().hex
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    request = planning.build_request(plan, download, images, origin_ns=time.monotonic_ns() + ORIGIN_DELAY_NS,
                                     attempt_id=attempt_id, stall_threshold_ms=policy.stall_threshold_ms)
    storage.write_json(attempt_dir / "pilot_request.json", request)
    failure = launch(attempt_dir, attempt_id)
    findings = validation.inspect(attempt_dir, failure)
    verdict = validation.judge(findings, policy)
    paper_excludes = not validation.judge(findings, paper).accepted
    storage.write_json(attempt_dir / "summary.json",
                       storage.attempt_summary(request, number, verdict, started, paper_excludes))
    return verdict, paper_excludes


def execute(folder, plan, policy, images, launch, stop, say=print, usage=shutil.disk_usage):
    """Run the plan. `launch(attempt_dir, attempt_id)` runs one attempt and returns None or (failure, reason).

    Returns the results so far and, when the run stopped early, why."""
    paper = validation.load_policy("paper")
    results, stalls, attempts, invalid_in_a_row = [], 0, 0, 0
    for index, download in enumerate(plan.downloads):
        result = Result(download)
        say(f"{index + 1}/{len(plan.downloads)} {download.run_id}")
        while True:
            if stop.signum:
                if result.attempts:
                    results.append(result)
                return results, "You stopped it."
            problem = disk_problem(folder, plan.downloads[index:], usage)
            if problem:
                if result.attempts:
                    results.append(result)
                return results, problem[0].upper() + problem[1:]
            result.attempts += 1
            verdict, result.paper_excludes = run_attempt(
                folder, plan, download, result.attempts, policy, paper, images, launch)
            attempts += 1
            stalls += verdict.failure == validation.STALL
            result.accepted, result.finished, result.warnings = verdict.accepted, verdict.finished, verdict.warnings
            if verdict.accepted:
                for _, message in verdict.warnings:
                    say(f"  warning: {message}")
                say("  done" if verdict.finished else "  kept, but the download did not finish in time")
                break
            result.failures.append(verdict.failure)
            result.reason = verdict.reason
            say(f"  rejected ({verdict.failure}): {verdict.reason}")
            if validation.UNCLEAN in (failure for failure, _ in verdict.problems):
                results.append(result)
                return results, f"Cleanup failed, so starting another download is not safe: {verdict.reason}"
            if stop.signum:
                continue  # the check at the top of the loop ends the run
            if policy.too_many_stalls(stalls, attempts):
                results.append(result)
                return results, f"{stalls} of {attempts} attempts had a timing stall. This machine is too busy."
            if not policy.may_retry(result.failures):
                break
            say("  trying again")
        results.append(result)
        invalid_in_a_row = 0 if result.accepted else invalid_in_a_row + 1
        if invalid_in_a_row == MAX_INVALID_IN_A_ROW and index + 1 < len(plan.downloads):
            return results, (f"{MAX_INVALID_IN_A_ROW} downloads in a row failed every attempt. "
                             f"The last reason was: {result.reason}")
    return results, None
