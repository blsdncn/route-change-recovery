"""Turn raw attempts into measurement files.

    build(runs, output)

is all a caller needs, for our recordings and for new ones. `runs` is a list of
`downloads.Run` objects that carry the public names, and each attempt in them points at its
raw folder. The output folder gets decoded/, downloads.csv, attempts.csv, windows/ and events/.
"""

from concurrent.futures import ProcessPoolExecutor
import os
from pathlib import Path
import shutil

from . import decode, downloads, events, windows


def default_jobs():
    """Half the processors, at most 8. Decrypting one QUIC capture needs about 600 MB."""
    return max(1, min(8, (os.cpu_count() or 1) // 2))


def reference_for(run, runs):
    """The same sender's download that stayed on the new route in the same round, if there was one."""
    if run.change == "none":
        return None
    after = run.route.split("-")[-1]
    return next((r for r in runs if r.accepted and
                 (r.round, r.sender, r.route) == (run.round, run.sender, after)), None)


def _decode(job):
    run_id, attempt_id, folder, target = job
    if decode.is_current(target, attempt_id):
        return run_id, False
    try:
        decode.decode_attempt(folder, target)
    except Exception as exc:
        raise ValueError("%s: could not decode attempt %s: %s" % (run_id, attempt_id, exc)) from exc
    return run_id, True


def _extract(job):
    run_id, route, decoded, reference, output, before_switch_ms = job
    reason = windows.extract(decoded, output / "windows" / (run_id + ".csv"), before_switch_ms)
    events.extract(decoded, output / "events" / (run_id + ".json"), run_id, route, reference)
    return run_id, reason


def build(runs, output, jobs=None, before_switch_ms=None, log=print, decoded_dir=None):
    """Decode what is not decoded yet, then write every measurement. Returns a small summary."""
    output = Path(output)
    decoded_root = output / "decoded" if decoded_dir is None else Path(decoded_dir)
    runs = sorted(runs, key=lambda run: run.order)
    kept = [run for run in runs if run.accepted]

    def folder(run):
        return decoded_root / run.run_id

    tasks = [(run.run_id, run.accepted.attempt_id, run.accepted.folder, folder(run)) for run in kept]
    fresh, missing = 0, {}
    if tasks:
        with ProcessPoolExecutor(jobs or default_jobs()) as pool:
            for done, (run_id, new) in enumerate(pool.map(_decode, tasks), 1):
                fresh += new
                if new:
                    log("decoded %d/%d  %s" % (done, len(tasks), run_id))
            log("decoded/: %d new, %d reused" % (fresh, len(tasks) - fresh))
            for name in ("windows", "events"):  # so a rerun leaves no file from an older run
                shutil.rmtree(output / name, ignore_errors=True)
                (output / name).mkdir(parents=True, exist_ok=True)
            downloads.extract(runs, folder, output)
            references = {run.run_id: reference_for(run, kept) for run in kept}
            missing = dict(row for row in pool.map(_extract, [
                (run.run_id, run.route, folder(run), references[run.run_id] and folder(references[run.run_id]), output,
                 before_switch_ms) for run in kept]) if row[1])
    else:
        log("decoded/: 0 new, 0 reused")
        for name in ("windows", "events"):
            shutil.rmtree(output / name, ignore_errors=True)
            (output / name).mkdir(parents=True, exist_ok=True)
        downloads.extract(runs, folder, output)
    return dict(downloads=len(kept), decoded=fresh, reused=len(tasks) - fresh, windows=len(kept) - len(missing),
                without_window=missing)
