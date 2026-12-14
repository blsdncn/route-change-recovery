"""Plan a study and run it on this machine.

    python -m experiments.runner --study quicgo-reset --rounds 1
    python -m experiments.runner --study migration --sender quic-go-reset,neqo --plan

An empty option means the same as leaving it out, because `make run` passes them all.
--plan prints the downloads and the disk space they need. It needs neither root nor Docker.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

from experiments.runner import execution, measure, planning, storage, validation
from experiments.testbed import host


def parse(argv):
    parser = argparse.ArgumentParser(prog="python -m experiments.runner", description=__doc__.split("\n")[0])
    parser.add_argument("--study", default="", help="one of: " + ", ".join(planning.studies()))
    parser.add_argument("--sender", default="", help="only these senders, separated by commas")
    parser.add_argument("--rounds", default="", help="only the first N rounds")
    parser.add_argument("--policy", default="default", help="default (stalls warn) or paper (stalls retry)")
    parser.add_argument("--runs", default="runs", help="folder for the run folders")
    parser.add_argument("--plan", action="store_true", help="print the plan and stop")
    args = parser.parse_args(argv)
    if not args.study:
        parser.error("give a study, such as STUDY=quicgo-reset. Choose one of: " + ", ".join(planning.studies()))
    if args.rounds and not args.rounds.isdigit():
        parser.error("--rounds must be a whole number")
    args.rounds = int(args.rounds) if args.rounds else None
    args.sender = args.sender or None
    args.policy = args.policy or "default"
    args.runs = Path(args.runs or "runs").absolute()
    return args


def estimate_minutes(downloads):
    """Rough wall-clock time in minutes, including analysis."""
    return max(2, round(downloads * 1.35 + 0.5))


def describe(plan, policy, runs):
    rounds = sorted({d.round for d in plan.downloads})
    lines = [f"Study {plan.study}: {len(plan.downloads)} downloads, {len(rounds)} round(s), policy {policy.name}."]
    if plan.study == "demo":
        lines.append("This is a demonstration with one download per condition, not a study.")
    if plan.shuffled_rounds:
        lines.append("Order: shuffled within each round, with a fixed seed.")
    else:
        lines.append("Order: the order of the published study.")
    if plan.skipped_senders:
        lines.append(f"Skipped unless you ask: {', '.join(plan.skipped_senders)}. The paper leaves it out.")
    folder = runs
    while not folder.exists():
        folder = folder.parent
    lines.append(f"Disk: up to {plan.disk_bytes / 1e9:.1f} GB, including a reserve. "
                 f"{folder} has {shutil.disk_usage(folder).free / 1e9:.1f} GB free.")
    minutes = estimate_minutes(len(plan.downloads))
    lines.append(f"Time: about {minutes} minutes, including analysis, without retries.")
    return "\n".join(lines)


def listing(plan):
    rows = [("order", "run", "switch at", "disk")]
    rows += [(str(d.order), d.run_id, f"{d.switch_ns / 1e9:.3f} s" if "after" in plan.routes[d.route] else "none",
              f"{d.allowance_bytes / 1e6:.0f} MB") for d in plan.downloads]
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows)


def become_root(argv):
    """Run the same command through sudo. Returns only if that is not possible."""
    command = ["sudo", "--", sys.executable, "-B", "-m", "experiments.runner", *argv]
    print("Running downloads needs root: they create network links, queues and privileged containers. "
          "Starting with sudo.\n", flush=True)
    try:
        os.execvp("sudo", command)
    except OSError as error:
        raise SystemExit(f"Cannot run sudo: {error}. Run this command as root.")


def caller():
    """(uid, gid) of the user who called sudo, or None when root runs this directly."""
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    return (int(uid), int(gid)) if uid.isdigit() and gid.isdigit() and int(uid) else None


def run(args, plan, policy):
    with host.HostLock(), host.StopRequest() as stop:
        host.prepare()
        host.check()
        images = host.image_ids()
        folder = storage.new_run_folder(args.runs, plan.study)
        owner = caller()
        try:
            storage.start_run(folder, plan, policy.name, images, dict(sender=args.sender, rounds=args.rounds))
            print(f"Writing to {folder}", flush=True)
            results, stopped = execution.execute(
                folder, plan, policy, images,
                lambda attempt_dir, attempt_id: host.launch(attempt_dir, attempt_id, images, stop), stop,
                say=lambda text: print(text, flush=True))
            print("\n" + storage.finish_run(folder, plan, policy.name, results, stopped), flush=True)
        finally:
            if owner:
                storage.hand_back(folder, *owner)
    complete = not stopped and all(result.accepted for result in results)
    if any(result.accepted for result in results):
        complete = measure.measure(folder, args.runs, owner) and complete
    else:
        print("No download was kept, so there is nothing to measure.")
    return 0 if complete else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    args = parse(argv)
    try:
        policy = validation.load_policy(args.policy)
        plan = planning.build_plan(args.study, args.sender, args.rounds)
        if args.plan or os.geteuid() == 0:  # otherwise sudo starts this again, and that prints it
            print(describe(plan, policy, args.runs), flush=True)
        if args.plan:
            print("\n" + listing(plan))
            return 0
        args.runs.mkdir(parents=True, exist_ok=True)
        problem = execution.disk_problem(args.runs, plan.downloads)
        if problem:
            raise storage.StorageError(problem)
        if os.geteuid() != 0:
            become_root(argv)
        return run(args, plan, policy)
    except (planning.PlanError, validation.PolicyError, storage.StorageError, OSError, RuntimeError,
            subprocess.SubprocessError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
