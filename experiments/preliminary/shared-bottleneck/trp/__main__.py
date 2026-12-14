"""Planner dry run, campaign executor, and offline analysis CLI."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

from .campaign import build_plan, load_config
from .storage import encode, replace_json

DEFAULT_FREEZE_REQUEST = Path.home() / ".local" / "state" / "trp" / "freeze_request.json"
DEFAULT_PILOT_WRAPPER = Path("/usr/local/sbin/pilot-run")
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}\Z")


def describe(plan):
    lines = [
        "DRY RUN ONLY (no mutations executed)",
        "Campaign: {campaign_id} | design: {design_version} | purpose: {purpose}".format(**plan),
        "Config SHA-256: " + plan["config_sha256"],
        "Order algorithm: " + plan["order_algorithm"],
    ]
    reuse = plan["equivalent_static_b_reuse"]
    if reuse:
        lines.append("Declared static equivalent-B reuse (not independently verified): " + encode(reuse))
    lines.append("Estimates (supplied costs, no retention discount):")
    for name, values in plan["estimates"].items():
        lines.append("  {}: {} s, {} bytes".format(name, values["runtime_s"], values["storage_bytes"]))
    paths = {}
    mutations = {}
    lines.append("Cells ({}):".format(len(plan["cells"])))
    for cell in plan["cells"]:
        mode = cell["update_mode"]
        a_label = "A ({})".format(cell["path_case"]) if cell["path_case"] != "source" and cell["paths"]["b"] is None else "A"
        paths.setdefault(a_label, cell["paths"]["a"])
        b = "B ({})".format(cell["path_case"]) if cell["paths"]["b"] is not None else None
        if b is not None:
            paths[b] = cell["paths"]["b"]
        if mode in ("static_a", "static_b"):
            active_path = b if (mode == "static_b" and b is not None) else a_label
        else:
            active_path = "A -> " + b
        mutations[mode] = cell["planned_mutations"]
        ms = cell["requested_interruption_ms"]
        lines.append("  {} | {} | request={} | {} | controls={}".format(
            cell["cell_id"], active_path, "n/a" if ms is None else "{} ms".format(ms),
            encode(cell["cost"]), encode(cell["controls"])))
    lines.append("Nominal paths (not measured calibration):")
    for name, params in paths.items():
        lines.append("  {}: {}".format(name, encode(params)))
    lines.append("Planned mutations (descriptions only):")
    for mode, items in mutations.items():
        lines.append("  {}: {}".format(mode, "; ".join(items)))
    lines.append("Run order ({} runs):".format(len(plan["order"])))
    for index, run in enumerate(plan["order"], 1):
        lines.append("  {:>4} {} (block={}, workload seed={}, order seed={})".format(
            index, run["run_id"], run["cell"]["block_id"], run["cell"]["workload_seed"], run["cell"]["order_seed"]))
    return "\n".join(lines)


def _analyze(args, parser):
    from .analysis import run_analysis
    try:
        results = run_analysis(args.input, args.out, args.config, args.exclusions, args.include_qualification)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    included = sum(1 for row in results.rows if row["eligibility"] == "included")
    print("Analyzed {} attempts ({} included in estimates); outputs in {}".format(
        len(results.rows), included, args.out))


def _run(args, parser):
    from .ledger import LedgerConflict
    from .lock import LockError
    from .runner import DEFAULT_ALLOWANCE_BYTES, DEFAULT_RESERVE_BYTES, RunnerError, run_campaign
    try:
        result = run_campaign(
            config=args.config,
            results_root=args.results_root,
            backend=args.backend,
            lock_path=args.lock_path,
            resume=args.resume,
            max_runs=args.max_runs,
            dry_run=args.dry_run,
            allow_dirty=args.allow_dirty,
            diagnosis=args.diagnosis,
            reserve_bytes=args.reserve_bytes if args.reserve_bytes is not None else DEFAULT_RESERVE_BYTES,
            allowance_bytes=args.allowance_bytes if args.allowance_bytes is not None else DEFAULT_ALLOWANCE_BYTES,
        )
    except NotImplementedError:
        raise
    except (OSError, ValueError, RunnerError, LedgerConflict, LockError) as error:
        parser.error(str(error))

    if args.dry_run:
        print(encode(result) if args.json else result["description"])
        return 0
    if args.json:
        print(encode(result))
    else:
        comp = result["completeness"]
        print(
            "Campaign {campaign_id} ({status}, stop_reason={stop_reason}): "
            "planned={planned} attempted={attempted} valid={valid} outcomes={outcomes} "
            "invalid={invalid} interrupted={interrupted} remaining={remaining} "
            "storage_used={storage_used_bytes} B".format(
                campaign_id=result["campaign_id"],
                status=result["status"],
                stop_reason=result["stop_reason"],
                planned=comp["planned"],
                attempted=comp["attempted"],
                valid=comp["valid"],
                outcomes=comp["outcomes"],
                invalid=comp["invalid"],
                interrupted=comp["interrupted"],
                remaining=comp["remaining"],
                storage_used_bytes=comp["storage_used_bytes"],
            )
        )
    if result["status"] not in ("completed", "dry_run") and result["stop_reason"] != "max_runs_reached":
        sys.exit(1)
    return 0


def request_freeze(commit, pointer_path=None, wrapper=None):
    """Atomically write the freeze pointer and invoke passwordless `pilot-run freeze`."""
    if not isinstance(commit, str) or not _COMMIT_SHA.fullmatch(commit):
        raise ValueError("commit must be a 40-character lowercase hex SHA")
    if os.geteuid() == 0:
        raise ValueError("freeze helper must run unprivileged as dev")
    target = DEFAULT_FREEZE_REQUEST if pointer_path is None else Path(pointer_path)
    target_wrapper = DEFAULT_PILOT_WRAPPER if wrapper is None else Path(wrapper)
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    replace_json(target, {"commit": commit})
    return subprocess.run(["sudo", "-n", str(target_wrapper), "freeze"]).returncode


def _freeze(args, parser):
    try:
        rc = request_freeze(args.sha)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if rc:
        sys.exit(rc)
    return 0


def main(argv=None):
    from .runner import DEFAULT_ALLOWANCE_BYTES, DEFAULT_RESERVE_BYTES

    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action")
    sub.required = True
    dry = sub.add_parser("dry-run", help="print the deterministic campaign plan; executes nothing")
    dry.add_argument("config", help="path to a version-1 JSON campaign config")
    dry.add_argument("--json", action="store_true", help="emit the same plan as JSON")
    run_cmd = sub.add_parser("run", help="execute a frozen campaign plan through a backend")
    run_cmd.add_argument("--config", required=True, help="path to a frozen version-1 JSON campaign config")
    run_cmd.add_argument("--results-root", required=True, help="campaign results root directory")
    run_cmd.add_argument("--backend", required=True, choices=("mock", "pilot"),
                         help="execution backend ('mock' or 'pilot')")
    run_cmd.add_argument("--resume", action="store_true",
                         help="reconcile and resume an existing campaign root")
    run_cmd.add_argument("--max-runs", type=int, default=None,
                         help="maximum number of planned runs to execute in this session")
    run_cmd.add_argument("--dry-run", action="store_true",
                         help="validate config and print plan without executing attempts")
    run_cmd.add_argument("--lock-path", default=None,
                         help="experiment lock file path (default: $TRP_LOCK_PATH or ~/.local/state/trp/experiment.lock)")
    run_cmd.add_argument("--allow-dirty", action="store_true",
                         help="allow running on a dirty git working tree for qualification")
    run_cmd.add_argument("--diagnosis", default=None,
                         help="diagnosis note when resuming after failed root recovery or repeated same-class failure")
    run_cmd.add_argument("--reserve-bytes", type=int, default=DEFAULT_RESERVE_BYTES,
                         help="host free disk reserve floor in bytes (default: 6 GiB)")
    run_cmd.add_argument("--allowance-bytes", type=int, default=DEFAULT_ALLOWANCE_BYTES,
                         help="project storage allowance in bytes (default: 15 GB)")
    run_cmd.add_argument("--json", action="store_true", help="emit run result summary as JSON")
    analyze = sub.add_parser("analyze", help="analyze v1 run outputs (read-only; no host or network access)")
    analyze.add_argument("input", help="campaign root, attempt directory, or directory of v1 event files")
    analyze.add_argument("--out", required=True, help="output directory for results and figures")
    analyze.add_argument("--config", default=None, help="analysis config (default: provisional v1)")
    analyze.add_argument("--exclusions", default=None, help="versioned post-hoc exclusions JSON")
    analyze.add_argument("--include-qualification", action="store_true",
                         help="admit qualification-purpose runs to estimates (labelled EXPLORATORY)")
    freeze_cmd = sub.add_parser("freeze", help="request a guarded freeze of a final-project commit SHA")
    freeze_cmd.add_argument("sha", help="40-character lowercase hex commit SHA at the final-project tip")
    args = parser.parse_args(argv)
    if args.action == "analyze":
        return _analyze(args, analyze)
    if args.action == "run":
        return _run(args, run_cmd)
    if args.action == "freeze":
        return _freeze(args, freeze_cmd)
    try:
        plan = build_plan(load_config(args.config))
    except (OSError, ValueError) as error:
        dry.error(str(error))
    print(encode(plan) if args.json else describe(plan))


if __name__ == "__main__":
    main()
