"""Campaign executor core: lock, drift/health/disk guards, plan-order execution, retries, and resume."""

from copy import deepcopy
import hashlib
import os
from pathlib import Path
import platform
import random
import signal
import subprocess
import threading
import time

from .backends import Backend, PilotBackend, RunSpec, SimulatedCrashError, create_backend, validate_run_spec
from .backends.pilot import SETUP_ALLOWANCE_NS
from .campaign import build_plan, load_config, validate_config
from .ledger import AttemptLedger, LedgerConflict
from .lock import ExperimentLock
from .ownership import OwnershipLedger
from .schema import (
    INCLUDED_STATES, RETRYABLE_STATES, SCHEMA_VERSION, iter_events, record_identity, validate_summary,
)
from .storage import encode, file_sha256, publish_json, read_json, replace_json, sync_directory
from .validation import ValidationError

DEFAULT_RESERVE_BYTES = 6 * 1024 ** 3          # 6 GiB host free-space floor (spec §9.4)
DEFAULT_ALLOWANCE_BYTES = 15_000_000_000       # 15 GB incremental project storage allowance (spec §9.4)
COMPLETENESS_FILENAME = "completeness.json"
RUNNER_STATE_FILENAME = "runner_state.json"
FREEZE_LOG = Path("/var/lib/trp/freeze.log")  # root appends one line per `pilot-run freeze`

def _pattern_digest(size):
    # Same content rule as pilot_attempt.object_content: bytes 0..255 repeated, truncated.
    return hashlib.sha256((bytes(range(256)) * (size // 256 + 1))[:size]).hexdigest()


_BULK_DIGEST = _pattern_digest(12_000_000)
_SMALL_DIGEST = _pattern_digest(1024)


class RunnerError(RuntimeError):
    """Base error for campaign runner failures and guard stops."""


class DriftError(RunnerError):
    """Config, design version, input file, or source tree drifted from the frozen campaign."""


class DiskGuardError(RunnerError):
    """Pre-run disk reserve or project storage allowance guard tripped."""


class HealthCheckError(RunnerError):
    """Pre-run host health check failed."""


class DiagnosisRequiredError(RunnerError):
    """Diagnosis is required before the campaign can continue."""


class RetryBudgetExhaustedError(RunnerError):
    """A planned run exhausted its bounded infrastructure retry budget."""


class _SignalInterrupt(BaseException):
    """Internal control-flow exception raised when SIGINT or SIGTERM interrupts an active attempt."""

    def __init__(self, signum):
        self.signum = signum
        try:
            self.signal_name = signal.Signals(signum).name
        except ValueError:
            self.signal_name = "SIG{}".format(signum)
        super().__init__("interrupted by {}".format(self.signal_name))


class CampaignRunResult(dict):
    """Structured result returned by ``run_campaign``, accessible as both dict and attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError("CampaignRunResult has no field {!r}".format(name)) from exc


def frozen_code_marker(path):
    """Last line of root's append-only freeze log: names the frozen commit root runs (None if absent)."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None
    return next((line for line in reversed(lines) if line.strip()), None)


def default_lock_path():
    env_path = os.environ.get("TRP_LOCK_PATH")
    if env_path:
        return Path(env_path).expanduser().resolve()
    return (Path.home() / ".local" / "state" / "trp" / "experiment.lock").resolve()


def inspect_source_state(repo_dir=None):
    """Inspect Git commit and tracked working-tree dirty state."""
    cwd = Path(repo_dir or Path(__file__).resolve().parents[1]).resolve()
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(cwd), "rev-parse", "HEAD"], stderr=subprocess.DEVNULL, text=True
        ).strip()
        status = subprocess.check_output(
            ["git", "-C", str(cwd), "status", "--porcelain", "--untracked-files=no"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        diff_text = ""
        if status:
            diff_text = subprocess.check_output(
                ["git", "-C", str(cwd), "diff", "HEAD"], stderr=subprocess.DEVNULL, text=True
            )
        return dict(commit=commit, dirty=bool(status), diff_text=diff_text)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RunnerError("unable to inspect git source state in {}: {}".format(cwd, exc)) from exc


def compute_storage_used(results_root, baseline_bytes=0):
    """Return total bytes stored in regular files under ``results_root`` plus ``baseline_bytes``."""
    root = Path(results_root)
    total = int(baseline_bytes)
    if not root.exists():
        return total
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            try:
                total += path.stat().st_size
            except OSError:
                pass
    return total


def compute_attempt_storage(results_root):
    """Return a dict mapping ``attempt_id -> bytes`` for all attempt directories."""
    attempts_dir = Path(results_root) / "attempts"
    by_attempt = {}
    if not attempts_dir.is_dir():
        return by_attempt
    for directory in sorted(attempts_dir.iterdir()):
        if directory.is_dir() and not directory.is_symlink():
            size = 0
            for path in directory.rglob("*"):
                if path.is_file() and not path.is_symlink():
                    try:
                        size += path.stat().st_size
                    except OSError:
                        pass
            by_attempt[directory.name] = size
    return by_attempt


def default_disk_probe(results_root, baseline_storage_bytes=0):
    """Query filesystem free space and campaign storage used."""
    root = Path(results_root)
    probe_target = root if root.exists() else root.parent
    while not probe_target.exists() and probe_target.parent != probe_target:
        probe_target = probe_target.parent
    st = os.statvfs(str(probe_target))
    free_bytes = int(st.f_bavail * st.f_frsize)
    used_bytes = compute_storage_used(root, baseline_storage_bytes)
    return dict(free_disk_bytes=free_bytes, storage_used_bytes=used_bytes)


def check_disk_guard(
    results_root,
    per_run_upper_bound_bytes,
    reserve_bytes=DEFAULT_RESERVE_BYTES,
    allowance_bytes=DEFAULT_ALLOWANCE_BYTES,
    baseline_storage_bytes=0,
    disk_probe=None,
    backend=None,
    next_run_id=None,
):
    """Verify free disk reserve (6 GiB default) and project allowance (15 GB default) before a run."""
    info = (
        disk_probe(results_root)
        if disk_probe is not None
        else default_disk_probe(results_root, baseline_storage_bytes)
    )
    free_bytes = int(info["free_disk_bytes"])
    used_bytes = int(info.get("storage_used_bytes", compute_storage_used(results_root, baseline_storage_bytes)))

    if backend is not None and hasattr(backend, "query_disk_override"):
        override = backend.query_disk_override(next_run_id)
        if override is not None:
            if override.get("free_disk_bytes") is not None:
                free_bytes = int(override["free_disk_bytes"])
            if override.get("storage_used_bytes") is not None:
                used_bytes = int(override["storage_used_bytes"])

    projected_free = free_bytes - int(per_run_upper_bound_bytes)
    projected_used = used_bytes + int(per_run_upper_bound_bytes)

    if free_bytes < reserve_bytes or projected_free < reserve_bytes:
        raise DiskGuardError(
            "disk reserve guard tripped before run {}: free={} B, run_upper_bound={} B, "
            "projected_free={} B < reserve={} B".format(
                next_run_id, free_bytes, per_run_upper_bound_bytes, projected_free, reserve_bytes
            )
        )
    if used_bytes > allowance_bytes or projected_used > allowance_bytes:
        raise DiskGuardError(
            "project storage allowance guard tripped before run {}: used={} B, run_upper_bound={} B, "
            "projected_used={} B > allowance={} B".format(
                next_run_id, used_bytes, per_run_upper_bound_bytes, projected_used, allowance_bytes
            )
        )
    return dict(
        status="pass",
        free_disk_bytes=free_bytes,
        storage_used_bytes=used_bytes,
        per_run_upper_bound_bytes=int(per_run_upper_bound_bytes),
        projected_free_bytes=projected_free,
        projected_used_bytes=projected_used,
        reserve_bytes=int(reserve_bytes),
        allowance_bytes=int(allowance_bytes),
    )


def default_host_health_probe(results_root):
    """Collect a schema-compatible host health snapshot using standard-library primitives."""
    try:
        load_1m = float(os.getloadavg()[0])
    except (AttributeError, OSError):
        load_1m = 0.0
    avail_mem = None
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        avail_mem = int(parts[1]) * 1024
                    break
        except OSError:
            avail_mem = None
    disk = default_disk_probe(results_root)
    return dict(
        status="pass",
        reason=None,
        load_1m=round(load_1m, 4),
        available_memory_bytes=avail_mem,
        free_disk_bytes=disk["free_disk_bytes"],
        cpu_steal_pct=None,
        cpu_throttled_total_ns=None,
    )


def run_host_health_checks(results_root, health_checks=None):
    """Run the base host health probe and any pluggable health check callbacks."""
    snapshot = default_host_health_probe(results_root)
    for check in health_checks or ():
        result = check(results_root, dict(snapshot))
        if isinstance(result, dict):
            snapshot.update(result)
        elif result is False:
            snapshot["status"] = "fail"
            snapshot["reason"] = "pluggable host health check returned False"
        if snapshot.get("status") == "fail":
            raise HealthCheckError(
                "host health check failed: {}".format(snapshot.get("reason") or "unspecified health failure")
            )
    return snapshot


def build_workload_plan(claim, run, cell_def, monotonic_origin_ns=None):
    """Materialize a deterministic adapter-contract v1 workload plan for an attempt."""
    identity = record_identity(claim)
    workload = run["cell"]["workload"]
    workload_seed = run["cell"]["workload_seed"]
    if monotonic_origin_ns is None:
        # Place origin 1 ms in the past so `origin < monotonic_ns()` holds strictly at immediate worker launch.
        monotonic_origin_ns = max(1, time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 1_000_000)

    start_offset_ns = 500_000_000
    progress_interval_ns = 25_000_000
    connect_timeout_ns = 1_500_000_000

    if workload == "bulk":
        session_count = 2
        # PROVISIONAL (Gate B): 2 x 12 MB keeps both flows active past the 5 s static-B
        # reference on 20 Mbit/s paths and still completes at 10 Mbit/s before the 30 s stop.
        observation_end_offset_ns = 30_000_000_000
        request_timeout_ns = 29_000_000_000
        objects = {
            "bulk": dict(path="/bulk.bin", bytes=12_000_000, sha256=_BULK_DIGEST),
        }
        sessions = [
            dict(
                session_id="s{}".format(i),
                phase_ns=i * 25_000_000,
                requests=["bulk"],
                think_times_ns=[],
            )
            for i in range(session_count)
        ]
        phase_dist = "deterministic staggered start: 25 ms step per session in [0, 25] ms"
        think_dist = None
    else:
        session_count = 3
        requests_per_session = 30
        observation_end_offset_ns = 10_000_000_000
        request_timeout_ns = 2_000_000_000
        objects = {
            "small": dict(path="/small.bin", bytes=1024, sha256=_SMALL_DIGEST),
        }
        sessions = []
        for i in range(session_count):
            rng = random.Random(workload_seed + i)
            phase_ms = rng.randint(0, 120)
            gaps_ms = [rng.randint(160, 210) for _ in range(requests_per_session - 1)]
            sessions.append(
                dict(
                    session_id="s{}".format(i),
                    phase_ns=phase_ms * 1_000_000,
                    requests=["small"] * requests_per_session,
                    think_times_ns=[g * 1_000_000 for g in gaps_ms],
                )
            )
        phase_dist = "inclusive uniform integer [0, 120] ms"
        think_dist = "inclusive uniform integer [160, 210] ms"

    return dict(
        identity=identity,
        workload=workload,
        session_count=session_count,
        monotonic_origin_ns=monotonic_origin_ns,
        start_offset_ns=start_offset_ns,
        observation_end_offset_ns=observation_end_offset_ns,
        connect_timeout_ns=connect_timeout_ns,
        request_timeout_ns=request_timeout_ns,
        progress_interval_ns=progress_interval_ns,
        seed=workload_seed,
        draw_algorithm="trp-runner-v1: CPython MT19937 randint per session (workload_seed + session_index)",
        phase_distribution=phase_dist,
        think_distribution=think_dist,
        objects=objects,
        sessions=sessions,
    )


def build_endpoint_commands(stack, workload_plan):
    """Build exact server and per-worker client endpoint command records for provenance."""
    if stack == "tcp_tls":
        server_argv = ["nginx", "-c", "/etc/trp/tcp-nginx.conf"]
        client_bin = "/usr/local/bin/trp-tcp-adapter"
        server_env = {}
        client_env = {}
    elif stack == "quiche":
        server_argv = [
            "/quiche/quiche-server", "--listen", "10.0.0.8:443", "--root", "/run/trp/www",
            "--cert", "/run/trp/cert.pem", "--key", "/run/trp/key.pem",
            "--no-retry", "--disable-gso", "--http-version", "HTTP/3",
            "--cc-algorithm", "cubic", "--max-streams-bidi", "100",
        ]
        client_bin = "/quiche/trp-quiche-adapter"
        server_env = {"RUST_LOG": "info"}
        client_env = {"RUST_LOG": "info"}
    else:
        # trp-mvfst-server <ip> <port> <root> <cert> <key> [max_streams_bidi]; CUBIC and pacing are built in.
        server_argv = [
            "/usr/local/bin/trp-mvfst-server", "10.0.0.8", "443", "/run/trp/www",
            "/run/trp/cert.pem", "/run/trp/key.pem", "100",
        ]
        client_bin = "/usr/local/bin/trp-mvfst-adapter"
        server_env = {}
        client_env = {}

    commands = [
        dict(endpoint_id="server-h8", argv=server_argv, cwd="/run/trp", env=server_env),
    ]
    worker_plan_paths = {}
    for session in workload_plan["sessions"]:
        sid = session["session_id"]
        rel_plan = "plans/{}.plan.json".format(sid)
        rel_events = "events/{}.jsonl".format(sid)
        worker_plan_paths[sid] = rel_plan
        commands.append(
            dict(
                endpoint_id="client-h1-{}".format(sid),
                argv=[
                    client_bin,
                    "--plan", rel_plan,
                    "--session-id", sid,
                    "--peer", "10.0.0.8:443",
                    "--bind-address", "10.0.0.1",
                    "--server-name", "trp.test",
                    "--tls-ca", "tls/ca.pem",
                    "--events", rel_events,
                ],
                cwd="/run/trp",
                env=dict(client_env),
            )
        )
    return commands, worker_plan_paths


def materialize_attempt_inputs(attempt_dir, workload_plan, commands, source_record, diff_text=""):
    """Preserve the master plan, per-worker plan files, endpoint commands, and optional dirty diff."""
    attempt_dir = Path(attempt_dir)
    publish_json(attempt_dir / "plan.json", workload_plan)
    plans_dir = attempt_dir / "plans"
    plans_dir.mkdir(mode=0o700, exist_ok=True)
    for session in workload_plan["sessions"]:
        sid = session["session_id"]
        publish_json(plans_dir / "{}.plan.json".format(sid), workload_plan)
    publish_json(attempt_dir / "commands.json", dict(commands=commands))
    if source_record.get("dirty") and source_record.get("dirty_diff_path"):
        diff_path = attempt_dir / source_record["dirty_diff_path"]
        with diff_path.open("x", encoding="utf-8") as stream:
            stream.write(diff_text or "# dirty working tree\n")
            stream.flush()
            os.fsync(stream.fileno())
    sync_directory(plans_dir)
    sync_directory(attempt_dir)


def build_run_spec(plan, claim, run, cell_def, source_record, clock_record, workload_plan, worker_plan_paths, commands):
    """Assemble and validate the ``RunSpec`` passed to ``backend.run_attempt``."""
    cell = deepcopy(run["cell"])
    spec = RunSpec(
        identity=record_identity(claim),
        campaign_id=plan["campaign_id"],
        design_version=plan["design_version"],
        purpose=plan["purpose"],
        config_sha256=plan["config_sha256"],
        run_id=run["run_id"],
        attempt_id=claim["attempt_id"],
        attempt_number=claim["attempt_number"],
        retry_of_attempt_id=claim["retry_of_attempt_id"],
        cell=cell,
        cell_id=cell["cell_id"],
        condition_id=cell["condition_id"],
        stack=cell["stack"],
        workload=cell["workload"],
        path_case=cell["path_case"],
        update_mode=cell["update_mode"],
        block_id=cell["block_id"],
        repetition=cell["repetition"],
        seeds=dict(workload_seed=cell["workload_seed"], order_seed=cell["order_seed"]),
        workload_seed=cell["workload_seed"],
        order_seed=cell["order_seed"],
        paths=deepcopy(cell_def["paths"]),
        requested_interruption_ms=cell_def["requested_interruption_ms"],
        controls=deepcopy(cell_def["controls"]),
        cost=deepcopy(cell_def["cost"]),
        source=deepcopy(source_record),
        clock=deepcopy(clock_record),
        workload_plan=deepcopy(workload_plan),
        worker_plan_paths=dict(worker_plan_paths),
        commands=deepcopy(commands),
    )
    return validate_run_spec(spec)


def classify_attempt_outcome(summary, attempt_dir):
    """Validate summary and event streams, distinguishing scientific outcomes from infrastructure failures (Spec §9.5).

    Returns:
        (validated_summary, classification_dict)
    """
    summary = deepcopy(summary)
    attempt_dir = Path(attempt_dir)
    identity = record_identity(summary)
    tolerate_tail = summary.get("state") in ("interrupted", "failed", "invalid_infrastructure")

    events_dir = attempt_dir / "events"
    event_files = []
    if events_dir.is_dir():
        event_files.extend(sorted(events_dir.glob("*.jsonl")))
    for top_jsonl in sorted(attempt_dir.glob("*.jsonl")):
        if not top_jsonl.name.startswith("tc_samples"):
            event_files.append(top_jsonl)

    has_scientific_timeout_or_error = False
    event_errors = []
    for ev_path in event_files:
        try:
            rows = list(iter_events(ev_path, identity=identity, allow_partial_tail=tolerate_tail))
        except (OSError, ValidationError) as exc:
            event_errors.append("{}: {}".format(ev_path.name, exc))
            continue
        for row in rows:
            if row["kind"] in ("request", "flow", "session"):
                st = row["data"].get("status")
                if st in ("timeout", "error"):
                    has_scientific_timeout_or_error = True

    # If the backend claimed a completed state but event logs are corrupt, reclassify as infrastructure failure.
    if event_errors and summary["state"] in INCLUDED_STATES:
        reason = "corrupt worker event stream: " + "; ".join(event_errors)
        summary["state"] = "invalid_infrastructure"
        summary["state_reason"] = reason
        summary["infrastructure_failure_class"] = "corrupt_event_stream"
        summary["validation"] = dict(status="fail", eligibility="excluded", exclusion_reasons=[reason])

    # If infrastructure succeeded and a scientific timeout/error occurred, classify as completed_with_outcomes
    # and ensure it is never marked with an infrastructure_failure_class.
    if summary["state"] in INCLUDED_STATES:
        summary["infrastructure_failure_class"] = None
        if has_scientific_timeout_or_error and summary["state"] == "completed_valid":
            summary["state"] = "completed_with_outcomes"
            if summary["state_reason"] is None:
                summary["state_reason"] = "scientific_timeout_or_error_recorded"

    validate_summary(summary)

    state = summary["state"]
    if state == "completed_valid":
        category = "scientific_valid"
    elif state == "completed_with_outcomes":
        category = "scientific_outcome"
    elif state == "invalid_infrastructure":
        category = "infrastructure_failure"
    elif state == "interrupted":
        category = "interrupted"
    else:
        category = "failed"

    retryable = (
        state in RETRYABLE_STATES
        and summary.get("infrastructure_failure_class") is not None
        and state not in INCLUDED_STATES
    )
    return summary, dict(
        state=state,
        category=category,
        scientific_outcome=(state in INCLUDED_STATES),
        has_scientific_timeout_or_error=has_scientific_timeout_or_error,
        infrastructure_failure_class=summary.get("infrastructure_failure_class"),
        retryable=retryable,
    )


def verify_design_inputs(config, base_dir):
    """Verify SHA-256 digests of any declared design_inputs in ``config``."""
    base_dir = Path(base_dir)
    for name, ref in config.get("design_inputs", {}).items():
        if ref is None:
            continue
        target = base_dir / ref["path"]
        if not target.is_file() or target.is_symlink():
            raise DriftError("design_inputs.{}: missing regular file {}".format(name, target))
        actual_sha = file_sha256(target)
        if actual_sha != ref["sha256"]:
            raise DriftError(
                "design_inputs.{} SHA-256 drift for {}: expected {}, got {}".format(
                    name, target, ref["sha256"], actual_sha
                )
            )


def verify_campaign_integrity(
    config, plan, results_root, source_state, allow_dirty=False, config_base_dir=None
):
    """Verify source cleanliness and check config/design/source drift against ``results_root``."""
    if source_state["dirty"] and not allow_dirty:
        raise DriftError(
            "refusing to run on a dirty git source tree (commit {}); commit changes or pass "
            "--allow-dirty for qualification".format(source_state["commit"])
        )
    if config_base_dir is not None:
        verify_design_inputs(config, config_base_dir)

    root = Path(results_root)
    binding = root / "campaign.json"
    if binding.exists():
        if not binding.is_file() or binding.is_symlink():
            raise DriftError("campaign binding is not a regular file: {}".format(binding))
        bound = read_json(binding)
        bound_plan = bound.get("plan", {})
        if bound_plan.get("config_sha256") != plan["config_sha256"]:
            raise DriftError(
                "config SHA-256 drift against campaign root: bound {}, current {}".format(
                    bound_plan.get("config_sha256"), plan["config_sha256"]
                )
            )
        if bound_plan.get("design_version") != plan["design_version"]:
            raise DriftError(
                "design_version drift against campaign root: bound {!r}, current {!r}".format(
                    bound_plan.get("design_version"), plan["design_version"]
                )
            )
        if bound_plan.get("campaign_id") != plan["campaign_id"]:
            raise DriftError(
                "campaign_id drift against campaign root: bound {!r}, current {!r}".format(
                    bound_plan.get("campaign_id"), plan["campaign_id"]
                )
            )
        if encode(bound.get("config")) != encode(config):
            raise DriftError("campaign config content drifted from bound campaign.json")

    state_file = root / RUNNER_STATE_FILENAME
    if state_file.is_file():
        prior_state = read_json(state_file)
        if prior_state.get("config_sha256") and prior_state.get("config_sha256") != plan["config_sha256"]:
            raise DriftError("config_sha256 drifted from prior runner_state.json")
        if prior_state.get("design_version") and prior_state.get("design_version") != plan["design_version"]:
            raise DriftError("design_version drifted from prior runner_state.json")
        prior_source = prior_state.get("source")
        if isinstance(prior_source, dict):
            if prior_source.get("commit") != source_state["commit"]:
                raise DriftError(
                    "source commit drifted from campaign start: started at {}, current {}".format(
                        prior_source.get("commit"), source_state["commit"]
                    )
                )
            if prior_source.get("dirty") != source_state["dirty"]:
                raise DriftError(
                    "source dirty state drifted from campaign start: started dirty={}, current dirty={}".format(
                        prior_source.get("dirty"), source_state["dirty"]
                    )
                )

    attempts_dir = root / "attempts"
    if attempts_dir.is_dir():
        for summary_path in sorted(attempts_dir.glob("*/summary.json")):
            if summary_path.is_file():
                prior_summary = read_json(summary_path)
                if prior_summary.get("config_sha256") != plan["config_sha256"]:
                    raise DriftError("existing attempt summary config_sha256 drifted: {}".format(summary_path))
                if prior_summary.get("design_version") != plan["design_version"]:
                    raise DriftError("existing attempt summary design_version drifted: {}".format(summary_path))
                src = prior_summary.get("source", {})
                if src.get("commit") != source_state["commit"]:
                    raise DriftError(
                        "source commit drifted from existing attempt {}: {} vs {}".format(
                            summary_path.parent.name, src.get("commit"), source_state["commit"]
                        )
                    )


def build_completeness_summary(
    ledger,
    plan,
    results_root,
    status,
    stop_reason=None,
    reserve_bytes=DEFAULT_RESERVE_BYTES,
    allowance_bytes=DEFAULT_ALLOWANCE_BYTES,
    baseline_storage_bytes=0,
    disk_probe=None,
):
    """Build the live per-campaign completeness summary dictionary."""
    snapshot = ledger.snapshot()
    diag_required = ledger.diagnosis_required()

    planned = len(plan["order"])
    attempted = 0
    total_attempts = 0
    valid = 0
    outcomes = 0
    invalid = 0
    interrupted = 0
    failed = 0
    running = 0
    remaining = 0

    runs_by_state = {
        "planned": 0,
        "running": 0,
        "completed_valid": 0,
        "completed_with_outcomes": 0,
        "invalid_infrastructure": 0,
        "interrupted": 0,
        "failed": 0,
    }
    attempts_by_state = {
        "running": 0,
        "completed_valid": 0,
        "completed_with_outcomes": 0,
        "invalid_infrastructure": 0,
        "interrupted": 0,
        "failed": 0,
    }
    cells = {}
    for cell_def in plan["cells"]:
        cid = cell_def["cell_id"]
        cells[cid] = dict(
            cell_id=cid,
            planned=0,
            attempted=0,
            total_attempts=0,
            valid=0,
            outcomes=0,
            invalid=0,
            interrupted=0,
            failed=0,
            running=0,
            remaining=0,
        )

    run_to_cell = {r["run_id"]: r["cell"]["cell_id"] for r in plan["order"]}

    for row in snapshot:
        run_id = row["run_id"]
        state = row["state"]
        cid = run_to_cell[run_id]
        cell_entry = cells[cid]
        cell_entry["planned"] += 1
        runs_by_state[state] = runs_by_state.get(state, 0) + 1

        if not row["attempts"]:
            remaining += 1
            cell_entry["remaining"] += 1
        else:
            attempted += 1
            cell_entry["attempted"] += 1

        for att in row["attempts"]:
            total_attempts += 1
            cell_entry["total_attempts"] += 1
            rec = att["summary"]
            att_state = "running" if rec is None else rec["state"]
            attempts_by_state[att_state] = attempts_by_state.get(att_state, 0) + 1
            if att_state == "completed_valid":
                valid += 1
                cell_entry["valid"] += 1
            elif att_state == "completed_with_outcomes":
                outcomes += 1
                cell_entry["outcomes"] += 1
            elif att_state == "invalid_infrastructure":
                invalid += 1
                cell_entry["invalid"] += 1
            elif att_state == "interrupted":
                interrupted += 1
                cell_entry["interrupted"] += 1
            elif att_state == "failed":
                failed += 1
                cell_entry["failed"] += 1
            elif att_state == "running":
                running += 1
                cell_entry["running"] += 1

    disk_info = (
        disk_probe(results_root)
        if disk_probe is not None
        else default_disk_probe(results_root, baseline_storage_bytes)
    )
    storage_used_bytes = compute_storage_used(results_root, baseline_storage_bytes)
    attempt_storage = compute_attempt_storage(results_root)

    return dict(
        schema_version=SCHEMA_VERSION,
        record_type="campaign_completeness",
        campaign_id=plan["campaign_id"],
        design_version=plan["design_version"],
        config_sha256=plan["config_sha256"],
        purpose=plan["purpose"],
        status=status,
        stop_reason=stop_reason,
        diagnosis_required=diag_required,
        planned=planned,
        attempted=attempted,
        total_attempts=total_attempts,
        valid=valid,
        outcomes=outcomes,
        invalid=invalid,
        interrupted=interrupted,
        failed=failed,
        running=running,
        remaining=remaining,
        runs_by_state=runs_by_state,
        attempts_by_state=attempts_by_state,
        storage_used_bytes=storage_used_bytes,
        storage_used=storage_used_bytes,
        storage_by_attempt=attempt_storage,
        free_disk_bytes=int(disk_info["free_disk_bytes"]),
        reserve_bytes=int(reserve_bytes),
        allowance_bytes=int(allowance_bytes),
        cells=[cells[k] for k in sorted(cells)],
    )


def _cleanup_pending_files(directory):
    """Remove any leftover .pending-* staging files from a prior interrupted atomic write."""
    directory = Path(directory)
    if not directory.is_dir():
        return
    for item in list(directory.iterdir()):
        if item.name.startswith(".pending-") and item.is_file() and not item.is_symlink():
            try:
                item.unlink()
            except OSError:
                pass


class CampaignRunner:
    """Executes a frozen campaign plan safely, resumably, and in deterministic plan order."""

    def __init__(
        self,
        config,
        results_root,
        backend="mock",
        lock_path=None,
        resume=False,
        max_runs=None,
        dry_run=False,
        allow_dirty=False,
        diagnosis=None,
        reserve_bytes=DEFAULT_RESERVE_BYTES,
        allowance_bytes=DEFAULT_ALLOWANCE_BYTES,
        baseline_storage_bytes=0,
        disk_probe=None,
        health_checks=None,
        source_state=None,
        repo_dir=None,
        config_base_dir=None,
        classify_crashed_attempts=True,
        classify_signal_interruptions=True,
        freeze_log=None,
    ):
        if isinstance(config, (str, Path)):
            config_path = Path(config).resolve()
            self.config_base_dir = config_base_dir or config_path.parent
            self.config = load_config(config_path)
        else:
            self.config_base_dir = Path(config_base_dir).resolve() if config_base_dir else None
            self.config = validate_config(deepcopy(config))

        if max_runs is not None and (type(max_runs) is not int or max_runs <= 0):
            raise ValueError("max_runs must be a positive integer")

        self.plan = build_plan(self.config)
        self.results_root = Path(results_root).resolve()
        self.backend_name = backend if isinstance(backend, str) else "custom"
        self.backend = create_backend(backend) if not isinstance(backend, Backend) else backend
        self.lock_path = Path(lock_path).resolve() if lock_path is not None else default_lock_path()
        self.resume = bool(resume)
        self.max_runs = max_runs
        self.dry_run = bool(dry_run)
        self.allow_dirty = bool(allow_dirty)
        self.diagnosis = diagnosis
        self.reserve_bytes = int(reserve_bytes)
        self.allowance_bytes = int(allowance_bytes)
        self.baseline_storage_bytes = int(baseline_storage_bytes)
        self.disk_probe = disk_probe
        self.health_checks = list(health_checks or ())
        self.repo_dir = repo_dir
        self._explicit_source_state = deepcopy(source_state) if source_state is not None else None
        self.classify_crashed_attempts = bool(classify_crashed_attempts)
        self.classify_signal_interruptions = bool(classify_signal_interruptions)

        # Root runs /opt/trp/frozen, not this checkout; one campaign must not span two freezes.
        self.freeze_log = freeze_log if freeze_log is not None else (
            FREEZE_LOG if isinstance(self.backend, PilotBackend) else None)

        self._runs_by_id = {r["run_id"]: r for r in self.plan["order"]}
        self._cells_by_id = {c["cell_id"]: c for c in self.plan["cells"]}
        self._in_attempt = False
        self._received_signal = None

    def _source_state(self):
        if self._explicit_source_state is not None:
            return deepcopy(self._explicit_source_state)
        return inspect_source_state(self.repo_dir)

    def _source_record(self, src):
        dirty = bool(src["dirty"])
        return dict(
            commit=src["commit"],
            dirty=dirty,
            dirty_diff_path="dirty.diff" if dirty else None,
        )

    def _write_state(self, status, stop_reason, source_record, extra=None):
        if not self.results_root.is_dir():
            return
        payload = dict(
            schema_version=SCHEMA_VERSION,
            record_type="runner_state",
            campaign_id=self.plan["campaign_id"],
            design_version=self.plan["design_version"],
            config_sha256=self.plan["config_sha256"],
            purpose=self.plan["purpose"],
            status=status,
            stop_reason=stop_reason,
            source=source_record,
        )
        if extra:
            payload.update(extra)
        replace_json(self.results_root / RUNNER_STATE_FILENAME, payload)

    def _update_completeness(self, ledger, status, stop_reason=None):
        comp = build_completeness_summary(
            ledger,
            self.plan,
            self.results_root,
            status=status,
            stop_reason=stop_reason,
            reserve_bytes=self.reserve_bytes,
            allowance_bytes=self.allowance_bytes,
            baseline_storage_bytes=self.baseline_storage_bytes,
            disk_probe=self.disk_probe,
        )
        replace_json(self.results_root / COMPLETENESS_FILENAME, comp)
        return comp

    def _build_interrupted_summary(self, claim, attempt_dir, source_record, reason, failure_class):
        run = self._runs_by_id[claim["run_id"]]
        cell_def = self._cells_by_id[run["cell"]["cell_id"]]
        mode = cell_def["update_mode"]
        static = mode in ("static_a", "static_b")

        commands = []
        commands_file = attempt_dir / "commands.json"
        if commands_file.is_file():
            try:
                loaded = read_json(commands_file)
                if isinstance(loaded, dict) and isinstance(loaded.get("commands"), list):
                    commands = loaded["commands"]
            except (OSError, ValidationError):
                commands = []

        artifacts = []
        for path in sorted(p for p in attempt_dir.rglob("*") if p.is_file()):
            if path.name == "summary.json" or path.name.startswith(".pending-") or path.is_symlink():
                continue
            rel = str(path.relative_to(attempt_dir)).replace("\\", "/")
            try:
                artifacts.append(
                    dict(
                        kind="raw",
                        path=rel,
                        bytes=path.stat().st_size,
                        sha256=file_sha256(path),
                        analysis_version=None,
                        analysis_config_sha256=None,
                    )
                )
            except OSError:
                pass

        summary = dict(
            schema_version=SCHEMA_VERSION,
            record_type="summary",
            campaign_id=self.plan["campaign_id"],
            design_version=self.plan["design_version"],
            config_sha256=self.plan["config_sha256"],
            purpose=self.plan["purpose"],
            run_id=run["run_id"],
            attempt_id=claim["attempt_id"],
            cell=deepcopy(run["cell"]),
            source=deepcopy(source_record),
            state="interrupted",
            state_reason=reason,
            infrastructure_failure_class=failure_class,
            retry_of_attempt_id=claim["retry_of_attempt_id"],
            clock=None,
            host=dict(
                os=platform.system() or "Linux",
                kernel=platform.release() or None,
                architecture=platform.machine() or None,
                cpu_model=None,
                cpu_count=os.cpu_count() or 1,
                virtualization=None,
                docker_version=None,
                ovs_version=None,
                containernet_version=None,
                experiment_settings=dict(backend=self.backend_name),
            ),
            images=[],
            binaries=[],
            commands=commands,
            paths={
                name: (dict(nominal=deepcopy(params), calibration=None) if params is not None else None)
                for name, params in cell_def["paths"].items()
            },
            update=dict(
                mode=mode,
                requested_interruption_ms=cell_def["requested_interruption_ms"],
                readiness_offset_ns=None,
                pseudo_event_offset_ns=None,
                requested_offset_ns=None,
                control_start_offset_ns=None,
                control_end_offset_ns=None,
                observed_transition_start_offset_ns=None,
                observed_transition_end_offset_ns=None,
                observation_basis=None,
                path_verified=False if not static else None,
                evidence=[],
            ),
            health=None,
            completeness=[dict(component="workload", status="partial", reason=reason)],
            validation=dict(status="fail", eligibility="excluded", exclusion_reasons=[reason]),
            artifacts=artifacts,
            extensions=dict(reconciled=True),
        )
        return validate_summary(summary)

    def _reconcile_unfinished_attempts(self, ledger, source_record):
        """Reconcile any claim lacking summary.json on --resume. Never treats unsummarized attempts as complete."""
        reconciled = []
        snapshot = ledger.snapshot()
        for row in snapshot:
            if row["state"] != "running":
                continue
            last_entry = row["attempts"][-1]
            claim = last_entry["claim"]
            attempt_id = claim["attempt_id"]
            attempt_dir = ledger.attempt_directory(attempt_id)
            attempt_dir.mkdir(mode=0o700, exist_ok=True)
            _cleanup_pending_files(attempt_dir)
            sync_directory(attempt_dir.parent)

            # Ensure OwnershipLedger can inspect receipts if any were written before the crash.
            _ = OwnershipLedger(ledger, attempt_id)
            self.backend.reconcile(attempt_id, attempt_dir)

            if source_record.get("dirty") and source_record.get("dirty_diff_path"):
                diff_path = attempt_dir / source_record["dirty_diff_path"]
                if not diff_path.exists():
                    diff_path.write_text("# reconciled dirty tree\n", encoding="utf-8")

            failure_class = (
                "crash_recovery"
                if (self.classify_crashed_attempts and self.plan["max_infrastructure_retries"] > 0)
                else None
            )
            interrupted_summary = self._build_interrupted_summary(
                claim,
                attempt_dir,
                source_record,
                reason="unfinished attempt reconciled on resume (missing summary.json)",
                failure_class=failure_class,
            )
            ledger.finish(interrupted_summary)
            reconciled.append(attempt_id)
        return reconciled

    def _select_next_work(self, ledger, pending_diagnosis):
        """Determine the next (run_id, retry_of_attempt_id, stop_reason) in frozen plan order."""
        snapshot = ledger.snapshot()
        diag_needed = ledger.diagnosis_required()
        max_retries = self.plan["max_infrastructure_retries"]

        # Find the last run in plan order that has been attempted.
        attempted_rows = [row for row in snapshot if row["attempts"]]
        if attempted_rows:
            last_row = attempted_rows[-1]
            last_att = last_row["attempts"][-1]
            last_summary = last_att["summary"]
            last_claim = last_att["claim"]
            can_retry = AttemptLedger._can_retry(last_summary)
            if can_retry:
                if diag_needed and pending_diagnosis is None:
                    return None, None, "diagnosis_required"
                if len(last_row["attempts"]) <= max_retries:
                    return last_row["run_id"], last_claim["attempt_id"], None
                # Retry slots for this run are exhausted.
                if pending_diagnosis is None:
                    return None, None, "retry_budget_exhausted"

        if diag_needed and pending_diagnosis is None:
            return None, None, "diagnosis_required"

        for row in snapshot:
            if row["state"] == "planned":
                return row["run_id"], None, None

        return None, None, None

    def run(self):
        """Execute the campaign (or dry-run) and return ``CampaignRunResult``."""
        src = self._source_state()
        source_record = self._source_record(src)

        if self.dry_run:
            from .__main__ import describe

            if isinstance(self.backend, PilotBackend):
                self.backend.preflight()
            verify_campaign_integrity(
                self.config,
                self.plan,
                self.results_root,
                src,
                allow_dirty=self.allow_dirty,
                config_base_dir=self.config_base_dir,
            )
            return CampaignRunResult(
                status="dry_run",
                stop_reason=None,
                dry_run=True,
                campaign_id=self.plan["campaign_id"],
                design_version=self.plan["design_version"],
                config_sha256=self.plan["config_sha256"],
                results_root=str(self.results_root),
                backend=self.backend_name,
                planned_runs=len(self.plan["order"]),
                description=describe(self.plan),
                executed_attempts=[],
                reconciled_attempts=[],
                completeness=None,
            )

        self.lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with ExperimentLock(self.lock_path) as lock:
            binding_exists = (self.results_root / "campaign.json").exists()
            if binding_exists and not self.resume:
                raise RunnerError(
                    "campaign root already exists at {}; pass --resume to continue without overwriting".format(
                        self.results_root
                    )
                )

            if self.resume and self.results_root.is_dir():
                _cleanup_pending_files(self.results_root)

            if not self.resume:
                preflight_info = self.backend.preflight()

            try:
                verify_campaign_integrity(
                    self.config,
                    self.plan,
                    self.results_root,
                    src,
                    allow_dirty=self.allow_dirty,
                    config_base_dir=self.config_base_dir,
                )
            except DriftError as exc:
                if binding_exists:
                    state_path = self.results_root / RUNNER_STATE_FILENAME
                    if state_path.is_file():
                        prior = read_json(state_path)
                        prior["status"] = "stopped"
                        prior["stop_reason"] = "drift"
                        prior["error"] = str(exc)
                        replace_json(state_path, prior)
                    else:
                        bound_doc = read_json(self.results_root / "campaign.json")
                        bound_plan = bound_doc.get("plan", self.plan)
                        replace_json(
                            state_path,
                            dict(
                                schema_version=SCHEMA_VERSION,
                                record_type="runner_state",
                                campaign_id=bound_plan.get("campaign_id", self.plan["campaign_id"]),
                                design_version=bound_plan.get("design_version", self.plan["design_version"]),
                                config_sha256=bound_plan.get("config_sha256", self.plan["config_sha256"]),
                                purpose=bound_plan.get("purpose", self.plan["purpose"]),
                                status="stopped",
                                stop_reason="drift",
                                error=str(exc),
                            ),
                        )
                raise

            try:
                ledger = AttemptLedger(self.results_root, self.config, lock)
            except LedgerConflict as exc:
                if "differs from immutable binding" in str(exc):
                    self._write_state("stopped", "drift", source_record, extra=dict(error=str(exc)))
                    raise DriftError(str(exc)) from exc
                raise

            self.backend.bind_ledger(ledger)
            reconciled_attempts = []
            if self.resume:
                reconciled_attempts = self._reconcile_unfinished_attempts(ledger, source_record)
                preflight_info = self.backend.preflight()

            frozen = frozen_code_marker(self.freeze_log) if self.freeze_log is not None else None
            self._write_state("running", None, source_record, extra=dict(preflight=preflight_info, frozen_code=frozen))
            completeness = self._update_completeness(ledger, status="running", stop_reason=None)

            executed_attempts = []
            runs_started_this_session = set()
            pending_diagnosis = self.diagnosis
            status = "completed"
            stop_reason = None

            # Install SIGINT and SIGTERM handlers if running on the main thread.
            is_main_thread = threading.current_thread() is threading.main_thread()
            old_sigint = old_sigterm = None

            def _handle_signal(signum, _frame):
                self._received_signal = signum
                if self._in_attempt:
                    raise _SignalInterrupt(signum)

            if is_main_thread:
                old_sigint = signal.getsignal(signal.SIGINT)
                old_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGINT, _handle_signal)
                signal.signal(signal.SIGTERM, _handle_signal)

            try:
                while True:
                    if self._received_signal is not None:
                        sig_err = _SignalInterrupt(self._received_signal)
                        status = "interrupted"
                        stop_reason = "signal:{}".format(sig_err.signal_name)
                        break

                    # A freeze between attempts swaps root code under the campaign; the
                    # attempt just finished may have run on either tree.
                    if self.freeze_log is not None and frozen_code_marker(self.freeze_log) != frozen:
                        status, stop_reason = "stopped", "frozen_code_changed"
                        break

                    run_id, retry_of, halt_reason = self._select_next_work(ledger, pending_diagnosis)
                    if halt_reason is not None:
                        status = "stopped"
                        stop_reason = halt_reason
                        break
                    if run_id is None:
                        status = "completed"
                        stop_reason = None
                        break

                    if (
                        self.max_runs is not None
                        and run_id not in runs_started_this_session
                        and len(runs_started_this_session) >= self.max_runs
                    ):
                        status = "stopped"
                        stop_reason = "max_runs_reached"
                        break

                    run_entry = self._runs_by_id[run_id]
                    cell_def = self._cells_by_id[run_entry["cell"]["cell_id"]]
                    cell_storage_bound = cell_def["cost"]["storage_bytes"]

                    # Pre-run guards: disk reserve + project allowance + host health checks.
                    try:
                        check_disk_guard(
                            self.results_root,
                            cell_storage_bound,
                            reserve_bytes=self.reserve_bytes,
                            allowance_bytes=self.allowance_bytes,
                            baseline_storage_bytes=self.baseline_storage_bytes,
                            disk_probe=self.disk_probe,
                            backend=self.backend,
                            next_run_id=run_id,
                        )
                        run_host_health_checks(self.results_root, self.health_checks)
                    except DiskGuardError as exc:
                        status = "stopped"
                        stop_reason = "disk_guard"
                        self._write_state("stopped", "disk_guard", source_record, extra=dict(error=str(exc)))
                        completeness = self._update_completeness(ledger, status="stopped", stop_reason="disk_guard")
                        break
                    except HealthCheckError as exc:
                        status = "stopped"
                        stop_reason = "health_guard"
                        self._write_state("stopped", "health_guard", source_record, extra=dict(error=str(exc)))
                        completeness = self._update_completeness(ledger, status="stopped", stop_reason="health_guard")
                        break

                    claim_diag = pending_diagnosis if ledger.diagnosis_required() else None
                    claim = ledger.begin(run_id, retry_of=retry_of, diagnosis=claim_diag)
                    pending_diagnosis = None
                    runs_started_this_session.add(run_id)

                    attempt_id = claim["attempt_id"]
                    attempt_dir = ledger.attempt_directory(attempt_id)
                    _ = OwnershipLedger(ledger, attempt_id)

                    origin_shift_ns = SETUP_ALLOWANCE_NS if isinstance(self.backend, PilotBackend) else -1_000_000
                    monotonic_origin_ns = max(1, time.clock_gettime_ns(time.CLOCK_MONOTONIC) + origin_shift_ns)
                    epoch_origin_ns = time.time_ns() + origin_shift_ns
                    clock_record = dict(
                        monotonic_origin_ns=monotonic_origin_ns,
                        epoch_origin_ns=epoch_origin_ns,
                        correlation_uncertainty_ns=1_000_000,
                        synchronization="host CLOCK_MONOTONIC paired with CLOCK_REALTIME and shifted to the workload origin",
                    )
                    workload_plan = build_workload_plan(
                        claim, run_entry, cell_def, monotonic_origin_ns=monotonic_origin_ns
                    )
                    commands, worker_plan_paths = build_endpoint_commands(
                        run_entry["cell"]["stack"], workload_plan
                    )
                    materialize_attempt_inputs(
                        attempt_dir,
                        workload_plan,
                        commands,
                        source_record,
                        diff_text=src.get("diff_text", ""),
                    )
                    run_spec = build_run_spec(
                        self.plan,
                        claim,
                        run_entry,
                        cell_def,
                        source_record,
                        clock_record,
                        workload_plan,
                        worker_plan_paths,
                        commands,
                    )

                    self._update_completeness(ledger, status="running", stop_reason=None)

                    try:
                        self._in_attempt = True
                        raw_summary = self.backend.run_attempt(run_spec, attempt_dir)
                        self._in_attempt = False
                    except _SignalInterrupt as sig_exc:
                        self._in_attempt = False
                        self.backend.teardown(attempt_id, attempt_dir)
                        sig_class = (
                            "signal_interrupted"
                            if (self.classify_signal_interruptions and self.plan["max_infrastructure_retries"] > 0)
                            else None
                        )
                        interrupted_summary = self._build_interrupted_summary(
                            claim,
                            attempt_dir,
                            source_record,
                            reason="interrupted by signal {}".format(sig_exc.signal_name),
                            failure_class=sig_class,
                        )
                        ledger.finish(interrupted_summary)
                        executed_attempts.append(
                            dict(
                                run_id=run_id,
                                attempt_id=attempt_id,
                                state="interrupted",
                                category="interrupted",
                            )
                        )
                        status = "interrupted"
                        stop_reason = "signal:{}".format(sig_exc.signal_name)
                        break
                    except SimulatedCrashError:
                        self._in_attempt = False
                        # Leave the claim without summary.json to simulate an abrupt process crash mid-attempt.
                        raise
                    except BaseException:
                        self._in_attempt = False
                        self.backend.teardown(attempt_id, attempt_dir)
                        raise

                    # A late signal must not discard evidence that root recovery failed.
                    recovery_failed = raw_summary.get("extensions", {}).get("root_recovery_failed") is True
                    if (self._received_signal is not None and not recovery_failed
                            and not (attempt_dir / "summary.json").is_file()):
                        sig_exc = _SignalInterrupt(self._received_signal)
                        self.backend.teardown(attempt_id, attempt_dir)
                        sig_class = (
                            "signal_interrupted"
                            if (self.classify_signal_interruptions and self.plan["max_infrastructure_retries"] > 0)
                            else None
                        )
                        interrupted_summary = self._build_interrupted_summary(
                            claim,
                            attempt_dir,
                            source_record,
                            reason="interrupted by signal {}".format(sig_exc.signal_name),
                            failure_class=sig_class,
                        )
                        ledger.finish(interrupted_summary)
                        executed_attempts.append(
                            dict(
                                run_id=run_id,
                                attempt_id=attempt_id,
                                state="interrupted",
                                category="interrupted",
                            )
                        )
                        status = "interrupted"
                        stop_reason = "signal:{}".format(sig_exc.signal_name)
                        break

                    validated_summary, classification = classify_attempt_outcome(raw_summary, attempt_dir)
                    ledger.finish(validated_summary)
                    executed_attempts.append(
                        dict(
                            run_id=run_id,
                            attempt_id=attempt_id,
                            attempt_number=claim["attempt_number"],
                            state=validated_summary["state"],
                            category=classification["category"],
                            retryable=classification["retryable"],
                        )
                    )
                    completeness = self._update_completeness(ledger, status="running", stop_reason=None)

                    if recovery_failed:
                        status, stop_reason = "stopped", "diagnosis_required"
                        break
                    if self._received_signal is not None:
                        sig_exc = _SignalInterrupt(self._received_signal)
                        self.backend.teardown(attempt_id, attempt_dir)
                        status = "interrupted"
                        stop_reason = "signal:{}".format(sig_exc.signal_name)
                        break

                completeness = self._update_completeness(ledger, status=status, stop_reason=stop_reason)
                self._write_state(
                    status,
                    stop_reason,
                    source_record,
                    extra=dict(
                        diagnosis_required=completeness["diagnosis_required"],
                        frozen_code=frozen,
                        executed_attempts=len(executed_attempts),
                        reconciled_attempts=reconciled_attempts,
                    ),
                )
            finally:
                if is_main_thread:
                    if old_sigint is not None:
                        signal.signal(signal.SIGINT, old_sigint)
                    if old_sigterm is not None:
                        signal.signal(signal.SIGTERM, old_sigterm)

            return CampaignRunResult(
                status=status,
                stop_reason=stop_reason,
                dry_run=False,
                campaign_id=self.plan["campaign_id"],
                design_version=self.plan["design_version"],
                config_sha256=self.plan["config_sha256"],
                results_root=str(self.results_root),
                backend=self.backend_name,
                executed_attempts=executed_attempts,
                reconciled_attempts=reconciled_attempts,
                completeness=completeness,
            )


def run_campaign(config, results_root, backend="mock", **kwargs):
    """Convenience entry point to construct a ``CampaignRunner`` and execute it."""
    runner = CampaignRunner(config=config, results_root=results_root, backend=backend, **kwargs)
    return runner.run()
