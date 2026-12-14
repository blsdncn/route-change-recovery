"""Abstract backend contract and RunSpec definition for the campaign executor."""

import abc
from copy import deepcopy

from ..schema import (
    ALL_PATH_CASES, IDENTITY, MODES, PATH_CASES, STACKS, WORKLOADS, clock as validate_clock,
    command as validate_command, source as validate_source, validate_cell, validate_path_params,
)
from ..validation import (
    array, count, enum, ident, mapping, nonnegative, nullable, positive_count, relative_path, require,
    sha256, shape, text,
)

PILOT_INTEGRATION_TASK = "P2-RUNNER-INTEGRATION (Phase 2 Containernet runner-integration task after GA-FIX)"

_seeds = shape(workload_seed=count, order_seed=count)
_cost = shape(runtime_s=positive_count, storage_bytes=count)
_paths = shape(a=validate_path_params, b=nullable(validate_path_params))


def _object_path(value, path):
    text(value, path)
    require(value.startswith("/") and not value.startswith("//") and ".." not in value.split("/"),
            path, "expected an origin-form object path without traversal")


_object_spec = shape(path=_object_path, bytes=positive_count, sha256=sha256)
_session_plan = shape(
    session_id=ident, phase_ns=count, requests=array(ident, 1), think_times_ns=array(count),
)
_workload_plan_fields = dict(
    identity=shape(**IDENTITY), workload=enum(*WORKLOADS), session_count=positive_count,
    monotonic_origin_ns=count, start_offset_ns=count, observation_end_offset_ns=positive_count,
    connect_timeout_ns=positive_count, request_timeout_ns=positive_count, progress_interval_ns=positive_count,
    seed=count, draw_algorithm=text, phase_distribution=text, think_distribution=nullable(text),
    objects=mapping(_object_spec), sessions=array(_session_plan, 1),
)
_workload_plan = shape(**_workload_plan_fields)
_pageload_workload_plan = shape(
    pages=array(shape(page_id=ident, start_offset_ns=count, waves=array(shape(
        wave=text, barrier=nullable(shape(after_wave=text, types=array(text, 1))),
        objects=array(shape(object_id=ident, path=_object_path, bytes=positive_count, sha256=sha256, type=text), 1),
    ), 3)), 1),
    object_timeout_ns=positive_count,
    readiness_end_offset_ns=positive_count,
    **_workload_plan_fields,
)

_run_spec_shape = shape(
    identity=shape(**IDENTITY), campaign_id=ident, design_version=ident,
    purpose=enum("qualification", "collection", "dev", "preregistered_dev"), config_sha256=sha256,
    run_id=ident, attempt_id=ident, attempt_number=positive_count, retry_of_attempt_id=nullable(ident),
    cell=validate_cell, cell_id=ident, condition_id=ident,
    stack=enum(*STACKS), workload=enum(*WORKLOADS), path_case=enum(*ALL_PATH_CASES), update_mode=enum(*MODES),
    block_id=ident, repetition=positive_count, seeds=_seeds, workload_seed=count, order_seed=count,
    paths=_paths, requested_interruption_ms=nullable(nonnegative), controls=mapping(ident), cost=_cost,
    source=validate_source, clock=validate_clock,
    workload_plan=lambda value, path: validate_workload_plan(value, path),
    worker_plan_paths=mapping(relative_path), commands=array(validate_command, 1),
)


class RunSpec(dict):
    """Frozen specification for a single attempt passed to ``backend.run_attempt(run_spec, attempt_dir)``.

    Inherits from ``dict`` for JSON serialization and key indexing (``run_spec["cell"]``)
    while also supporting attribute access (``run_spec.cell``).
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError("RunSpec has no field {!r}".format(name)) from exc

    def copy(self):
        return RunSpec(deepcopy(dict(self)))


def validate_workload_plan(plan, path="workload_plan"):
    has_pages = isinstance(plan, dict) and (
        "pages" in plan or "object_timeout_ns" in plan or "readiness_end_offset_ns" in plan
    )
    if has_pages:
        require(plan.get("workload") == "pageload", path, "pageload fields require workload='pageload'")
    (_pageload_workload_plan if has_pages else _workload_plan)(plan, path)
    require(plan["start_offset_ns"] < plan["observation_end_offset_ns"], path,
            "start_offset_ns must precede observation_end_offset_ns")
    require(plan["progress_interval_ns"] <= 25_000_000, path + ".progress_interval_ns",
            "progress_interval_ns must be <= 25,000,000 ns")
    bulk = plan["workload"] == "bulk"
    require((plan["think_distribution"] is None) == bulk, path + ".think_distribution",
            "think_distribution must be null for bulk and non-null for sparse/pageload")
    if has_pages:
        from ..pageload import validate_pageload_plan
        validate_pageload_plan(plan, path)
    require(len(plan["sessions"]) == plan["session_count"], path + ".session_count",
            "session_count must equal len(sessions)")
    seen = set()
    for s in plan["sessions"]:
        sid = s["session_id"]
        require(sid not in seen, path + ".sessions", "duplicate session_id {!r}".format(sid))
        seen.add(sid)
        require(plan["start_offset_ns"] + s["phase_ns"] < plan["observation_end_offset_ns"],
                path + ".sessions", "nominal session start must precede observation_end_offset_ns")
        require(len(s["requests"]) == 1 if bulk else len(s["requests"]) >= 2,
                path + ".sessions", "bulk requires 1 request per session; sparse requires >= 2")
        require(len(s["think_times_ns"]) == len(s["requests"]) - 1,
                path + ".sessions", "think_times_ns length must be len(requests) - 1")
        require(all(obj_id in plan["objects"] for obj_id in s["requests"]),
                path + ".sessions", "request references unknown object ID")
    return plan


def validate_run_spec(run_spec, path="run_spec"):
    raw = dict(run_spec) if isinstance(run_spec, dict) else run_spec
    _run_spec_shape(raw, path)
    validate_workload_plan(raw["workload_plan"], path + ".workload_plan")
    cell = raw["cell"]
    for key in ("cell_id", "condition_id", "stack", "workload", "path_case", "update_mode",
                "block_id", "repetition", "workload_seed", "order_seed"):
        require(raw[key] == cell[key], "{}.{}".format(path, key), "does not match cell." + key)
    require(raw["seeds"] == dict(workload_seed=cell["workload_seed"], order_seed=cell["order_seed"]),
            path + ".seeds", "does not match cell seeds")
    require(raw["workload_plan"]["identity"] == raw["identity"],
            path + ".workload_plan.identity", "does not match run_spec.identity")
    return RunSpec(raw)


class Backend(abc.ABC):
    """Narrow testbed execution interface used by the campaign executor core.

    Implementations:
    - ``MockBackend`` (`trp/backends/mock.py`): deterministic synthetic execution and
      fault injection for non-privileged testing and dry qualification of the pipeline.
    - ``PilotBackend`` (`trp/backends/pilot.py`): one fresh Containernet fabric per
      attempt behind an injected root launch boundary.
    """

    def bind_ledger(self, ledger):
        """Receive the lock-holding ``AttemptLedger`` once, before any attempt hook runs."""

    @abc.abstractmethod
    def preflight(self):
        """Run read-only backend preflight checks under the ExperimentLock before attempts start.

        Returns:
            dict or None: Optional host/environment metadata dictionary.
        """

    @abc.abstractmethod
    def run_attempt(self, run_spec, attempt_dir):
        """Execute a single claimed attempt and write raw evidence under ``attempt_dir``.

        Parameters:
            run_spec (RunSpec): Validated attempt specification containing ``cell``,
                ``path_case``, ``update_mode``, ``seeds``, ``paths``, ``clock``,
                ``source``, ``commands``, and ``workload_plan``.
            attempt_dir (Path): Exclusive directory for this attempt (`attempts/<attempt_id>/`).
                The executor materializes `plan.json`, `plans/<session_id>.plan.json`, and
                `commands.json` into ``attempt_dir`` prior to invoking ``run_attempt``.

        Returns:
            dict: A schema-v1 attempt summary dictionary (which the executor validates
            via ``trp.schema.validate_summary`` and classifies under Spec §9.5 before
            committing through ``AttemptLedger.finish``).
        """

    @abc.abstractmethod
    def reconcile(self, attempt_id=None, attempt_dir=None):
        """Reconcile and clean up live resources from an unfinished attempt during ``--resume``.

        Called under the ``ExperimentLock`` before finalizing an attempt that has a
        claim in ``claims/`` but no ``summary.json`` in ``attempts/<attempt_id>/``.
        """

    @abc.abstractmethod
    def teardown(self, attempt_id=None, attempt_dir=None):
        """Tear down any live backend resources for the current attempt or session.

        Called when an attempt is interrupted by ``SIGINT``/``SIGTERM`` or an unhandled
        error, and at session exit. Must be safe and idempotent.
        """
