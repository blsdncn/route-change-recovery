"""Containernet PilotBackend: one fresh fabric per attempt behind a root launch boundary.

The backend owns the attempt's OwnershipLedger, the request it hands to the
in-container driver (``pilot_attempt.py``), failure classification, the
coordinator event stream and the summary. Root-only work (Docker, OVS, veths)
stays behind ``launcher``; nothing here runs privileged commands itself.

Launch boundary (``launcher``) duck type:

``inventory()``
    Verified list of live project-scoped resources (any owner), each
    ``{kind, locator, native_id, owner_token}``; ``owner_token`` is
    ``"trp:<attempt_id>"`` only when the object's generation-specific marker
    (Docker labels, veth MAC/alias, OVS alias) names that attempt.
``launch(attempt_id, attempt_dir, ownership)``
    Start the root contract for ``attempt_dir/pilot_request.json``. Verify
    each receipt against a pre-launch inventory and an independently
    inspected post-creation inventory.
    Copy the driver's outputs (``OUTPUTS``) to the same relative paths under
    ``attempt_dir``. Return an optional dict (``images``: schema image records).
    Raise ``LaunchError(failure_class, reason)`` for classified failures.
``remove(resource)``
    Delete exactly that receipted generation after revalidating its identity.
"""

from copy import deepcopy
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess

from ..campaign import build_plan, validate_config
from ..ledger import LedgerConflict
from ..ownership import OwnershipLedger, assert_available
from ..schema import (
    IDENTITY, MODES, PATH_CASES, SCHEMA_VERSION, STACKS, WORKLOADS, EventWriter, ValidationError,
    command as validate_command, record_identity, validate_condition, validate_path_params, validate_summary,
)
from ..storage import publish_json, read_json, replace_json, sync_directory
from ..tc_samples import EGRESS_ROOT, load_tc_samples
from ..validation import array, enum, nonnegative, nullable, positive_count, require, shape, text
from .base import PILOT_INTEGRATION_TASK, Backend, RunSpec, validate_run_spec, validate_workload_plan
from .mock import MockBackend

# Backend-assigned infrastructure_failure_class values. The runner adds its own
# corrupt_event_stream, crash_recovery and signal_interrupted. Scientific outcomes
# (timeouts or errors after readiness) are never classes; the runner records them
# as completed_with_outcomes.
FAILURE_CLASSES = (
    "container_start",    # controller/endpoint containers or fabric did not come up
    "ovs_flow_install",   # base rules, initial path, transition or path verification
    "readiness_timeout",  # cohort never reached readiness with post-transition headroom
    "capture_loss",       # tc telemetry, worker event stream or control record missing
    "endpoint_failure",   # fixtures, server or adapter outside the exit contract
    "unclean_teardown",   # owned resources not verifiably absent (also pre-launch occupancy)
    "host_health",        # host health snapshot failed around the attempt
)
# PROVISIONAL timing (Gate B freezes): transition at readiness + delay, and the
# cohort must be ready early enough to leave the window before the hard stop.
SETUP_ALLOWANCE_NS = 20_000_000_000
TRANSITION_DELAY_NS = 3_000_000_000
POST_TRANSITION_WINDOW_NS = 3_000_000_000
DRAIN_GRACE_NS = 2_000_000_000
REQUEST_VERSION = 1
ADAPTER_STACKS = {
    "tcp_tls": "tcp",
    "quiche": "quiche",
    "mvfst": "mvfst",
}
# Image tag prefixes produced by `trp-dev-docker build <tcp|quiche|mvfst> <sha>`.
ENDPOINT_IMAGES = {
    "tcp_tls": "trp-tcp",
    "quiche": "trp-quiche",
    "mvfst": "trp-mvfst",
}
ADAPTER_TAG = re.compile(r"trp-(tcp|quiche|mvfst):([0-9a-f]{12})\Z")
OUTPUTS = ("control.json", "tc_samples.jsonl", "events", "forwarding", "logs")
_STATIC = ("static_a", "static_b")
_PATHS = shape(a=validate_path_params, b=nullable(validate_path_params))
_REQUEST_SHAPE = shape(
    request_version=enum(REQUEST_VERSION),
    identity=shape(**IDENTITY),
    stack=enum(*STACKS),
    workload=enum(*WORKLOADS),
    path_case=enum(*PATH_CASES),
    update_mode=enum(*MODES),
    requested_interruption_ms=nullable(nonnegative),
    paths=_PATHS,
    endpoint_image=text,
    workload_plan=validate_workload_plan,
    commands=array(validate_command, 1),
    transition_delay_ns=positive_count,
    post_transition_window_ns=positive_count,
    drain_grace_ns=positive_count,
)


class LaunchError(RuntimeError):
    """A classified infrastructure failure raised by the launch boundary."""

    def __init__(self, failure_class, reason):
        if failure_class not in FAILURE_CLASSES:
            raise ValueError("unknown infrastructure failure class {!r}".format(failure_class))
        super().__init__(reason)
        self.failure_class = failure_class


def endpoint_image(stack, commit=None, locks_path=None):
    """Resolve the `trp-<stack>:<sha12>` tag from the frozen manifest or source commit."""
    prefix = ENDPOINT_IMAGES[stack]
    path = Path(locks_path) if locks_path is not None else Path(__file__).resolve().parents[2] / "ops/images.lock.json"
    if path.is_file():
        try:
            adapters = read_json(path).get("adapters") or {}
            entry = adapters.get(stack)
            if isinstance(entry, dict):
                if entry.get("tag"):
                    return entry["tag"]
                if entry.get("commit"):
                    return "{}:{}".format(prefix, entry["commit"][:12])
        except (OSError, ValueError):
            pass
    if not commit or len(commit) < 12 or not re.fullmatch(r"[0-9a-f]{12,40}", commit):
        raise ValueError("cannot derive adapter image tag for {} from commit {!r}".format(stack, commit))
    return "{}:{}".format(prefix, commit[:12])


def build_request(spec):
    """The JSON the in-container driver reads; no host paths or credentials."""
    commit = (spec.get("source") or {}).get("commit")
    return dict(
        request_version=REQUEST_VERSION, identity=spec["identity"], stack=spec["stack"],
        workload=spec["workload"], path_case=spec["path_case"], update_mode=spec["update_mode"],
        requested_interruption_ms=spec["requested_interruption_ms"], paths=spec["paths"],
        endpoint_image=endpoint_image(spec["stack"], commit), workload_plan=spec["workload_plan"],
        commands=spec["commands"], transition_delay_ns=TRANSITION_DELAY_NS,
        post_transition_window_ns=POST_TRANSITION_WINDOW_NS, drain_grace_ns=DRAIN_GRACE_NS,
    )


def validate_attempt_request(request, bound=None, claim=None):
    """Strictly validate an attempt request against the schema and frozen builders."""
    _REQUEST_SHAPE(request, "request")
    stack, mode, case = request["stack"], request["update_mode"], request["path_case"]
    validate_condition(case, mode, "request")
    require((request["paths"]["b"] is None) == (case == "source"),
            "request.paths.b", "destination parameters required except for source-only runs")
    ms = request["requested_interruption_ms"]
    if mode in _STATIC:
        require(ms is None, "request.requested_interruption_ms", "not applicable to a static control")
    elif mode == "update_no_interruption":
        require(ms == 0, "request.requested_interruption_ms", "must be 0 for update_no_interruption")
    else:
        require(ms is not None and ms > 0, "request.requested_interruption_ms",
                "must be > 0 for update_with_interruption")
    plan = request["workload_plan"]
    require(plan["identity"] == request["identity"], "request.workload_plan.identity", "does not match request.identity")
    require(plan["workload"] == request["workload"], "request.workload_plan.workload", "does not match request.workload")
    match = ADAPTER_TAG.fullmatch(request["endpoint_image"])
    require(match is not None and match.group(1) == ADAPTER_STACKS[stack],
            "request.endpoint_image", "expected {}:<12-hex-sha>".format(ENDPOINT_IMAGES[stack]))
    from ..runner import build_endpoint_commands, build_workload_plan
    expected_commands, worker_plan_paths = build_endpoint_commands(stack, plan)
    require(request["commands"] == expected_commands,
            "request.commands", "commands must match frozen build_endpoint_commands")
    if bound is not None or claim is not None:
        require(isinstance(bound, dict) and isinstance(claim, dict), "request", "missing campaign binding or claim")
        require(record_identity(claim) == request["identity"], "request.identity", "does not match claim identity")
        campaign_plan = build_plan(validate_config(deepcopy(bound.get("config"))))
        require(bound.get("plan") == campaign_plan, "campaign.plan", "does not match bound config")
        runs = {r["run_id"]: r for r in campaign_plan["order"]}
        cells = {c["cell_id"]: c for c in campaign_plan["cells"]}
        require(claim["run_id"] in runs, "claim.run_id", "unknown run_id in campaign plan")
        run_entry = runs[claim["run_id"]]
        cell = deepcopy(run_entry["cell"])
        cell_def = cells[cell["cell_id"]]
        require(plan == build_workload_plan(claim, run_entry, cell_def, monotonic_origin_ns=plan["monotonic_origin_ns"]),
                "request.workload_plan", "must match frozen build_workload_plan")
        for key, expected in (("transition_delay_ns", TRANSITION_DELAY_NS),
                              ("post_transition_window_ns", POST_TRANSITION_WINDOW_NS),
                              ("drain_grace_ns", DRAIN_GRACE_NS)):
            require(request[key] == expected, "request." + key, "must match frozen timing")
        spec = validate_run_spec(RunSpec(
            identity=deepcopy(request["identity"]),
            campaign_id=campaign_plan["campaign_id"],
            design_version=campaign_plan["design_version"],
            purpose=campaign_plan["purpose"],
            config_sha256=campaign_plan["config_sha256"],
            run_id=claim["run_id"],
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
            paths=deepcopy(request["paths"]),
            requested_interruption_ms=request["requested_interruption_ms"],
            controls=deepcopy(cell_def["controls"]),
            cost=deepcopy(cell_def["cost"]),
            source=dict(commit=match.group(2) + "0" * 28, dirty=False, dirty_diff_path=None),
            clock=dict(monotonic_origin_ns=plan["monotonic_origin_ns"], epoch_origin_ns=1,
                       correlation_uncertainty_ns=None, synchronization="validated"),
            workload_plan=deepcopy(plan),
            worker_plan_paths=worker_plan_paths,
            commands=deepcopy(request["commands"]),
        ))
        require(request["paths"] == cell_def["paths"], "request.paths", "does not match cell paths")
        require(request["requested_interruption_ms"] == cell_def["requested_interruption_ms"],
                "request.requested_interruption_ms", "does not match cell requested_interruption_ms")
        require((request["stack"], request["workload"], request["path_case"], request["update_mode"]) ==
                (spec["stack"], spec["workload"], spec["path_case"], spec["update_mode"]),
                "request", "does not match planned cell coordinates")
    return request


def _copy_result_outputs(result_dir, attempt_dir):
    """Copy only driver evidence, without replacing existing attempt artifacts."""
    def copy_file(src, dst):
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return
            try:
                fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                return
            with os.fdopen(fd, "wb") as target:
                shutil.copyfileobj(source, target)
                target.flush()
                os.fsync(target.fileno())

    for name in OUTPUTS:
        src, dst = result_dir / name, attempt_dir / name
        if src.is_symlink():
            continue
        if src.is_dir():
            dst.mkdir(mode=0o700, exist_ok=True)
            if dst.is_symlink():
                raise OSError("refusing symlinked output directory: {}".format(dst))
            for child in sorted(src.iterdir()):
                if not child.is_symlink() and child.is_file():
                    copy_file(child, dst / child.name)
        elif src.is_file():
            copy_file(src, dst)
    sync_directory(attempt_dir)


class RecoveryError(LaunchError):
    """Root could not verify teardown; do not retry without diagnosis."""

    def __init__(self, reason):
        super().__init__("unclean_teardown", reason)


class RootLauncher:
    """Default root launch boundary driving `pilot-run attempt` over a line-JSON stdio handshake."""

    NEXT_ATTEMPT = "next_attempt.json"
    CAMPAIGN_PARENT = Path.home() / "trp-campaigns"
    DEFAULT_WRAPPER = "/usr/local/sbin/pilot-run"

    def __init__(self, wrapper=None, spawn=None, inventory_fn=None,
                 remove_fn=None, ack_policy=None, recover_fn=None):
        self.wrapper = Path(self.DEFAULT_WRAPPER if wrapper is None else wrapper)
        self._spawn = spawn
        self._inventory_fn = inventory_fn
        self._remove_fn = remove_fn
        self.ack_policy = ack_policy
        self._recover_fn = recover_fn
        self._live = []

    def _ensure_installed(self, operation):
        if (self._spawn is None and self._inventory_fn is None and
                self._recover_fn is None and not self.wrapper.is_file()):
            raise NotImplementedError(
                "PilotBackend.{}() needs {} installed on the host ({}).".format(
                    operation, self.wrapper, PILOT_INTEGRATION_TASK))

    def inventory(self):
        self._ensure_installed("preflight")
        if self._inventory_fn is not None:
            self._live = deepcopy(list(self._inventory_fn()))
        return deepcopy(self._live)

    def remove(self, resource):
        self._ensure_installed("remove")
        if self._remove_fn is not None:
            self._remove_fn(deepcopy(resource))
        self._live = [o for o in self._live
                      if (o["kind"], o["locator"]) != (resource["kind"], resource["locator"])]

    def _default_recover(self):
        if os.geteuid() == 0:
            raise LaunchError("unclean_teardown", "the campaign runner must run unprivileged")
        cmd = ["sudo", "-n", str(self.wrapper), "recover"]
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if proc.returncode:
            raise LaunchError("unclean_teardown",
                              proc.stderr.strip() or proc.stdout.strip() or
                              "pilot-run recover exited {}".format(proc.returncode))

    def recover(self):
        self._ensure_installed("reconcile")
        (self._recover_fn or self._default_recover)()
        if self._inventory_fn is not None:
            self._live = deepcopy(list(self._inventory_fn()))
        else:
            self._live = []

    def _recover_or_stop(self, launch_error=None):
        try:
            self.recover()
        except (LaunchError, OSError, subprocess.SubprocessError) as error:
            reason = "pilot-run recover could not verify teardown: {}".format(error)
            if launch_error is not None:
                reason += " (launch: {})".format(launch_error)
            raise RecoveryError(reason) from error

    @staticmethod
    def _send_ack(stream, locator, ok):
        if stream is None:
            return
        try:
            stream.write(json.dumps(dict(ack=locator, ok=bool(ok)), sort_keys=True) + "\n")
            stream.flush()
        except OSError:
            pass

    def _default_spawn(self, _request_path=None):
        if os.geteuid() == 0:
            raise LaunchError("container_start", "the campaign runner must run unprivileged")
        cmd = ["sudo", "-n", str(self.wrapper), "attempt"]
        return subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True)

    def launch(self, attempt_id, attempt_dir, ownership):
        self._ensure_installed("run_attempt")
        attempt_path = Path(attempt_dir).absolute()
        campaign_dir = attempt_path.parent.parent
        if self._spawn is None and campaign_dir.parent != self.CAMPAIGN_PARENT:
            raise LaunchError("container_start", "campaigns must live under {}".format(self.CAMPAIGN_PARENT))
        # Under ExperimentLock, check root using the old pointer before replacing it,
        # including on restart after a crash. An injected spawn owns its boundary.
        if self._spawn is None:
            self._recover_or_stop()
        replace_json(campaign_dir.parent / self.NEXT_ATTEMPT,
                     dict(campaign=campaign_dir.name, attempt_id=str(attempt_id)))
        request_path = attempt_path / "pilot_request.json"
        try:
            done = self._exchange(request_path, ownership)
        except BaseException as error:
            # Missing attempt_done says nothing about the pending root ledger.
            if self._spawn is None:
                self._recover_or_stop(error)
            if isinstance(error, (OSError, subprocess.SubprocessError)):
                raise LaunchError("container_start", "pilot-run launch failed: {}".format(error)) from error
            raise
        try:
            _copy_result_outputs(Path(done["result_dir"]), attempt_path)
        except OSError as error:
            raise LaunchError("capture_loss", "could not copy driver outputs: {}".format(error)) from error
        # Retention: the served objects are regenerable from the plan's content rule and
        # digests (12 MB per bulk attempt); keep every other root-side artifact.
        shutil.rmtree(str(Path(done["result_dir"]) / "www"), ignore_errors=True)
        return dict(images=done.get("images", []))

    def _exchange(self, request_path, ownership):
        proc = (self._spawn or self._default_spawn)(request_path)
        done = None
        try:
            for raw in proc.stdout:
                if not raw.startswith("TRP_HANDSHAKE "):
                    continue
                msg = json.loads(raw[len("TRP_HANDSHAKE "):])
                event = msg.get("event")
                if event == "resource_created":
                    resource, before, after = msg["resource"], msg["before"], msg["after"]
                    self._live = deepcopy(after)
                    allow = True if self.ack_policy is None else bool(self.ack_policy(resource))
                    if not allow:
                        self._send_ack(proc.stdin, resource["locator"], False)
                        continue
                    try:
                        assert_available(resource["kind"], resource["locator"], before)
                        ownership.record_created(resource, before, after)
                    except (LedgerConflict, ValidationError):
                        self._send_ack(proc.stdin, resource["locator"], False)
                        continue
                    self._send_ack(proc.stdin, resource["locator"], True)
                elif event == "attempt_done":
                    self._live = deepcopy(msg.get("inventory", []))
                    done = msg
        finally:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            rc = proc.wait()
            err = proc.stderr.read() if proc.stderr is not None else ""
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
        if done and done.get("failure"):
            raise LaunchError(done["failure"]["failure_class"], done["failure"]["reason"])
        if done is None:
            raise LaunchError("container_start", err.strip() or "pilot-run exited {} without attempt_done".format(rc))
        if not done.get("result_dir") or self._live:
            raise LaunchError("unclean_teardown", "pilot-run did not complete a clean results handoff")
        return done


class PilotBackend(Backend):
    """Privileged Containernet backend; defaults to RootLauncher when no launcher is injected."""

    def __init__(self, launcher=None):
        self.launcher = RootLauncher() if launcher is None else (None if launcher is False else launcher)
        self.ledger = None

    def bind_ledger(self, ledger):
        self.ledger = ledger

    def _require(self, operation, need_ledger=True):
        if self.launcher is None:
            raise NotImplementedError(
                "PilotBackend.{}() needs a root launch boundary; the attempt launcher for the "
                "frozen root contract is still open in {}.".format(operation, PILOT_INTEGRATION_TASK))
        if hasattr(self.launcher, "_ensure_installed"):
            self.launcher._ensure_installed(operation)
        if need_ledger and operation != "preflight" and self.ledger is None:
            raise RuntimeError("PilotBackend.{}() before the runner bound its AttemptLedger".format(operation))
        return self.launcher

    def preflight(self):
        live = self._require("preflight").inventory()
        if live:
            raise RuntimeError("refusing to start: live project resources {!r}".format(
                sorted((o["kind"], o["locator"]) for o in live)))
        return dict(backend="pilot", status="pass", failure_classes=list(FAILURE_CLASSES),
                    transition_delay_ns=TRANSITION_DELAY_NS, post_transition_window_ns=POST_TRANSITION_WINDOW_NS)

    def _cleanup(self, ownership):
        """Remove only receipted resources, newest first; return an error string or None."""
        try:
            for resource in ownership.cleanup_candidates(self.launcher.inventory()):
                self.launcher.remove(resource)
            left = [o["locator"] for o in self.launcher.inventory() if o["owner_token"] == ownership.owner_token]
            return "owned resources remain after teardown: {!r}".format(left) if left else None
        except (LedgerConflict, LaunchError, OSError) as error:
            return "teardown could not be verified: {}".format(error)

    def _scoped_cleanup(self, operation, attempt_id):
        self._require(operation, need_ledger=attempt_id is not None)
        if attempt_id is None:
            return
        error = self._cleanup(OwnershipLedger(self.ledger, attempt_id))
        if error:
            raise RuntimeError(error)

    def teardown(self, attempt_id=None, attempt_dir=None):
        self._scoped_cleanup("teardown", attempt_id)

    def reconcile(self, attempt_id=None, attempt_dir=None):
        # Recover any pending root run once, then re-check receipt-scoped cleanup; unreceipted leftovers stop resume.
        launcher = self._require("reconcile", need_ledger=attempt_id is not None)
        if attempt_id is not None and hasattr(launcher, "recover"):
            try:
                launcher.recover()
            except (LaunchError, OSError) as error:
                raise RuntimeError("teardown could not be verified: {}".format(error)) from error
        self._scoped_cleanup("reconcile", attempt_id)

    def run_attempt(self, run_spec, attempt_dir):
        launcher = self._require("run_attempt")
        spec = validate_run_spec(run_spec)
        attempt_dir = Path(attempt_dir)
        ownership = OwnershipLedger(self.ledger, spec["attempt_id"])
        failure, launched = None, {}
        recovery_failed = False
        live = launcher.inventory()
        if live:
            # Never launch over leftovers; a repeat of this class halts for diagnosis.
            failure = ("unclean_teardown", "live project resources before launch: {!r}".format(
                sorted((o["kind"], o["locator"]) for o in live)))
        else:
            publish_json(attempt_dir / "pilot_request.json", build_request(spec))
            try:
                launched = launcher.launch(spec["attempt_id"], attempt_dir, ownership) or {}
            except LaunchError as error:
                failure = (error.failure_class, str(error))
                recovery_failed = isinstance(error, RecoveryError)
            finally:
                leftover = None if recovery_failed else self._cleanup(ownership)
            if leftover:  # host safety outranks any workload-stage failure
                failure = ("unclean_teardown", leftover)
        return self._summarize(spec, attempt_dir, failure, launched, recovery_failed)

    def _summarize(self, spec, attempt_dir, failure, launched, recovery_failed):
        control_path = attempt_dir / "control.json"
        control = read_json(control_path) if control_path.is_file() else None
        if failure is None and control is None:
            failure = ("container_start", "controller produced no control record")
        if failure is None and control["failure"] is not None:
            failure = (control["failure"]["failure_class"], control["failure"]["reason"])
        if failure is None:
            failure = _evidence_failure(spec, attempt_dir, control)

        from ..runner import default_host_health_probe  # runner imports this package
        health = default_host_health_probe(attempt_dir)
        if failure is None and health["status"] == "fail":
            failure = ("host_health", health["reason"] or "host health check failed")

        control = control or {}
        mode = spec["update_mode"]
        static = mode in _STATIC
        update = dict(
            mode=mode, requested_interruption_ms=spec["requested_interruption_ms"],
            readiness_offset_ns=control.get("readiness_offset_ns"),
            pseudo_event_offset_ns=control.get("pseudo_event_offset_ns") if static else None,
            requested_offset_ns=None if static else control.get("requested_offset_ns"),
            control_start_offset_ns=None if static else control.get("control_start_offset_ns"),
            control_end_offset_ns=None if static else control.get("control_end_offset_ns"),
            # Command completion is not a dataplane outage bound; leave observed times unknown.
            observed_transition_start_offset_ns=None, observed_transition_end_offset_ns=None,
            observation_basis=None, path_verified=control.get("path_verified"),
            evidence=["forwarding/flows.json"] if (attempt_dir / "forwarding/flows.json").is_file() else [],
        )
        completeness = _completeness(spec, attempt_dir, control, failure)
        _write_coordinator(spec, attempt_dir, control, update, health, completeness)

        clock = deepcopy(spec["clock"])
        measured = control.get("clock") or {}
        clock["correlation_uncertainty_ns"] = measured.get("correlation_uncertainty_ns")
        clock["synchronization"] = "shared host kernel CLOCK_MONOTONIC; uncertainty: {}".format(
            measured.get("method", "not measured"))

        state = "invalid_infrastructure" if failure else "completed_valid"
        summary = dict(
            schema_version=SCHEMA_VERSION, record_type="summary", campaign_id=spec["campaign_id"],
            design_version=spec["design_version"], config_sha256=spec["config_sha256"], purpose=spec["purpose"],
            run_id=spec["run_id"], attempt_id=spec["attempt_id"], cell=deepcopy(spec["cell"]),
            source=deepcopy(spec["source"]), state=state, state_reason=failure[1] if failure else None,
            infrastructure_failure_class=failure[0] if failure else None,
            retry_of_attempt_id=spec["retry_of_attempt_id"], clock=clock,
            host=dict(os=platform.system() or "Linux", kernel=platform.release() or None,
                      architecture=platform.machine() or None, cpu_model=None, cpu_count=os.cpu_count() or 1,
                      virtualization=None, docker_version=None, ovs_version=None, containernet_version=None,
                      experiment_settings=dict(backend="pilot", setup_allowance_ns=SETUP_ALLOWANCE_NS,
                                               transition_delay_ns=TRANSITION_DELAY_NS,
                                               post_transition_window_ns=POST_TRANSITION_WINDOW_NS,
                                               drain_grace_ns=DRAIN_GRACE_NS, timing_status="PROVISIONAL")),
            images=launched.get("images", []), binaries=[], commands=deepcopy(spec["commands"]),
            paths={name: (dict(nominal=deepcopy(params), calibration=None) if params is not None else None)
                   for name, params in spec["paths"].items()},
            update=update, health=health, completeness=completeness,
            validation=dict(status="fail" if failure else "pass", eligibility="excluded" if failure else "included",
                            exclusion_reasons=[failure[1]] if failure else []),
            artifacts=MockBackend._collect_artifacts(attempt_dir),
            extensions=dict(backend="pilot", transition_lateness_ns=control.get("transition_lateness_ns"),
                            tcp_sender_cc=control.get("tcp_sender_cc"), exit_codes=control.get("exit_codes", {})),
        )
        if recovery_failed:
            summary["extensions"]["root_recovery_failed"] = True
        return validate_summary(summary)


def _evidence_failure(spec, attempt_dir, control):
    """Classify missing evidence after a driver run that reported no failure."""
    if spec["stack"] == "tcp_tls" and control.get("tcp_sender_cc") != "cubic":
        return ("endpoint_failure", "TCP sender h8 CUBIC readback missing or incorrect")
    for session in spec["workload_plan"]["sessions"]:
        if not (attempt_dir / "events" / "{}.jsonl".format(session["session_id"])).is_file():
            return ("capture_loss", "missing worker event stream for {}".format(session["session_id"]))
    try:
        version, rows = load_tc_samples(attempt_dir / "tc_samples.jsonl")
    except (OSError, ValueError) as error:
        return ("capture_loss", "unreadable tc samples: {}".format(error))
    if version != EGRESS_ROOT or not rows:
        return ("capture_loss", "tc samples missing or not tc_samples_format_version 2")
    if control["path_verified"] is not True or control["readiness_offset_ns"] is None:
        return ("ovs_flow_install", "control record lacks readiness or verified forwarding")
    return None


def _completeness(spec, attempt_dir, control, failure):
    events = all((attempt_dir / "events" / "{}.jsonl".format(s["session_id"])).is_file()
                 for s in spec["workload_plan"]["sessions"])
    tc = (attempt_dir / "tc_samples.jsonl").is_file()
    reason = failure[1] if failure else None
    return [
        dict(component="workload", status=("partial" if failure else "complete") if events else "missing",
             reason=reason if failure or not events else None),
        dict(component="tc_telemetry", status="complete" if tc and control.get("tc_rows") else "missing",
             reason=None if tc and control.get("tc_rows") else "no tagged tc samples"),
        dict(component="forwarding", status="complete" if control.get("path_verified") else "missing",
             reason=None if control.get("path_verified") else "forwarding not verified"),
    ]


def _write_coordinator(spec, attempt_dir, control, update, health, completeness):
    events = attempt_dir / "events"
    events.mkdir(mode=0o700, exist_ok=True)
    at = next((update[k] for k in ("control_end_offset_ns", "pseudo_event_offset_ns", "readiness_offset_ns")
               if update[k] is not None), 0)
    try:
        with EventWriter(events / "coordinator.jsonl", spec["identity"]) as writer:
            writer.emit("health", update["readiness_offset_ns"] or 0, health)
            for operation in control.get("operations", []):
                writer.emit("update_operation", operation["end_offset_ns"], operation)
            writer.emit("update", at, update)
            for item in completeness:
                writer.emit("completeness", at, item)
    except ValidationError as error:
        raise RuntimeError("coordinator record rejected: {}".format(error)) from error
