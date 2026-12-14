"""Version 1 event/summary contract. Policy and cross-record checks live above it."""

import os
from pathlib import Path

from .storage import decode, encode, publish_json, read_json, sync_directory
from .validation import (
    ValidationError, array, boolean, count, enum, git_commit, ident, json_value, mapping,
    nullable, ordered, positive, positive_count, relative_path, require, sha256, shape,
    string, text, nonnegative,
)

from .sweep import CASES as SWEEP_CASES, STATIC_CASES as SWEEP_STATIC_CASES

SCHEMA_VERSION = 1
STACKS = ("tcp_tls", "quiche", "mvfst")
# QUIC Interop Runner endpoint images, dev campaign interop-v1 only (trp/interop.py).
INTEROP_STACKS = ("quic_go", "ngtcp2", "neqo", "picoquic", "quiche_interop", "mvfst_interop")
CORE_WORKLOADS = ("bulk", "sparse")
WORKLOADS = ("bulk", "sparse", "pageload", "bulk_ref", "bulk_pacing", "pageload_keepwin", "bulk_lead6", "pageload_lead6",
             "pageload_p3", "pageload_p3_lead6", "bulk_interop",
             "bulk_interop_lead6")
DESTINATIONS = ("equivalent", "lower_capacity", "higher_rtt")
PATH_CASES = ("source",) + DESTINATIONS
CALIBRATION_PATH_CASES = (
    "cal_20m", "cal_50m", "cal_100m", "cal_200m", "cal_500m", "cal_1000m",
    "cal_20m_qlog", "cal_200m_qlog",
)
# Design v2 (docs/design_v2.md §4, symmetric pairs): shared-mode statics (S-*),
# per-path statics (D-*) and the six update conditions (N0, DU, DD, CU, CD, C3).
# Statics use static_b and updates use update_no_interruption (no blackout arm),
# so the existing mode rules in validate_condition apply unchanged.
V2_STATIC_CASES = ("s20", "s150", "d20", "d40", "d20_cbr")
V2_UPDATE_CASES = ("n0", "du", "dd", "cu", "cd", "c3")
DESIGN_V2_PATH_CASES = V2_STATIC_CASES + V2_UPDATE_CASES
ALL_PATH_CASES = (PATH_CASES + CALIBRATION_PATH_CASES + DESIGN_V2_PATH_CASES
                  + tuple(case for case in SWEEP_CASES if case not in DESIGN_V2_PATH_CASES))
MODES = ("static_a", "static_b", "update_no_interruption", "update_with_interruption")
TERMINAL_STATES = ("completed_valid", "completed_with_outcomes", "invalid_infrastructure", "interrupted", "failed")
RUN_STATES = ("planned", "running") + TERMINAL_STATES
INCLUDED_STATES = TERMINAL_STATES[:2]
RETRYABLE_STATES = ("invalid_infrastructure", "interrupted")
CHECK_STATES = ("pass", "fail", "not_checked")
VERSION = enum(SCHEMA_VERSION)
OFFSET = nullable(count)

IDENTITY = dict(schema_version=VERSION, campaign_id=ident, config_sha256=sha256,
                run_id=ident, attempt_id=ident)


def record_identity(record):
    return {key: record[key] for key in IDENTITY}


def check_version(record, path):
    require(type(record) is dict, path, "expected an object")
    require(type(record.get("schema_version")) is int and record["schema_version"] == SCHEMA_VERSION,
            path + ".schema_version", "unsupported schema version {!r} (expected {})".format(
                record.get("schema_version"), SCHEMA_VERSION))


def condition_id(path_case, update_mode):
    return "{}--{}".format(path_case, update_mode)


def cell_id(stack, workload, path_case, update_mode):
    return "{}--{}--{}".format(stack, workload, condition_id(path_case, update_mode))


def validate_condition(path_case, update_mode, path):
    if path_case in CALIBRATION_PATH_CASES:
        require(update_mode == "static_a", path, "calibration path cases require static_a")
        return
    require((path_case == "source") == (update_mode == "static_a"), path,
            "static_a always uses source; other modes require a destination path case")


_cell = shape(cell_id=ident, condition_id=ident, stack=enum(*STACKS + INTEROP_STACKS), workload=enum(*WORKLOADS),
              path_case=enum(*ALL_PATH_CASES), update_mode=enum(*MODES), block_id=ident,
              repetition=positive_count, workload_seed=count, order_seed=count)


def validate_cell(record, path="cell"):
    _cell(record, path)
    case, mode = record["path_case"], record["update_mode"]
    validate_condition(case, mode, path)
    require(record["condition_id"] == condition_id(case, mode), path + ".condition_id", "does not match cell")
    require(record["cell_id"] == cell_id(record["stack"], record["workload"], case, mode),
            path + ".cell_id", "does not match cell")


path_params = shape(forward_mbps=positive, reverse_mbps=positive, hop_delay_ms=nonnegative,
                    queue_policy=text, qdisc_hierarchy=array(ident, 1),
                    queue_limit_packets=nullable(positive_count), queue_limit_bytes=nullable(positive_count))


def validate_path_params(value, path):
    path_params(value, path)
    require(value["queue_limit_packets"] is not None or value["queue_limit_bytes"] is not None,
            path, "at least one configured queue limit is required")


calibration = shape(method=text, forward_mbps=nullable(nonnegative), reverse_mbps=nullable(nonnegative),
                    rtt_ms=nullable(nonnegative), sample_count=nullable(positive_count), evidence=array(relative_path))
path_measurement = shape(nominal=validate_path_params, calibration=nullable(calibration))

clock = shape(monotonic_origin_ns=count, epoch_origin_ns=count,
              correlation_uncertainty_ns=OFFSET, synchronization=text)
source = shape(commit=git_commit, dirty=boolean, dirty_diff_path=nullable(relative_path))
host = shape(os=nullable(text), kernel=nullable(text), architecture=nullable(text),
             cpu_model=nullable(text), cpu_count=nullable(positive_count), virtualization=nullable(text),
             docker_version=nullable(text), ovs_version=nullable(text), containernet_version=nullable(text),
             experiment_settings=mapping(json_value))
image = shape(role=ident, reference=text, content_id=nullable(text), digest=nullable(text))
binary = shape(name=text, version=nullable(text), commit=nullable(git_commit), sha256=nullable(sha256))
command = shape(endpoint_id=ident, argv=array(string, 1), cwd=nullable(text), env=mapping(string))
measurement_health = shape(status=enum(*CHECK_STATES), reason=nullable(text),
                           load_1m=nullable(nonnegative), available_memory_bytes=OFFSET,
                           free_disk_bytes=OFFSET, cpu_steal_pct=nullable(nonnegative),
                           cpu_throttled_total_ns=OFFSET)
completeness = shape(component=ident, status=enum("complete", "partial", "missing", "not_applicable"),
                     reason=nullable(text))
validation = shape(status=enum(*CHECK_STATES), eligibility=enum("included", "excluded", "undetermined"),
                   exclusion_reasons=array(text))
artifact = shape(kind=enum("raw", "derived"), path=relative_path, bytes=OFFSET, sha256=nullable(sha256),
                 analysis_version=nullable(ident), analysis_config_sha256=nullable(sha256))

_update = shape(mode=enum(*MODES), requested_interruption_ms=nullable(nonnegative),
                readiness_offset_ns=OFFSET, pseudo_event_offset_ns=OFFSET,
                requested_offset_ns=OFFSET, control_start_offset_ns=OFFSET, control_end_offset_ns=OFFSET,
                observed_transition_start_offset_ns=OFFSET, observed_transition_end_offset_ns=OFFSET,
                observation_basis=nullable(text), path_verified=nullable(boolean), evidence=array(relative_path))


def validate_update(value, path):
    _update(value, path)
    if value["mode"] in ("static_a", "static_b"):
        for key in ("requested_interruption_ms", "requested_offset_ns", "control_start_offset_ns",
                    "control_end_offset_ns", "observed_transition_start_offset_ns",
                    "observed_transition_end_offset_ns", "observation_basis"):
            require(value[key] is None, path + "." + key, "not applicable to a static control")
    else:
        require(value["pseudo_event_offset_ns"] is None, path, "an update cannot be a pseudo-event")
        ms = value["requested_interruption_ms"]
        require(ms == 0 if value["mode"] == "update_no_interruption" else ms is not None and ms > 0,
                path + ".requested_interruption_ms", "inconsistent with update mode")
    ordered([value[k] for k in ("readiness_offset_ns", "pseudo_event_offset_ns", "requested_offset_ns",
                                "control_start_offset_ns", "control_end_offset_ns")], path)
    observed = [value[k] for k in ("observed_transition_start_offset_ns", "observed_transition_end_offset_ns")]
    ordered(observed, path + ".observed_transition")
    require(all(t is None for t in observed) or value["observation_basis"] is not None, path,
            "observed transition times need their observation basis")


_summary = shape(
    **IDENTITY, record_type=enum("summary"), design_version=ident, purpose=enum("qualification", "collection", "dev", "preregistered_dev"),
    source=source, cell=validate_cell, state=enum(*TERMINAL_STATES), state_reason=nullable(text),
    infrastructure_failure_class=nullable(ident), retry_of_attempt_id=nullable(ident),
    clock=nullable(clock), host=nullable(host), images=array(image), binaries=array(binary),
    commands=array(command), paths=shape(a=path_measurement, b=nullable(path_measurement)),
    update=validate_update, health=nullable(measurement_health), completeness=array(completeness),
    validation=validation, artifacts=array(artifact), extensions=mapping(json_value),
)


def validate_summary(record):
    check_version(record, "summary")
    _summary(record, "summary")
    state, review, update = record["state"], record["validation"], record["update"]
    case = record["cell"]["path_case"]
    require((record["paths"]["b"] is None) == (case == "source" or case in CALIBRATION_PATH_CASES
                                                or case in V2_STATIC_CASES or case in SWEEP_STATIC_CASES), "summary.paths.b",
            "destination parameters required except for source-only runs")
    require(update["mode"] == record["cell"]["update_mode"], "summary.update.mode", "does not match cell")
    require(record["retry_of_attempt_id"] != record["attempt_id"], "summary.retry_of_attempt_id", "self-retry")
    require(record["infrastructure_failure_class"] is None or state in RETRYABLE_STATES,
            "summary.infrastructure_failure_class", "only infrastructure-invalid or interrupted attempts may set this")
    if state in INCLUDED_STATES:
        require(review == dict(status="pass", eligibility="included", exclusion_reasons=[]),
                "summary.validation", "completed states require passed validation without exclusions")
        require(record["clock"] is not None, "summary.clock", "required for measured outcomes")
        require(record["health"] is not None and record["health"]["status"] != "fail", "summary.health",
                "included runs need a health record without a failure")
        require(bool(record["completeness"]) and all(item["status"] != "missing" for item in record["completeness"]),
                "summary.completeness", "included runs need completeness entries and none may be missing")
        require(bool(record["commands"]), "summary.commands", "included runs need at least one endpoint command")
        require(update["readiness_offset_ns"] is not None, "summary.update", "missing readiness time")
        require(update["path_verified"] is True and bool(update["evidence"]), "summary.update",
                "included runs need verified forwarding evidence")
        if update["mode"] in ("static_a", "static_b"):
            require(update["pseudo_event_offset_ns"] is not None, "summary.update", "missing control pseudo-event")
        else:
            require(all(update[key] is not None for key in
                        ("requested_offset_ns", "control_start_offset_ns", "control_end_offset_ns")),
                    "summary.update", "included transitions need control times")
    else:
        require(review["eligibility"] != "included" and record["state_reason"] is not None,
                "summary.state_reason", "non-completed attempts need a reason and must not be included")
    require(review["eligibility"] != "excluded" or bool(review["exclusion_reasons"]),
            "summary.validation.exclusion_reasons", "exclusion must have at least one reason")
    if state in INCLUDED_STATES and record["purpose"] == "collection" and record["source"]["dirty"]:
        require(record["source"]["dirty_diff_path"] is not None, "summary.source", "preserve the dirty diff")
    paths = set()
    for item in record["artifacts"]:
        require(item["path"] not in paths, "summary.artifacts", "duplicate artifact path")
        paths.add(item["path"])
        has_analysis = item["analysis_version"] is not None and item["analysis_config_sha256"] is not None
        if item["kind"] == "derived":
            require(has_analysis, "summary.artifacts", "derived artifact needs analysis version and config hash")
        else:
            require(item["analysis_version"] is None and item["analysis_config_sha256"] is None,
                    "summary.artifacts", "raw artifact cannot have analysis metadata")
    return record


WORK_TIMES = ("eligible_start_offset_ns", "actual_start_offset_ns", "first_byte_offset_ns",
              "last_byte_offset_ns", "end_offset_ns")
_lifecycle = dict(
    session_id=ident, connection_id=nullable(ident), http_version=nullable(text),
    scheduled_start_offset_ns=OFFSET, connection_ready_offset_ns=OFFSET,
    **dict.fromkeys(WORK_TIMES, OFFSET), app_delivered_bytes=OFFSET, expected_bytes=OFFSET,
    status=enum("scheduled", "active", "ok", "error", "timeout", "censored", "not_started"),
    error=nullable(text), timeout_ns=nullable(positive_count),
)
_lifecycles = {
    "session": shape(**_lifecycle),
    "flow": shape(**_lifecycle, flow_id=ident),
    "request": shape(**_lifecycle, request_id=ident, flow_id=nullable(ident),
                     request_index=count, think_time_ns=OFFSET, http_status=nullable(count)),
}
_progress = shape(session_id=ident, flow_id=nullable(ident), request_id=nullable(ident),
                  basis=enum("application_delivered", "packet_payload"), cumulative_bytes=count)
_operation = shape(switch_id=ident, operation=text, requested_offset_ns=OFFSET,
                   start_offset_ns=OFFSET, end_offset_ns=OFFSET, status=enum("ok", "error", "unknown"),
                   error=nullable(text))
_page_start = shape(session_id=ident, page_id=ident,
                    scheduled_start_offset_ns=OFFSET, actual_start_offset_ns=count,
                    late=boolean)
_page_end = shape(session_id=ident, page_id=ident, actual_start_offset_ns=count,
                  end_offset_ns=count, late=boolean, status=enum("ok", "error", "censored"),
                  completed_objects=count, total_objects=positive_count)
_payloads = dict(_lifecycles, progress=_progress, update=validate_update,
                 update_operation=_operation, health=measurement_health, completeness=completeness,
                 page_start=_page_start, page_end=_page_end)
_event = shape(**IDENTITY, record_type=enum("event"), seq=count, event_offset_ns=count,
               kind=enum(*_payloads), data=json_value, extensions=mapping(json_value))


def validate_event(record):
    check_version(record, "event")
    _event(record, "event")
    kind, data = record["kind"], record["data"]
    _payloads[kind](data, "event.data")
    if kind in _lifecycles:
        ordered([data[k] for k in WORK_TIMES], "event.data")
        code = data.get("http_status")
        require(code is None or 100 <= code <= 599, "event.data.http_status", "expected an HTTP status (100–599)")
        require(data["status"] != "error" or data["error"] is not None,
                "event.data.error", "error status needs an explanation")
    if kind == "update_operation":
        ordered([data[k] for k in ("requested_offset_ns", "start_offset_ns", "end_offset_ns")], "event.data")
    if kind == "page_end":
        ordered([data["actual_start_offset_ns"], data["end_offset_ns"]], "event.data")
        require(data["completed_objects"] <= data["total_objects"],
                "event.data.completed_objects", "cannot exceed total_objects")
    return record


class EventWriter:
    """One producer per event file. Parallel adapters send records to that producer."""

    def __init__(self, path, identity, durable=False):
        self.path = Path(path)
        self.identity = dict(identity)
        shape(**IDENTITY)(self.identity, "identity")
        self.durable = durable
        self.stream = None
        self.seq = 0

    def __enter__(self):
        self.stream = self.path.open("x", encoding="ascii")
        if self.durable:
            try:
                sync_directory(self.path.parent)
            except OSError:
                self.stream.close()
                raise
        return self

    def __exit__(self, *exc):
        self.stream.close()

    def emit(self, kind, event_offset_ns, data, extensions=None):
        record = dict(self.identity, record_type="event", seq=self.seq, kind=kind,
                      event_offset_ns=event_offset_ns, data=data, extensions={} if extensions is None else extensions)
        self.stream.write(encode(validate_event(record)) + "\n")
        self.stream.flush()
        if self.durable:
            os.fsync(self.stream.fileno())
        self.seq += 1
        return record


def iter_events(path, identity=None, allow_partial_tail=False):
    """Read contiguous records from one attempt; opt in to discard one torn tail."""
    if identity is not None:
        shape(**IDENTITY)(identity, "identity")
    with open(path, "rb") as stream:
        for seq, raw in enumerate(stream):
            where = "{}:{}".format(path, seq + 1)
            if not raw.endswith(b"\n") and allow_partial_tail:
                break
            require(raw.endswith(b"\n"), where, "unterminated JSON Lines record")
            try:
                event = validate_event(decode(raw.decode("utf-8"), where))
            except ValueError as error:
                raise ValidationError("{}: {}".format(where, error)) from error
            require(event["seq"] == seq, where, "noncontiguous event sequence")
            if identity is None:
                identity = record_identity(event)
            require(record_identity(event) == identity, where, "mixed attempt identities")
            yield event


def write_summary(path, record):
    publish_json(path, validate_summary(record))


def read_summary(path):
    return validate_summary(read_json(path))
