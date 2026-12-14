"""Deterministic mock backend with synthetic schema-v1 evidence and fault injection."""

from copy import deepcopy
import hashlib
import os
from pathlib import Path
import signal

from ..schema import EventWriter, SCHEMA_VERSION, validate_summary, write_summary
from ..storage import encode, file_sha256, publish_json
from .base import Backend, validate_run_spec

EPOCH_ORIGIN_NS = 1_700_000_000_000_000_000
SESSION_START_NS = 400_000_000
CONN_READY_NS = 450_000_000
READINESS_NS = 1_000_000_000
REQUESTED_UPDATE_NS = 2_999_000_000
EPOCH_NS = 3_000_000_000
TICK_NS = 25_000_000


class SimulatedCrashError(RuntimeError):
    """Raised by MockBackend when a mid-attempt crash is injected before summary publication."""


def _http_version_for(stack):
    return "HTTP/2" if stack == "tcp_tls" else "HTTP/3"


def _alpn_for(stack):
    return "h2" if stack == "tcp_tls" else "h3"


def _lifecycle_row(
    session_id,
    connection_id,
    http_version,
    status,
    scheduled_start_offset_ns=None,
    connection_ready_offset_ns=None,
    eligible_start_offset_ns=None,
    actual_start_offset_ns=None,
    first_byte_offset_ns=None,
    last_byte_offset_ns=None,
    end_offset_ns=None,
    app_delivered_bytes=None,
    expected_bytes=None,
    error=None,
    timeout_ns=None,
    **extra
):
    data = dict(
        session_id=session_id,
        connection_id=connection_id,
        http_version=http_version,
        scheduled_start_offset_ns=scheduled_start_offset_ns,
        connection_ready_offset_ns=connection_ready_offset_ns,
        eligible_start_offset_ns=eligible_start_offset_ns,
        actual_start_offset_ns=actual_start_offset_ns,
        first_byte_offset_ns=first_byte_offset_ns,
        last_byte_offset_ns=last_byte_offset_ns,
        end_offset_ns=end_offset_ns,
        app_delivered_bytes=app_delivered_bytes,
        expected_bytes=expected_bytes,
        status=status,
        error=error,
        timeout_ns=timeout_ns,
    )
    data.update(extra)
    return data


class MockBackend(Backend):
    """Synthetic backend producing schema-valid summaries, worker events, and telemetry.

    Supports on-demand fault injection for tests:
    - ``inject_infrastructure_failure(...)``: produces ``invalid_infrastructure`` attempts
      with a specified ``infrastructure_failure_class``.
    - ``inject_scientific_timeout(...)``: produces a valid ``completed_with_outcomes``
      attempt containing transport request/flow timeouts (never retried per Spec §9.5).
    - ``inject_crash(...)``: writes partial attempt evidence without ``summary.json`` and
      raises ``SimulatedCrashError`` to test ``--resume`` crash reconciliation.
    - ``inject_interruption(...)``: either sends ``SIGINT``/``SIGTERM`` during execution or
      produces an ``interrupted`` attempt with optional ``infrastructure_failure_class``.
    - ``inject_disk_trip(...)``: reports simulated disk usage / free space to trip the
      runner's pre-run disk guard before a run is claimed.
    """

    def __init__(self, fault_spec=None):
        self.preflight_calls = 0
        self.attempt_calls = []
        self.reconcile_calls = []
        self.teardown_calls = []
        self._infra_failures = []
        self._scientific_timeouts = []
        self._crashes = []
        self._interruptions = []
        self._disk_trips = []
        if fault_spec:
            self._load_fault_spec(fault_spec)

    def _load_fault_spec(self, spec):
        for item in spec.get("infrastructure_failures", ()):
            self.inject_infrastructure_failure(**item)
        for item in spec.get("scientific_timeouts", ()):
            self.inject_scientific_timeout(**item)
        for item in spec.get("crashes", ()):
            self.inject_crash(**item)
        for item in spec.get("interruptions", ()):
            self.inject_interruption(**item)
        for item in spec.get("disk_trips", ()):
            self.inject_disk_trip(**item)

    def inject_infrastructure_failure(
        self, run_id=None, cell_id=None, failure_class="capture_failure", count=1, reason="injected infrastructure failure"
    ):
        self._infra_failures.append(
            dict(run_id=run_id, cell_id=cell_id, failure_class=failure_class, remaining=count, reason=reason)
        )

    def inject_scientific_timeout(self, run_id=None, cell_id=None, count=1):
        self._scientific_timeouts.append(dict(run_id=run_id, cell_id=cell_id, remaining=count))

    def inject_crash(self, run_id=None, cell_id=None, count=1, write_partial_events=True, torn_tail=True):
        self._crashes.append(
            dict(
                run_id=run_id,
                cell_id=cell_id,
                remaining=count,
                write_partial_events=write_partial_events,
                torn_tail=torn_tail,
            )
        )

    def inject_interruption(
        self, run_id=None, cell_id=None, count=1, failure_class=None, send_signal=None, reason="injected interruption"
    ):
        self._interruptions.append(
            dict(
                run_id=run_id,
                cell_id=cell_id,
                remaining=count,
                failure_class=failure_class,
                send_signal=send_signal,
                reason=reason,
            )
        )

    def inject_disk_trip(
        self, before_run_id=None, after_attempts=None, free_disk_bytes=1024 * 1024, storage_used_bytes=None
    ):
        self._disk_trips.append(
            dict(
                before_run_id=before_run_id,
                after_attempts=after_attempts,
                free_disk_bytes=free_disk_bytes,
                storage_used_bytes=storage_used_bytes,
            )
        )

    def query_disk_override(self, next_run_id):
        """Return a disk override dict if a disk trip rule matches before ``next_run_id``."""
        done = len(self.attempt_calls)
        for rule in self._disk_trips:
            match_run = rule["before_run_id"] is not None and rule["before_run_id"] == next_run_id
            match_count = rule["after_attempts"] is not None and done >= rule["after_attempts"]
            if rule["before_run_id"] is None and rule["after_attempts"] is None:
                return rule
            if match_run or match_count:
                return rule
        return None

    @staticmethod
    def _consume_matching(rules, run_spec):
        for rule in rules:
            if rule["remaining"] <= 0:
                continue
            if rule["run_id"] is not None and rule["run_id"] != run_spec["run_id"]:
                continue
            if rule["cell_id"] is not None and rule["cell_id"] != run_spec["cell_id"]:
                continue
            rule["remaining"] -= 1
            return rule
        return None

    def preflight(self):
        self.preflight_calls += 1
        return dict(
            backend="mock",
            status="pass",
            notes="synthetic non-privileged mock backend",
        )

    def reconcile(self, attempt_id=None, attempt_dir=None):
        self.reconcile_calls.append(
            (attempt_id, Path(attempt_dir) if attempt_dir is not None else None)
        )

    def teardown(self, attempt_id=None, attempt_dir=None):
        self.teardown_calls.append(
            (attempt_id, Path(attempt_dir) if attempt_dir is not None else None)
        )

    def _ensure_inputs_preserved(self, run_spec, attempt_dir):
        plan_path = attempt_dir / "plan.json"
        if not plan_path.exists():
            publish_json(plan_path, run_spec["workload_plan"])
        plans_dir = attempt_dir / "plans"
        plans_dir.mkdir(mode=0o700, exist_ok=True)
        for session in run_spec["workload_plan"]["sessions"]:
            sid = session["session_id"]
            worker_plan = plans_dir / "{}.plan.json".format(sid)
            if not worker_plan.exists():
                publish_json(worker_plan, run_spec["workload_plan"])
        commands_path = attempt_dir / "commands.json"
        if not commands_path.exists():
            publish_json(commands_path, dict(commands=run_spec["commands"]))

    def _control_end_ns(self, run_spec):
        mode = run_spec["update_mode"]
        if mode in ("static_a", "static_b"):
            return None
        ms = run_spec["requested_interruption_ms"] or 0
        gap_ns = int(round(ms * 1_000_000)) if ms > 0 else 20_000_000
        return EPOCH_NS + max(1_000_000, gap_ns)

    def _write_bulk_worker_events(self, run_spec, session, events_path, inject_timeout=False):
        plan = run_spec["workload_plan"]
        identity = run_spec["identity"]
        stack = run_spec["stack"]
        mode = run_spec["update_mode"]
        http_ver = _http_version_for(stack)
        alpn = _alpn_for(stack)
        sid = session["session_id"]
        session_idx = int(sid.lstrip("s") or "0")
        conn_id = "{}-{}-{}".format(stack, run_spec["attempt_id"][:8], sid)
        local_ip = "10.0.0.1"
        local_port = 40000 + session_idx
        peer_addr = "10.0.0.8:443"
        local_addr = "{}:{}".format(local_ip, local_port)

        obj_id = session["requests"][0]
        obj_spec = plan["objects"][obj_id]
        expected_bytes = obj_spec["bytes"]
        horizon_ns = plan["observation_end_offset_ns"]
        req_timeout_ns = plan["request_timeout_ns"]

        scheduled_ns = plan["start_offset_ns"] + session["phase_ns"]
        eligible_ns = max(CONN_READY_NS, scheduled_ns)
        actual_ns = eligible_ns

        n_sessions = max(1, plan["session_count"])
        seed_factor = 1.0 + ((run_spec["workload_seed"] % 5) - 2) * 0.01
        a_mbps = run_spec["paths"]["a"]["forward_mbps"] * 0.8 * seed_factor
        b_params = run_spec["paths"]["b"] or run_spec["paths"]["a"]
        b_mbps = b_params["forward_mbps"] * 0.8 * seed_factor

        a_tick_bytes = max(1000, int(round((a_mbps * 1e6 / 8.0) * (TICK_NS / 1e9) / n_sessions)))
        b_tick_bytes = max(1000, int(round((b_mbps * 1e6 / 8.0) * (TICK_NS / 1e9) / n_sessions)))
        control_end = self._control_end_ns(run_spec)

        records = []
        records.append((
            SESSION_START_NS,
            "session",
            _lifecycle_row(
                sid, conn_id, None, "active",
                scheduled_start_offset_ns=scheduled_ns,
                actual_start_offset_ns=SESSION_START_NS,
                app_delivered_bytes=0,
                expected_bytes=expected_bytes,
            ),
            {},
        ))
        records.append((
            CONN_READY_NS,
            "session",
            _lifecycle_row(
                sid, conn_id, http_ver, "active",
                scheduled_start_offset_ns=scheduled_ns,
                connection_ready_offset_ns=CONN_READY_NS,
                actual_start_offset_ns=SESSION_START_NS,
                app_delivered_bytes=0,
                expected_bytes=expected_bytes,
            ),
            dict(alpn=alpn, local_addr=local_addr, peer_addr=peer_addr),
        ))

        req_common = dict(
            scheduled_start_offset_ns=scheduled_ns,
            connection_ready_offset_ns=CONN_READY_NS,
            eligible_start_offset_ns=eligible_ns,
            actual_start_offset_ns=actual_ns,
            expected_bytes=expected_bytes,
            timeout_ns=req_timeout_ns,
        )
        records.append((
            actual_ns,
            "flow",
            _lifecycle_row(sid, conn_id, http_ver, "active", flow_id="f0", app_delivered_bytes=0, **req_common),
            {},
        ))
        records.append((
            actual_ns,
            "request",
            _lifecycle_row(
                sid, conn_id, http_ver, "active",
                request_id="r0", flow_id="f0", request_index=0, think_time_ns=None, http_status=None,
                app_delivered_bytes=0, **req_common
            ),
            dict(stream_id=1 if stack == "tcp_tls" else 0, peer_bidi_credit=100),
        ))

        t = -(-actual_ns // TICK_NS) * TICK_NS
        cumulative = 0
        first_byte = None
        last_byte = None
        status = "ok"
        end_ns = None
        err_msg = None

        while True:
            if inject_timeout and session_idx == 0 and t >= EPOCH_NS + 200_000_000:
                status = "timeout"
                end_ns = actual_ns + req_timeout_ns
                err_msg = "request_deadline"
                break
            if t + TICK_NS > horizon_ns:
                status = "censored"
                end_ns = horizon_ns
                err_msg = "observation_horizon"
                break
            if mode == "static_a":
                rate_bytes = a_tick_bytes
            elif mode == "static_b":
                rate_bytes = b_tick_bytes
            elif t < EPOCH_NS:
                rate_bytes = a_tick_bytes
            elif t < control_end:
                rate_bytes = 0
            else:
                rate_bytes = b_tick_bytes

            delta = min(rate_bytes, expected_bytes - cumulative)
            stamp = t + TICK_NS - 1
            if delta > 0:
                cumulative += delta
                last_byte = stamp
                if first_byte is None:
                    first_byte = stamp
                    records.append((
                        stamp,
                        "session",
                        _lifecycle_row(
                            sid, conn_id, http_ver, "active",
                            scheduled_start_offset_ns=scheduled_ns,
                            connection_ready_offset_ns=CONN_READY_NS,
                            actual_start_offset_ns=SESSION_START_NS,
                            first_byte_offset_ns=first_byte,
                            app_delivered_bytes=cumulative,
                            expected_bytes=expected_bytes,
                        ),
                        {},
                    ))
                records.append((
                    stamp,
                    "progress",
                    dict(
                        session_id=sid,
                        flow_id="f0",
                        request_id="r0",
                        basis="application_delivered",
                        cumulative_bytes=cumulative,
                    ),
                    {},
                ))
            if cumulative >= expected_bytes:
                status = "ok"
                end_ns = stamp
                break
            t += TICK_NS

        body_digest = obj_spec["sha256"] if status == "ok" else hashlib.sha256(b"partial").hexdigest()
        done_common = dict(
            req_common,
            first_byte_offset_ns=first_byte,
            last_byte_offset_ns=last_byte,
            end_offset_ns=end_ns,
            app_delivered_bytes=cumulative,
            error=err_msg,
        )
        records.append((
            end_ns,
            "request",
            _lifecycle_row(
                sid, conn_id, http_ver, status,
                request_id="r0", flow_id="f0", request_index=0, think_time_ns=None,
                http_status=200 if cumulative > 0 else None,
                **done_common
            ),
            dict(body_sha256=body_digest),
        ))
        records.append((
            end_ns,
            "flow",
            _lifecycle_row(sid, conn_id, http_ver, status, flow_id="f0", **done_common),
            {},
        ))
        records.append((
            end_ns,
            "session",
            _lifecycle_row(
                sid, conn_id, http_ver, status,
                scheduled_start_offset_ns=scheduled_ns,
                connection_ready_offset_ns=CONN_READY_NS,
                actual_start_offset_ns=SESSION_START_NS,
                first_byte_offset_ns=first_byte,
                last_byte_offset_ns=last_byte,
                end_offset_ns=end_ns,
                app_delivered_bytes=cumulative,
                expected_bytes=expected_bytes,
                error=err_msg,
                timeout_ns=req_timeout_ns if status == "timeout" else None,
            ),
            {},
        ))

        with EventWriter(events_path, identity) as writer:
            for stamp, kind, data, ext in records:
                writer.emit(kind, stamp, data, ext)

    def _write_sparse_worker_events(self, run_spec, session, events_path, inject_timeout=False):
        plan = run_spec["workload_plan"]
        identity = run_spec["identity"]
        stack = run_spec["stack"]
        mode = run_spec["update_mode"]
        http_ver = _http_version_for(stack)
        alpn = _alpn_for(stack)
        sid = session["session_id"]
        session_idx = int(sid.lstrip("s") or "0")
        conn_id = "{}-{}-{}".format(stack, run_spec["attempt_id"][:8], sid)
        local_addr = "10.0.0.1:{}".format(41000 + session_idx)
        peer_addr = "10.0.0.8:443"

        horizon_ns = plan["observation_end_offset_ns"]
        req_timeout_ns = plan["request_timeout_ns"]
        scheduled_first = plan["start_offset_ns"] + session["phase_ns"]
        expected_total = sum(plan["objects"][obj]["bytes"] for obj in session["requests"])

        a_rtt_ns = int(round(run_spec["paths"]["a"]["hop_delay_ms"] * 4 * 1_000_000))
        b_params = run_spec["paths"]["b"] or run_spec["paths"]["a"]
        b_rtt_ns = int(round(b_params["hop_delay_ms"] * 4 * 1_000_000))
        if run_spec["path_case"] == "lower_capacity":
            b_rtt_ns += 4_000_000
        seed_offset_ns = (run_spec["workload_seed"] % 7) * 500_000
        control_end = self._control_end_ns(run_spec)

        records = []
        records.append((
            SESSION_START_NS,
            "session",
            _lifecycle_row(
                sid, conn_id, None, "active",
                scheduled_start_offset_ns=scheduled_first,
                actual_start_offset_ns=SESSION_START_NS,
                app_delivered_bytes=0,
                expected_bytes=expected_total,
            ),
            {},
        ))
        records.append((
            CONN_READY_NS,
            "session",
            _lifecycle_row(
                sid, conn_id, http_ver, "active",
                scheduled_start_offset_ns=scheduled_first,
                connection_ready_offset_ns=CONN_READY_NS,
                actual_start_offset_ns=SESSION_START_NS,
                app_delivered_bytes=0,
                expected_bytes=expected_total,
            ),
            dict(alpn=alpn, local_addr=local_addr, peer_addr=peer_addr),
        ))

        total_delivered = 0
        first_session_byte = None
        last_session_byte = None
        prev_status = None
        prev_end = None
        session_status = "ok"
        session_error = None
        session_end_ns = CONN_READY_NS

        for idx, obj_id in enumerate(session["requests"]):
            obj_spec = plan["objects"][obj_id]
            obj_bytes = obj_spec["bytes"]
            req_id = "r{}".format(idx)
            think_ns = None if idx == 0 else session["think_times_ns"][idx - 1]
            sched_ns = scheduled_first if idx == 0 else None
            if idx == 0:
                eligible_ns = max(CONN_READY_NS, scheduled_first)
            else:
                eligible_ns = (prev_end + think_ns) if prev_status == "ok" else None

            if eligible_ns is None or eligible_ns >= horizon_ns:
                records.append((
                    session_end_ns,
                    "request",
                    _lifecycle_row(
                        sid, conn_id, http_ver, "not_started",
                        request_id=req_id, flow_id=None, request_index=idx,
                        think_time_ns=think_ns, http_status=None,
                        scheduled_start_offset_ns=sched_ns,
                        connection_ready_offset_ns=CONN_READY_NS,
                        eligible_start_offset_ns=eligible_ns,
                        expected_bytes=obj_bytes,
                        timeout_ns=req_timeout_ns,
                    ),
                    dict(body_sha256=None),
                ))
                if eligible_ns is not None and eligible_ns >= horizon_ns and session_status == "ok":
                    session_status = "censored"
                    session_error = "observation_horizon"
                    session_end_ns = horizon_ns
                continue

            actual_ns = eligible_ns
            if mode == "static_a":
                lat_ns = a_rtt_ns + seed_offset_ns
            elif mode == "static_b":
                lat_ns = b_rtt_ns + seed_offset_ns
            elif actual_ns + a_rtt_ns <= EPOCH_NS:
                lat_ns = a_rtt_ns + seed_offset_ns
            elif actual_ns < control_end:
                lat_ns = max(b_rtt_ns, (control_end - actual_ns) + b_rtt_ns) + seed_offset_ns
            elif actual_ns < EPOCH_NS + 1_000_000_000:
                lat_ns = b_rtt_ns + 12_000_000 + seed_offset_ns
            else:
                lat_ns = b_rtt_ns + seed_offset_ns

            stream_id = (1 + 2 * idx) if stack == "tcp_tls" else (4 * idx)
            records.append((
                actual_ns,
                "request",
                _lifecycle_row(
                    sid, conn_id, http_ver, "active",
                    request_id=req_id, flow_id=None, request_index=idx,
                    think_time_ns=think_ns, http_status=None,
                    scheduled_start_offset_ns=sched_ns,
                    connection_ready_offset_ns=CONN_READY_NS,
                    eligible_start_offset_ns=eligible_ns,
                    actual_start_offset_ns=actual_ns,
                    app_delivered_bytes=0,
                    expected_bytes=obj_bytes,
                    timeout_ns=req_timeout_ns,
                ),
                dict(stream_id=stream_id, peer_bidi_credit=100),
            ))

            if inject_timeout and session_idx == 0 and idx >= 1 and actual_ns >= EPOCH_NS:
                end_ns = min(horizon_ns, actual_ns + req_timeout_ns)
                req_status = "timeout" if actual_ns + req_timeout_ns <= horizon_ns else "censored"
                req_err = "request_deadline" if req_status == "timeout" else "observation_horizon"
                records.append((
                    end_ns,
                    "request",
                    _lifecycle_row(
                        sid, conn_id, http_ver, req_status,
                        request_id=req_id, flow_id=None, request_index=idx,
                        think_time_ns=think_ns, http_status=None,
                        scheduled_start_offset_ns=sched_ns,
                        connection_ready_offset_ns=CONN_READY_NS,
                        eligible_start_offset_ns=eligible_ns,
                        actual_start_offset_ns=actual_ns,
                        end_offset_ns=end_ns,
                        app_delivered_bytes=0,
                        expected_bytes=obj_bytes,
                        error=req_err,
                        timeout_ns=req_timeout_ns,
                    ),
                    dict(body_sha256=hashlib.sha256(b"").hexdigest()),
                ))
                prev_status = req_status
                prev_end = end_ns
                session_status = req_status
                session_error = req_err
                session_end_ns = end_ns
                continue

            end_ns = actual_ns + lat_ns
            if end_ns >= horizon_ns:
                end_ns = horizon_ns
                prev_status = "censored"
                prev_end = end_ns
                session_status = "censored"
                session_error = "observation_horizon"
                session_end_ns = end_ns
                records.append((
                    end_ns,
                    "request",
                    _lifecycle_row(
                        sid, conn_id, http_ver, "censored",
                        request_id=req_id, flow_id=None, request_index=idx,
                        think_time_ns=think_ns, http_status=None,
                        scheduled_start_offset_ns=sched_ns,
                        connection_ready_offset_ns=CONN_READY_NS,
                        eligible_start_offset_ns=eligible_ns,
                        actual_start_offset_ns=actual_ns,
                        end_offset_ns=end_ns,
                        app_delivered_bytes=0,
                        expected_bytes=obj_bytes,
                        error="observation_horizon",
                        timeout_ns=req_timeout_ns,
                    ),
                    dict(body_sha256=hashlib.sha256(b"").hexdigest()),
                ))
                continue

            body_stamp = end_ns - 1
            total_delivered += obj_bytes
            if first_session_byte is None:
                first_session_byte = body_stamp
            last_session_byte = body_stamp

            records.append((
                body_stamp,
                "progress",
                dict(
                    session_id=sid,
                    flow_id=None,
                    request_id=req_id,
                    basis="application_delivered",
                    cumulative_bytes=obj_bytes,
                ),
                {},
            ))
            records.append((
                end_ns,
                "request",
                _lifecycle_row(
                    sid, conn_id, http_ver, "ok",
                    request_id=req_id, flow_id=None, request_index=idx,
                    think_time_ns=think_ns, http_status=200,
                    scheduled_start_offset_ns=sched_ns,
                    connection_ready_offset_ns=CONN_READY_NS,
                    eligible_start_offset_ns=eligible_ns,
                    actual_start_offset_ns=actual_ns,
                    first_byte_offset_ns=body_stamp,
                    last_byte_offset_ns=body_stamp,
                    end_offset_ns=end_ns,
                    app_delivered_bytes=obj_bytes,
                    expected_bytes=obj_bytes,
                    timeout_ns=req_timeout_ns,
                ),
                dict(body_sha256=obj_spec["sha256"]),
            ))
            if idx == 0:
                next_gap = session["think_times_ns"][0]
                records.append((
                    end_ns,
                    "session",
                    _lifecycle_row(
                        sid, conn_id, http_ver, "active",
                        scheduled_start_offset_ns=scheduled_first,
                        connection_ready_offset_ns=CONN_READY_NS,
                        actual_start_offset_ns=SESSION_START_NS,
                        first_byte_offset_ns=first_session_byte,
                        last_byte_offset_ns=last_session_byte,
                        app_delivered_bytes=total_delivered,
                        expected_bytes=expected_total,
                    ),
                    dict(next_eligible_start_offset_ns=end_ns + next_gap),
                ))
            prev_status = "ok"
            prev_end = end_ns
            session_end_ns = end_ns

        records.append((
            session_end_ns,
            "session",
            _lifecycle_row(
                sid, conn_id, http_ver, session_status,
                scheduled_start_offset_ns=scheduled_first,
                connection_ready_offset_ns=CONN_READY_NS,
                actual_start_offset_ns=SESSION_START_NS,
                first_byte_offset_ns=first_session_byte,
                last_byte_offset_ns=last_session_byte,
                end_offset_ns=session_end_ns,
                app_delivered_bytes=total_delivered,
                expected_bytes=expected_total,
                error=session_error,
                timeout_ns=req_timeout_ns if session_status == "timeout" else None,
            ),
            {},
        ))

        with EventWriter(events_path, identity) as writer:
            for stamp, kind, data, ext in records:
                writer.emit(kind, stamp, data, ext)

    def _write_tc_samples(self, run_spec, tc_path):
        epoch_origin = run_spec["clock"]["epoch_origin_ns"]
        mode = run_spec["update_mode"]
        rows = []
        for k in range(0, 40):
            offset = 2_500_000_000 + k * 50_000_000
            after = offset > EPOCH_NS
            sp1_drops = (4 if after and mode not in ("static_a", "static_b") else 0)
            sp2_drops = 0
            rows.append({
                "tc_samples_format_version": 2,
                "t_epoch": (epoch_origin + offset) / 1e9,
                "devs": {
                    "sp1-eth1": {
                        "status": "ok",
                        "summary_scope": "egress_root_qdisc",
                        "sent_bytes": 2000 * k,
                        "dropped": sp1_drops,
                        "backlog_pkts": 32 if (after and k < 18 and mode != "static_b") else 6,
                    },
                    "sp2-eth1": {
                        "status": "ok",
                        "summary_scope": "egress_root_qdisc",
                        "sent_bytes": 1500 * k,
                        "dropped": sp2_drops,
                        "backlog_pkts": 24 if (after and mode != "static_a") else 2,
                    },
                },
            })
        with open(str(tc_path), "w", encoding="utf-8") as stream:
            for row in rows:
                stream.write(encode(row) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def _build_update_block(self, run_spec, path_verified=True, evidence=None):
        mode = run_spec["update_mode"]
        static = mode in ("static_a", "static_b")
        control_end = self._control_end_ns(run_spec)
        return dict(
            mode=mode,
            requested_interruption_ms=run_spec["requested_interruption_ms"],
            readiness_offset_ns=READINESS_NS,
            pseudo_event_offset_ns=EPOCH_NS if static else None,
            requested_offset_ns=None if static else REQUESTED_UPDATE_NS,
            control_start_offset_ns=None if static else EPOCH_NS,
            control_end_offset_ns=None if static else control_end,
            observed_transition_start_offset_ns=None if static else EPOCH_NS,
            observed_transition_end_offset_ns=None if static else control_end,
            observation_basis=None if static else "synthetic_ovs_flow_counters",
            path_verified=path_verified,
            evidence=["forwarding/flows.json"] if evidence is None else list(evidence),
        )

    def _write_coordinator_events(self, run_spec, coord_path, update_block, health_block, completeness_list):
        identity = run_spec["identity"]
        mode = run_spec["update_mode"]
        static = mode in ("static_a", "static_b")
        control_end = self._control_end_ns(run_spec)
        with EventWriter(coord_path, identity) as writer:
            writer.emit("health", READINESS_NS, health_block)
            if not static:
                writer.emit(
                    "update_operation",
                    control_end,
                    dict(
                        switch_id="l1",
                        operation="mod-flows:sp1->sp2",
                        requested_offset_ns=REQUESTED_UPDATE_NS,
                        start_offset_ns=EPOCH_NS,
                        end_offset_ns=control_end,
                        status="ok",
                        error=None,
                    ),
                )
            writer.emit("update", EPOCH_NS if static else control_end, update_block)
            for comp in completeness_list:
                writer.emit("completeness", (EPOCH_NS if static else control_end) + 1000, comp)

    @staticmethod
    def _collect_artifacts(attempt_dir):
        artifacts = []
        for path in sorted(p for p in attempt_dir.rglob("*") if p.is_file()):
            if path.name == "summary.json" or path.name.startswith(".pending-"):
                continue
            rel = str(path.relative_to(attempt_dir)).replace("\\", "/")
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
        return artifacts

    def run_attempt(self, run_spec, attempt_dir):
        run_spec = validate_run_spec(run_spec)
        attempt_dir = Path(attempt_dir)
        self.attempt_calls.append(
            dict(
                run_id=run_spec["run_id"],
                attempt_id=run_spec["attempt_id"],
                attempt_number=run_spec["attempt_number"],
                cell_id=run_spec["cell_id"],
                attempt_dir=attempt_dir,
            )
        )
        self._ensure_inputs_preserved(run_spec, attempt_dir)

        events_dir = attempt_dir / "events"
        events_dir.mkdir(mode=0o700, exist_ok=True)
        fwd_dir = attempt_dir / "forwarding"
        fwd_dir.mkdir(mode=0o700, exist_ok=True)

        # 1. Check crash injection (before summary.json is written).
        crash_rule = self._consume_matching(self._crashes, run_spec)
        if crash_rule is not None:
            if crash_rule["write_partial_events"]:
                partial_path = events_dir / "s0.jsonl"
                with EventWriter(partial_path, run_spec["identity"]) as writer:
                    writer.emit(
                        "session",
                        SESSION_START_NS,
                        _lifecycle_row(
                            "s0", "crash-conn-0", None, "active",
                            scheduled_start_offset_ns=run_spec["workload_plan"]["start_offset_ns"],
                            actual_start_offset_ns=SESSION_START_NS,
                            app_delivered_bytes=0,
                            expected_bytes=1024,
                        ),
                    )
                if crash_rule["torn_tail"]:
                    with partial_path.open("ab") as stream:
                        stream.write(b'{"schema_version":1,"truncated":')
                        stream.flush()
            raise SimulatedCrashError(
                "simulated mid-attempt crash for {} ({})".format(run_spec["run_id"], run_spec["attempt_id"])
            )

        # 2. Check signal / interruption injection.
        interrupt_rule = self._consume_matching(self._interruptions, run_spec)
        if interrupt_rule is not None:
            if interrupt_rule["send_signal"] is not None:
                sig = interrupt_rule["send_signal"]
                if isinstance(sig, str):
                    sig = getattr(signal, sig)
                os.kill(os.getpid(), int(sig))
            reason = interrupt_rule["reason"]
            failure_class = interrupt_rule["failure_class"]
            summary = self._build_summary(
                run_spec,
                attempt_dir,
                state="interrupted",
                state_reason=reason,
                failure_class=failure_class,
                health=dict(
                    status="not_checked",
                    reason=reason,
                    load_1m=0.1,
                    available_memory_bytes=8 * 1024 ** 3,
                    free_disk_bytes=20 * 1024 ** 3,
                    cpu_steal_pct=0.0,
                    cpu_throttled_total_ns=0,
                ),
                completeness=[dict(component="workload", status="partial", reason=reason)],
                update_block=self._build_update_block(run_spec, path_verified=False, evidence=[]),
            )
            write_summary(attempt_dir / "summary.json", summary)
            return summary

        # 3. Check infrastructure failure injection.
        infra_rule = self._consume_matching(self._infra_failures, run_spec)
        if infra_rule is not None:
            reason = infra_rule["reason"]
            failure_class = infra_rule["failure_class"]
            publish_json(fwd_dir / "flows.json", dict(verified=False, error=reason))
            summary = self._build_summary(
                run_spec,
                attempt_dir,
                state="invalid_infrastructure",
                state_reason=reason,
                failure_class=failure_class,
                health=dict(
                    status="pass",
                    reason=None,
                    load_1m=0.2,
                    available_memory_bytes=8 * 1024 ** 3,
                    free_disk_bytes=20 * 1024 ** 3,
                    cpu_steal_pct=0.0,
                    cpu_throttled_total_ns=0,
                ),
                completeness=[dict(component="capture", status="missing", reason=reason)],
                update_block=self._build_update_block(run_spec, path_verified=False, evidence=[]),
            )
            write_summary(attempt_dir / "summary.json", summary)
            return summary

        # 4. Normal or scientific-timeout execution.
        timeout_rule = self._consume_matching(self._scientific_timeouts, run_spec)
        inject_timeout = timeout_rule is not None

        publish_json(
            fwd_dir / "flows.json",
            dict(
                verified=True,
                mode=run_spec["update_mode"],
                path_case=run_spec["path_case"],
                active_spine="sp1" if run_spec["update_mode"] == "static_a" else "sp2",
            ),
        )
        for session in run_spec["workload_plan"]["sessions"]:
            sid = session["session_id"]
            ev_path = events_dir / "{}.jsonl".format(sid)
            if run_spec["workload"] == "bulk":
                self._write_bulk_worker_events(run_spec, session, ev_path, inject_timeout=inject_timeout)
            else:
                self._write_sparse_worker_events(run_spec, session, ev_path, inject_timeout=inject_timeout)

        self._write_tc_samples(run_spec, attempt_dir / "tc_samples.jsonl")

        health_block = dict(
            status="pass",
            reason=None,
            load_1m=0.15,
            available_memory_bytes=8 * 1024 ** 3,
            free_disk_bytes=20 * 1024 ** 3,
            cpu_steal_pct=0.0,
            cpu_throttled_total_ns=0,
        )
        completeness_list = [
            dict(component="workload", status="complete", reason=None),
            dict(component="capture", status="complete", reason=None),
            dict(component="tc_telemetry", status="complete", reason=None),
        ]
        update_block = self._build_update_block(run_spec, path_verified=True, evidence=["forwarding/flows.json"])
        self._write_coordinator_events(
            run_spec, events_dir / "coordinator.jsonl", update_block, health_block, completeness_list
        )

        state = "completed_with_outcomes" if inject_timeout else "completed_valid"
        state_reason = "scientific_timeout_recorded" if inject_timeout else None
        summary = self._build_summary(
            run_spec,
            attempt_dir,
            state=state,
            state_reason=state_reason,
            failure_class=None,
            health=health_block,
            completeness=completeness_list,
            update_block=update_block,
        )
        write_summary(attempt_dir / "summary.json", summary)
        return summary

    def _build_summary(
        self, run_spec, attempt_dir, state, state_reason, failure_class, health, completeness, update_block
    ):
        included = state in ("completed_valid", "completed_with_outcomes")
        artifacts = self._collect_artifacts(attempt_dir)
        summary = dict(
            schema_version=SCHEMA_VERSION,
            record_type="summary",
            campaign_id=run_spec["campaign_id"],
            design_version=run_spec["design_version"],
            config_sha256=run_spec["config_sha256"],
            purpose=run_spec["purpose"],
            run_id=run_spec["run_id"],
            attempt_id=run_spec["attempt_id"],
            cell=deepcopy(run_spec["cell"]),
            source=deepcopy(run_spec["source"]),
            state=state,
            state_reason=state_reason,
            infrastructure_failure_class=failure_class,
            retry_of_attempt_id=run_spec["retry_of_attempt_id"],
            clock=deepcopy(run_spec["clock"]),
            host=dict(
                os="Linux",
                kernel="mock-kernel",
                architecture="x86_64",
                cpu_model="mock-cpu",
                cpu_count=4,
                virtualization="kvm",
                docker_version=None,
                ovs_version=None,
                containernet_version=None,
                experiment_settings=dict(backend="mock"),
            ),
            images=[],
            binaries=[],
            commands=deepcopy(run_spec["commands"]),
            paths={
                name: (dict(nominal=deepcopy(params), calibration=None) if params is not None else None)
                for name, params in run_spec["paths"].items()
            },
            update=update_block,
            health=health,
            completeness=completeness,
            validation=dict(
                status="pass" if included else "fail",
                eligibility="included" if included else "excluded",
                exclusion_reasons=[] if included else [state_reason or "attempt not in included state"],
            ),
            artifacts=artifacts,
            extensions=dict(backend="mock"),
        )
        return validate_summary(summary)
