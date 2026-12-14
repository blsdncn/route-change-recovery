"""Reconstruct per-attempt entities, progress series, alignment epoch and observation horizon."""

TERMINAL = ("ok", "error", "timeout", "censored", "not_started")
STATIC_MODES = ("static_a", "static_b")


class Timeline:
    def __init__(self):
        self.sessions = {}       # session_id -> final snapshot
        self.session_ready = {}  # session_id -> readiness milestone (event offset)
        self.requests = {}       # (session_id, request_id) -> final snapshot
        self.flows = {}          # (session_id, flow_id) -> final snapshot
        self.progress = {}       # (basis, session_id, request_id, flow_id) -> [(t, cumulative)]
        self.update = None
        self.update_source = None
        self.operations = []
        self.health = []
        self.completeness = []
        self.problems = []
        self.last_event_ns = None


def _prefer(old, new):
    """Keep the latest snapshot, but never let a non-terminal row replace a terminal one."""
    if old is None:
        return new
    if old["status"] in TERMINAL and new["status"] not in TERMINAL:
        return old
    return new


def build_timeline(attempt):
    tl = Timeline()
    for event in attempt.events:
        kind, data, t = event["kind"], event["data"], event["event_offset_ns"]
        tl.last_event_ns = t if tl.last_event_ns is None else max(tl.last_event_ns, t)
        if kind == "session":
            sid = data["session_id"]
            previous = tl.sessions.get(sid)
            if previous is not None and previous["status"] in TERMINAL and data["status"] in TERMINAL \
                    and previous != data:
                tl.problems.append("session {} has two different terminal records".format(sid))
            tl.sessions[sid] = _prefer(previous, data)
            if (sid not in tl.session_ready and data["connection_ready_offset_ns"] is not None
                    and data["first_byte_offset_ns"] is not None and data["status"] == "active"):
                tl.session_ready[sid] = t
        elif kind == "request":
            key = (data["session_id"], data["request_id"])
            tl.requests[key] = _prefer(tl.requests.get(key), data)
        elif kind == "flow":
            key = (data["session_id"], data["flow_id"])
            tl.flows[key] = _prefer(tl.flows.get(key), data)
        elif kind == "progress":
            key = (data["basis"], data["session_id"], data["request_id"], data["flow_id"])
            series = tl.progress.setdefault(key, [])
            if series and data["cumulative_bytes"] < series[-1][1]:
                tl.problems.append("decreasing cumulative progress for {}".format(key))
            series.append((t, data["cumulative_bytes"]))
        elif kind == "update":
            tl.update, tl.update_source = data, "event"
        elif kind == "update_operation":
            tl.operations.append(dict(data, event_offset_ns=t))
        elif kind == "health":
            tl.health.append(dict(data, event_offset_ns=t))
        elif kind == "completeness":
            tl.completeness.append(data)
    if attempt.summary is not None:
        tl.update, tl.update_source = attempt.summary["update"], "summary"
    return tl


def horizon(attempt, tl):
    """Observation stop: the plan's hard stop, else the last recorded event (a lower bound)."""
    end = attempt.observation_end_offset_ns
    if end is not None:
        return end, "plan_observation_end"
    if tl.last_event_ns is not None:
        return tl.last_event_ns, "last_recorded_event"
    return None, "no_events"


def alignment(attempt, tl, config, horizon_ns):
    """Alignment epoch plus transition-completeness status (spec 6.6, 7.1)."""
    update = tl.update
    result = dict(epoch_ns=None, epoch_basis=None, mode=None, readiness_ns=None, control_start_ns=None,
                  control_end_ns=None, observed_start_ns=None, observed_end_ns=None, observation_basis=None,
                  path_verified=None, evidence=[], transition_status="no_update_record")
    if update is None:
        return result
    mode = update["mode"]
    result.update(mode=mode, readiness_ns=update["readiness_offset_ns"],
                  control_start_ns=update["control_start_offset_ns"], control_end_ns=update["control_end_offset_ns"],
                  observed_start_ns=update["observed_transition_start_offset_ns"],
                  observed_end_ns=update["observed_transition_end_offset_ns"],
                  observation_basis=update["observation_basis"], path_verified=update["path_verified"],
                  evidence=list(update["evidence"]))
    field = config["control_epoch_field"] if mode in STATIC_MODES else config["update_epoch_field"]
    result["epoch_ns"], result["epoch_basis"] = update[field], field
    problems = []
    if result["epoch_ns"] is None:
        problems.append("epoch_missing")
    if update["readiness_offset_ns"] is None:
        problems.append("readiness_missing")
    if mode not in STATIC_MODES:
        if update["control_start_offset_ns"] is None or update["control_end_offset_ns"] is None:
            problems.append("incomplete_control")
        elif horizon_ns is not None and update["control_end_offset_ns"] > horizon_ns:
            problems.append("control_end_after_observation")
        if any(op["status"] != "ok" for op in tl.operations):
            problems.append("operation_not_ok")
    if update["path_verified"] is not True:
        problems.append("path_not_verified")
    if result["epoch_ns"] is not None and horizon_ns is not None and result["epoch_ns"] >= horizon_ns:
        problems.append("epoch_after_observation")
    result["transition_status"] = "complete" if not problems else ";".join(problems)
    return result


def active_count(intervals, t):
    """Half-open occupancy: an interval [start, end) is active at t when start <= t < end."""
    return sum(1 for start, end in intervals if start is not None and start <= t and (end is None or t < end))
