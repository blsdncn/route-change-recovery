"""Decide whether to accept, warn about, retry or reject a download. Nothing else decides this.

inspect() collects every problem in one attempt folder. It always runs both timing checks, so a
timing stall cannot hide a capture with a bad clock. judge() then applies the policy:

  any problem      the attempt is rejected, whatever the policy says
  a timing stall   the policy decides: a warning, or a rejection

The failure names are the ones in the published attempts.csv files.
"""

from dataclasses import dataclass, field
import gzip
import json
import math
from pathlib import Path
import tarfile
import zlib

import yaml

from analysis.measurements.decode import check_server_clock
from experiments.endpoints import launch
from experiments.endpoints.tcp.trp.schema import iter_events
from experiments.instrumentation import fabric_check, taps
from experiments.instrumentation.capture import CLOCK_BRACKET_ERROR, CLOCK_SHIFT_ERROR
from experiments.instrumentation.queues import TC_FORMAT_VERSION
from experiments.runner.storage import StorageError, folder_bytes, read_json

POLICIES = Path(__file__).resolve().parents[1] / "policies"
STALL, CLOCK = "timing_stall", "capture_clock"
UNCLEAN = "unclean_teardown"  # the only failure that stops the run
CLOCK_ERRORS = (CLOCK_BRACKET_ERROR, CLOCK_SHIFT_ERROR)

MS = 10**6
SETUP_SLACK_NS = 5 * 10**9  # the server must be ready this long before the origin
# A capture may pause the machine while it starts. Such a pause is allowed when it falls within
# 100 ms of a scheduled capture start, and that window ends at least 500 ms before the switch.
START_WINDOW_NS = 100 * MS
SWITCH_GUARD_NS = 500 * MS
TOP_STALLS_KEPT = 10
REORDER_NS = MS  # every download in the paper has its server capture in order to within this


class PolicyError(ValueError):
    """A policy file that cannot be used."""


@dataclass(frozen=True)
class Policy:
    name: str
    stalls: str  # warn or retry
    stall_threshold_ms: float
    capture_start_pause_ms: float
    stall_retries: int
    other_retries: int
    stall_limit: dict = None  # share, min_attempts

    def may_retry(self, failures):
        """May a download whose attempts failed like this be tried again?"""
        others = sum(failure != STALL for failure in failures)
        return (failures[-1] != UNCLEAN and others <= self.other_retries
                and len(failures) <= (max(self.stall_retries, self.other_retries) if STALL in failures
                                      else self.other_retries))

    def too_many_stalls(self, stalls, attempts):
        limit = self.stall_limit
        return bool(limit) and attempts >= limit["min_attempts"] and stalls > limit["share"] * attempts


def load_policy(name, folder=POLICIES):
    path = Path(folder) / f"{name}.yaml"
    if not path.is_file():
        raise PolicyError(f"unknown policy {name!r}. "
                          f"Choose one of: {', '.join(sorted(p.stem for p in Path(folder).glob('*.yaml')))}")
    try:
        values = yaml.safe_load(path.read_text(encoding="utf-8"))
        policy = Policy(name=name, **values)
    except (yaml.YAMLError, TypeError) as error:
        raise PolicyError(f"{path.name}: {error}") from error
    numbers = (policy.stall_threshold_ms, policy.capture_start_pause_ms, policy.stall_retries, policy.other_retries)
    if policy.stalls not in ("warn", "retry") or not all(type(n) in (int, float) and n >= 0 for n in numbers):
        raise PolicyError(f"{path.name}: stalls must be warn or retry, and every limit zero or more")
    if policy.stall_limit is not None and set(policy.stall_limit) != {"share", "min_attempts"}:
        raise PolicyError(f"{path.name}: stall_limit needs share and min_attempts")
    return policy


@dataclass
class Findings:
    """What one attempt folder shows, before any policy."""
    problems: list = field(default_factory=list)  # (failure, reason), most basic first
    warnings: list = field(default_factory=list)  # (kind, message)
    finished: bool = False
    stall: dict = None  # stall_detector.json
    reorder: str = None  # set when the server capture is out of order by more than REORDER_NS
    capture_starts_ns: tuple = ()
    switch_ns: int = None


@dataclass(frozen=True)
class Verdict:
    accepted: bool
    finished: bool
    failure: str  # None when accepted
    reason: str
    problems: tuple
    warnings: tuple


def stall_message(findings, policy):
    """The reason text if this attempt stalled under this policy, else None."""
    doc = findings.stall
    if not doc or doc.get("max_oversleep_ms") is None or float(doc["max_oversleep_ms"]) <= policy.stall_threshold_ms:
        return None
    threshold = policy.stall_threshold_ms
    top = doc.get("top_stalls") or []
    windows = [(start, start + START_WINDOW_NS) for start in findings.capture_starts_ns
               if findings.switch_ns is not None and start + START_WINDOW_NS < findings.switch_ns - SWITCH_GUARD_NS]
    over = [event for event in top if event["oversleep_ms"] > threshold]
    allowed = [event for event in over if event["oversleep_ms"] <= policy.capture_start_pause_ms
               and any(low <= event["offset_ns"] <= high for low, high in windows)]
    # Only the ten longest stalls are kept. If all ten are over the threshold, others may be missing.
    complete = len(top) < TOP_STALLS_KEPT or min(event["oversleep_ms"] for event in top) <= threshold
    if complete and over and len(allowed) == len(over):
        return None
    return "max oversleep {} ms > {} ms threshold (p99={} ms, steal={}%)".format(
        doc["max_oversleep_ms"], float(threshold), doc.get("p99_oversleep_ms"), doc.get("steal_pct"))


def judge(findings, policy):
    problems, warnings = list(findings.problems), list(findings.warnings)
    # A paused machine causes both. The paper's rules reject them, the default keeps them with a warning.
    target = problems if policy.stalls == "retry" else warnings
    stall = stall_message(findings, policy)
    target += [(kind, text) for kind, text in ((CLOCK, findings.reorder), (STALL, stall)) if text]
    failure, reason = problems[0] if problems else (None, None)
    return Verdict(not problems, findings.finished, failure, reason, tuple(problems), tuple(warnings))


def inspect(attempt_dir, launch_failure=None):
    """Collect every problem in an attempt folder. `launch_failure` is (failure, reason) from the launcher."""
    attempt_dir = Path(attempt_dir)
    findings = Findings()
    if launch_failure:
        findings.problems.append(launch_failure)
    try:
        request = read_json(attempt_dir / "pilot_request.json")
        control = read_json(attempt_dir / "control.json") if (attempt_dir / "control.json").is_file() else None
    except (OSError, StorageError) as error:
        findings.problems.append(("capture_loss", f"unreadable record: {error}"))
        return findings
    findings.switch_ns = request["switch_offset_ns"]
    if control is None:
        findings.problems.append(("container_start", "the testbed left no control record"))
    elif control["failure"] is not None:
        findings.problems.append((control["failure"]["failure_class"], control["failure"]["reason"]))
    broken = bool(findings.problems)
    if not broken:
        _check_run(request, control, findings)
    # Always look at both timing records, also after another failure. Missing files only count on their own.
    _check_stall_record(attempt_dir, findings, broken)
    captures = _check_captures(attempt_dir, request, control or {}, findings, broken)
    if not broken:
        ports = _check_result(attempt_dir, request, control, findings)
        if captures and (request["stack"] != "tcp" or ports):
            packets, settled = captures
            try:
                fabric_check.check_server_peers(packets, request["transition"]["binding"], control.get("binding_tuple"),
                                                findings.switch_ns, settled, ports)
            except (ValueError, KeyError, TypeError) as error:
                findings.problems.append(("ovs_flow_install", f"cannot verify the client address: {error}"))
        kept, allowed = folder_bytes(attempt_dir), taps.storage_bytes(
            request["stack"], request["path_case"], request["transition"]["binding"])
        if kept > allowed:
            findings.problems.append(("capture_loss", f"kept {kept} bytes, more than the planned {allowed}"))
    return findings


def _check_run(request, control, findings):
    """The controller reported success. Check that its evidence is there and says so too."""
    add = lambda failure, reason: findings.problems.append((failure, reason))  # noqa: E731
    if request["stack"] == "tcp":
        if control.get("tcp_sender_cc") != "cubic":
            add("endpoint_failure", "the TCP server did not report CUBIC")
    elif not control.get("interface_rx_complete"):
        add("capture_loss", "the receive counter samples do not cover the download")
    if control.get("path_verified") is not True or control.get("readiness_offset_ns") is None:
        add("ovs_flow_install", "the control record lacks readiness or verified forwarding")
    ready = (control.get("setup") or {}).get("server_ready_offset_ns")
    if ready is None or ready >= -SETUP_SLACK_NS:
        add("readiness_timeout", "the server was not ready 5 s before the start of the run")


def _check_stall_record(attempt_dir, findings, broken):
    path = attempt_dir / "instruments" / "stall_detector.json"
    try:
        findings.stall = read_json(path)
        if findings.stall.get("max_oversleep_ms") is None:
            raise StorageError("no samples")
    except (OSError, StorageError) as error:
        findings.stall = None
        if not broken:
            findings.problems.append(("capture_loss", f"no usable stall record: {error}"))


def _check_captures(attempt_dir, request, control, findings, broken):
    inst = attempt_dir / "instruments"
    binding, tcp = request["transition"]["binding"], request["stack"] == "tcp"
    plan = request["workload_plan"]
    planned = {tap: tuple(settings) for tap, settings in request["migration_taps"].items()}
    try:
        checks = read_json(inst / "packet_checks.json")
        findings.capture_starts_ns = tuple(sorted({
            row["scheduled_offsets_ns"][0] for row in (checks.get("captures") or {}).values()
            if row.get("scheduled_offsets_ns")}))
    except (OSError, StorageError, AttributeError) as error:
        if not broken:
            findings.problems.append(("capture_loss", f"unreadable capture record: {error}"))
        return
    if broken:
        errors = {tap: row["error"] for tap, row in (checks.get("captures") or {}).items() if row.get("error")}
        traces = {}
    else:
        records, traces, offsets = fabric_check.load_taps(
            inst, plan["monotonic_origin_ns"], tcp, planned, request["switch_offset_ns"],
            plan["observation_end_offset_ns"])
        errors = {tap: row["error"] for tap, row in records.items() if row.get("error")}
    clock = [tap for tap, error in errors.items() if error in CLOCK_ERRORS]
    # A capture clock failure rejects the download under every policy.
    if clock:
        findings.problems.append((CLOCK, f"{', '.join(clock)}: {errors[clock[0]]}"))
    if broken:
        return
    if "h8" in traces:
        try:
            back = check_server_clock(traces["h8"])
            if back > REORDER_NS:
                findings.reorder = (f"the server capture is out of order by {back / MS:.1f} ms, more than "
                                    f"{REORDER_NS / MS:g} ms")
        except ValueError as error:
            findings.problems.append((CLOCK, str(error)))
    other = [tap for tap in errors if tap not in clock]
    if other:
        findings.problems.append(("capture_loss", f"{', '.join(other)}: {errors[other[0]]}"))
    if not errors and {packet[2] for packet in traces.get("h8", ())} != {True, False}:
        findings.problems.append(("capture_loss", "the whole server capture lacks traffic in one or both directions"))
        return
    static = request["update_mode"] == "static_b"
    install = _check_install(inst, static, findings)
    if errors or install is None:
        return
    settled = None if static else install["datapath_purge"]["end_offset_ns"] + 10**9
    epoch = plan["monotonic_origin_ns"] + records["h8"]["wall_minus_mono_ns"]
    _check_route(attempt_dir, epoch, findings.switch_ns, settled, findings)
    if binding != "none":
        _check_fabric(attempt_dir, request, control, findings, records, traces, offsets, tcp, install)
    if request["stack"] in taps.SINGLE_SOCKET:
        try:
            clients = fabric_check.client_addresses(traces, control.get("binding_tuple"))
        except (KeyError, TypeError, ValueError) as error:
            findings.problems.append(("ovs_flow_install", f"invalid address change: {error}"))
            return
        if clients["status"] != "single" or not clients["h8_reconciled"]:
            findings.problems.append(("endpoint_failure", "the client did not keep one socket for the whole download"))
    return traces["h8"], settled


def _check_route(attempt_dir, epoch, switch, settled, findings):
    """Check the two server-side uplinks. A quiet interval proves nothing about the route."""
    samples = []
    try:
        with open(attempt_dir / "tc_samples.jsonl", encoding="utf-8") as stream:
            for line in stream:
                row = json.loads(line)
                if row["tc_samples_format_version"] != TC_FORMAT_VERSION or not math.isfinite(row["t_epoch"]):
                    raise ValueError("invalid queue sample version or time")
                pair = [row["devs"][dev] for dev in ("l4-eth1", "l4-eth2")]
                if all(d["status"] in ("ok", "partial") and type(d.get("sent_bytes")) is int
                       and d["sent_bytes"] >= 0 for d in pair):
                    samples.append((row["t_epoch"], pair[0]["sent_bytes"], pair[1]["sent_bytes"]))
        if not samples:
            raise ValueError("no usable uplink counters")
    except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
        findings.problems.append(("capture_loss", f"unreadable queue samples: {error}"))
        return
    # A sample starts before the counters are read. Use the next timestamp as its upper bound.
    if settled is None:
        wrong = any(two for _, _, two in samples)
    else:
        before = (epoch + switch - fabric_check.CLOCK_LIMIT_NS) / 1e9
        after = (epoch + settled + fabric_check.CLOCK_LIMIT_NS) / 1e9
        early = any(two and following[0] < before for (_, _, two), following in zip(samples, samples[1:]))
        late = [one for time, one, _ in samples if time > after]
        wrong = early or (len(late) >= 2 and late[-1] > late[0])
    if wrong:
        findings.problems.append(("ovs_flow_install", "server uplink counters contradict the planned route"))


def _check_install(inst, static, findings):
    """Both edge switches got their rules, and the cached ones were purged afterwards."""
    try:
        install = read_json(inst / "of_install.json")
        if install["out_port"] != (None if static else 2):
            raise StorageError("wrong output port for the planned route")
        if static:
            return install
        first = min(install[side]["start_offset_ns"] for side in ("data", "ack"))
        last = max(install[side]["end_offset_ns"] for side in ("data", "ack"))
        purge = install["datapath_purge"]
        if not findings.switch_ns <= first <= last <= purge["start_offset_ns"] <= purge["end_offset_ns"]:
            raise StorageError("the purge does not follow the install")
    except (OSError, StorageError, KeyError, TypeError) as error:
        findings.problems.append(("ovs_flow_install", f"no usable record of the route switch: {error}"))
        return
    took = purge["end_offset_ns"] - first
    if took > fabric_check.MAX_SKEW_NS:
        findings.warnings.append(("slow_switch", f"the route switch commands took {took / MS:.1f} ms, more than 25 ms"))
    return install


def _check_fabric(attempt_dir, request, control, findings, records, traces, offsets, tcp, install):
    try:
        result = fabric_check.fabric_evidence(
            traces, offsets, records, fabric_check.spine_holds(request["paths"]),
            read_json(attempt_dir / "forwarding" / "flows.json"),
            install, control["binding_tuple"], tcp)
    except (OSError, StorageError, ValueError, KeyError, TypeError) as error:
        findings.problems.append(("ovs_flow_install", f"cannot check the address change: {error}"))
        return
    skew = result["skew"]
    if skew["hold"]:
        findings.problems.append(("ovs_flow_install", "; ".join(skew["hold_reasons"])))
    if result["retired_bypass"]["status"] == "bypass_witnessed":
        findings.problems.append(("fabric_bypass", "the client still received packets on its retired address"))
    if skew["status"] == "skew_exceeded":
        findings.warnings.append(("slow_switch", "the two edge switches changed up to "
                                  f"{skew['worst_absolute_ns'] / MS:.1f} ms apart, more than 25 ms"))


def _check_quic_logs(inst, control, findings):
    # The launcher always redirects both endpoints to endpoint.log. The log may be empty.
    for role in ("server", "s0"):
        try:
            if control["interop_logs"][role] != "archived":
                raise ValueError(control["interop_logs"][role])
            with gzip.open(inst / f"interop-{role}-logs.tgz", "rb") as stream:
                with tarfile.open(fileobj=stream, mode="r|") as archive:
                    files = {member.name for member in archive if member.isfile()}
                while stream.read(65536):  # check the gzip trailer too
                    pass
            if f"interop-{role}/endpoint.log" not in files:
                raise ValueError("missing endpoint.log")
        except (KeyError, TypeError, OSError, EOFError, ValueError, tarfile.TarError, zlib.error) as error:
            findings.problems.append(("capture_loss", f"unusable {role} log archive: {error}"))


def _check_result(attempt_dir, request, control, findings):
    add = lambda failure, reason: findings.problems.append((failure, reason))  # noqa: E731
    wanted = request["workload_plan"]["objects"]["bulk"]
    if request["stack"] == "tcp":
        return _check_tcp_result(attempt_dir, request, wanted, findings)
    try:
        report = read_json(attempt_dir / "instruments" / "interop-window-s0.json")
        code = report["rc"]
        verified = (code == launch.FINISHED and report["body_bytes"] == wanted["bytes"]
                    and report["body_sha256"] == wanted["sha256"])
    except (OSError, StorageError, KeyError, TypeError) as error:
        add("capture_loss", f"the client left no usable report: {error}")
        return
    findings.finished = verified
    if code in (launch.FINISHED, launch.WRONG_FILE) and not verified:
        add("wrong_file", "the downloaded file has the wrong length or SHA-256")
    elif not verified and code != launch.OUT_OF_TIME:
        add("endpoint_failure", f"the client stopped with exit code {code}")
    elif verified:
        origin = request["workload_plan"]["monotonic_origin_ns"] / 1e9
        end = report.get("end_uptime_s")
        start = report.get("start_uptime_s", origin)
        if (not all(type(t) in (float, int) and math.isfinite(t) for t in (start, end))
                or not origin <= start <= end):
            add("capture_loss", "the QUIC client recorded no usable finish time")
    _check_quic_logs(attempt_dir / "instruments", control, findings)


def _check_tcp_result(attempt_dir, request, wanted, findings):
    add = lambda failure, reason: findings.problems.append((failure, reason))  # noqa: E731
    identity = request["workload_plan"]["identity"]
    try:
        final = None
        for row in iter_events(attempt_dir / "events" / "s0.jsonl", identity=identity):
            if row["kind"] == "request":
                final = row
    except FileNotFoundError:
        add("capture_loss", "the TCP client left no event stream")
        return
    except (OSError, ValueError, KeyError, TypeError) as error:
        add("corrupt_event_stream", f"corrupt TCP event stream: {error}")
        return
    if final is None:
        add("endpoint_failure", "the TCP client recorded no result")
        return
    data, extra = final["data"], final["extensions"]
    if data["status"] != "ok":
        add("endpoint_failure", f"the TCP download ended with status {data['status']}")
    elif data["app_delivered_bytes"] != wanted["bytes"] or extra.get("body_sha256") != wanted["sha256"]:
        add("wrong_file", "the downloaded file has the wrong length or SHA-256")
    elif data["end_offset_ns"] is None:
        add("corrupt_event_stream", "the TCP client recorded no finish time")
    else:
        findings.finished = True
    if extra.get("no_progress_deadline_ns") != request["tcp_deadline_ms"] * MS:
        add("endpoint_failure", "the TCP client did not use the planned retry deadline")
    if not findings.finished:
        return
    rebind = request["transition"]["binding"] != "none"
    legs = extra.get("legs")
    if not isinstance(legs, list) or not all(isinstance(leg, dict) for leg in legs):
        add("corrupt_event_stream", "the TCP client recorded no usable connection history")
    elif extra.get("retry_count") != int(rebind) or len(legs) != 1 + int(rebind):
        add("endpoint_failure", "the number of TCP connections does not match the planned address change")
    else:
        try:
            ports = tuple(int(leg["local_addr"].rsplit(":", 1)[1]) for leg in legs)
        except (AttributeError, IndexError, KeyError, ValueError):
            add("corrupt_event_stream", "invalid TCP client address")
            return
        if not rebind:
            return ports
        first, second = legs
        if (ports[0] == ports[1]
                or second.get("session_reused") is not False or not second.get("tls_version")
                or second.get("http_status") != 206 or second.get("range_start") is None
                or second["range_start"] != first.get("bytes_delivered")):
            add("endpoint_failure", "the TCP client did not resume on a fresh connection")
        return ports
