#!/usr/bin/env python3
"""One readiness-gated campaign attempt inside Containernet (Python 3.6, stdlib only).

Launched by pilot_experiment.py --attempt-request. Never imports host trp code:
it writes raw evidence (worker events from the adapters, tc samples, forwarding
dumps, control.json) and the host PilotBackend turns that into schema-v1 records.

Timing rule (adapter contract, PROVISIONAL): the controller witnesses the cohort
predicate (all N sessions published their readiness milestone, none terminal),
then applies the OpenFlow update or the static-control pseudo-event at that
witness + the predeclared transition_delay_ns.
"""

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time

CONTROL_VERSION = 1
TC_FORMAT_VERSION = 2
TERMINAL = ("ok", "error", "timeout", "censored", "not_started")
# Keep in sync with trp/backends/pilot.py FAILURE_CLASSES (a host test asserts it).
FAILURE_CLASSES = ("container_start", "ovs_flow_install", "readiness_timeout", "capture_loss",
                   "endpoint_failure", "unclean_teardown", "host_health", "timing_stall")
UPLINK_PORT = {"A": 1, "B": 2}
# Design-v2 N0 cookie (same value as topology.V2_N0_COOKIE): the re-installed
# route must carry it afterwards, which proves the replace happened.
V2_N0_COOKIE = "0x4"
# Fizz (mvfst) requires the leaf AKI; strict X.509 checks require CA key usage.
# Sections, not -addext, so the Containernet controller's OpenSSL 1.1 accepts it.
TLS_OPENSSL_CNF = """[req]
distinguished_name = dn
[dn]
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf_ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:trp.test
"""
TCP_SENDER_CC_PROBE = "cat /proc/sys/net/ipv4/tcp_congestion_control"
CLOCK_PROBE = ("python3 -c 'import time; print(repr(time.clock_gettime(time.CLOCK_MONOTONIC)), 1e-9)' "
               "2>/dev/null || awk '/^now at/ {print $3 / 1e9, 1e-9; exit}' /proc/timer_list")


class AttemptFailure(Exception):
    def __init__(self, failure_class, reason):
        assert failure_class in FAILURE_CLASSES, failure_class
        Exception.__init__(self, reason)
        self.failure_class = failure_class
        self.reason = reason


def mono_ns():
    return int(round(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e9))


class EventTail(object):
    """Incremental reader of one worker JSONL stream; only complete lines count."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.partial = b""

    def poll(self):
        try:
            with open(self.path, "rb") as stream:
                stream.seek(self.offset)
                data = stream.read()
        except (IOError, OSError):
            return []
        self.offset += len(data)
        lines = (self.partial + data).split(b"\n")
        self.partial = lines.pop()
        rows = []
        for line in lines:
            try:
                rows.append(json.loads(line.decode("utf-8")))
            except ValueError:
                continue  # the host validator reports corrupt streams; never gate on them
        return rows


def is_readiness_milestone(row):
    data = row.get("data") or {}
    return (row.get("kind") == "session" and data.get("status") == "active" and
            data.get("connection_ready_offset_ns") is not None and data.get("first_byte_offset_ns") is not None)


class Cohort(object):
    """Readiness predicate over all N planned sessions."""

    def __init__(self, session_ids):
        self.session_ids = list(session_ids)
        self.ready = {}
        self.ended = {}

    def observe(self, session_id, rows):
        for row in rows:
            if row.get("kind") != "session":
                continue
            if is_readiness_milestone(row):
                self.ready.setdefault(session_id, row["event_offset_ns"])
            elif (row.get("data") or {}).get("status") in TERMINAL:
                self.ended.setdefault(session_id, row["data"]["status"])

    def state(self):
        if self.ended:
            return "failed"
        return "ready" if all(sid in self.ready for sid in self.session_ids) else "waiting"


def await_readiness(tails, deadline_ns, now_ns=mono_ns, sleep=time.sleep, poll_s=0.01):
    """Return the controller's monotonic witness time of cohort readiness."""
    cohort = Cohort(tails)
    while True:
        for sid, tail in tails.items():
            cohort.observe(sid, tail.poll())
        state, witness = cohort.state(), now_ns()
        if state == "failed":
            raise AttemptFailure("readiness_timeout", "session(s) ended before cohort readiness: %r" % cohort.ended)
        if witness >= deadline_ns:
            missing = sorted(set(cohort.session_ids) - set(cohort.ready))
            raise AttemptFailure("readiness_timeout", "cohort not ready by the deadline; missing %r" % missing)
        if state == "ready":
            return witness, dict(cohort.ready)
        sleep(poll_s)


def sleep_until(target_ns, now_ns=mono_ns, sleep=time.sleep):
    while True:
        remaining = target_ns - now_ns()
        if remaining <= 0:
            return
        sleep(min(remaining / 1e9, 0.005))


def is_v2_request(request):
    """Design-v2 attempts carry an origin-relative switch time (no readiness-relative delay)."""
    return isinstance(request, dict) and request.get("switch_offset_ns") is not None


def apply_v2_transition(fabric, path_case, origin_ns, switch_offset_ns):
    """Run the v2 OpenFlow change in place (N0 reinstalls the same route, new cookie)."""
    rel = lambda seconds: int(round(seconds * 1e9)) - origin_ns  # noqa: E731
    try:
        stamps = fabric.reinstall_same_route(V2_N0_COOKIE) if path_case == "n0" else fabric.trigger_v2_update(2)
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "OpenFlow v2 update failed: %s" % error)
    name = ("reinstall same route (cookie %s)" % stamps["cookie"] if path_case == "n0"
            else "replace transit rules via sp2 (port 2)")
    operations = [dict(switch_id=switch, operation="%s, %s direction" % (name, direction),
                       requested_offset_ns=switch_offset_ns,
                       start_offset_ns=rel(stamps["mono_install_%s_start" % direction]),
                       end_offset_ns=rel(stamps["mono_install_%s_end" % direction]), status="ok", error=None)
                  for direction, switch in (("data", "l4"), ("ack", "l1"))]
    return dict(control_start_offset_ns=rel(stamps["mono_start"]), control_end_offset_ns=rel(stamps["mono_end"]),
                operations=operations, install_stamps=stamps)


def apply_transition(fabric, mode, interruption_ms, origin_ns, requested_offset_ns):
    """Run the planned OpenFlow update (or nothing for a control); return control fields."""
    rel = lambda seconds: int(round(seconds * 1e9)) - origin_ns  # noqa: E731
    if mode in ("static_a", "static_b"):
        return dict(pseudo_event_offset_ns=mono_ns() - origin_ns, operations=[])
    try:
        stamps = fabric.trigger_sdn_update(blackout_ms=float(interruption_ms))
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "OpenFlow update failed: %s" % error)
    start, end = rel(stamps["mono_start"]), rel(stamps["mono_end"])
    ops = []
    if stamps["mono_removed"] is not None:
        ops += [("remove uplinks cookie=0x2 (interruption)", start, rel(stamps["mono_removed"]))]
    ops += [("install uplinks via sp2 (port 2)", rel(stamps["mono_install"]), end)]
    operations = [dict(switch_id=switch, operation=name, requested_offset_ns=requested_offset_ns,
                       start_offset_ns=op_start, end_offset_ns=op_end, status="ok", error=None)
                  for name, op_start, op_end in ops for switch in ("l1", "l4")]
    return dict(control_start_offset_ns=start, control_end_offset_ns=end, operations=operations)


def uplink_ports(dump_text):
    """Output ports of the cookie=0x2 transit rules in an ovs-ofctl dump-flows text."""
    ports = set()
    for line in dump_text.splitlines():
        if "cookie=0x2," in line and "actions=output:" in line:
            ports.add(int(line.rsplit("actions=output:", 1)[1].split(",")[0].strip()))
    return ports


def v2_uplink_ports(dump_text, cookies=("0x2", "0x4")):
    """Output ports of the v2 transit rules (any known cookie) plus observed cookies."""
    ports, seen = set(), set()
    for line in dump_text.splitlines():
        if "actions=output:" not in line:
            continue
        for cookie in cookies:
            if "cookie=%s," % cookie in line:
                ports.add(int(line.rsplit("actions=output:", 1)[1].split(",")[0].strip()))
                seen.add(cookie)
    return ports, seen


def verify_path_v2(dumps, path, cookie=None):
    """Both edge leaves forward only toward the expected spine, under `cookie` when given."""
    want = {UPLINK_PORT[path]}
    for switch in ("l1", "l4"):
        ports, seen = v2_uplink_ports(dumps[switch])
        if ports != want or (cookie is not None and seen != {cookie}):
            return False
    return True


def verify_path(dumps, path):
    """Both edge leaves forward only toward the expected spine."""
    want = {UPLINK_PORT[path]}
    return all(uplink_ports(dumps[switch]) == want for switch in ("l1", "l4"))


def clock_spread_ns(samples):
    """PROVISIONAL bound: widest interval containing each bracketed endpoint read.

    Each sample is (controller_before_ns, endpoint_read_ns, controller_after_ns,
    endpoint_resolution_ns). On one kernel the read must fall inside its bracket.
    """
    if not samples:
        return None
    return max(int(max(t1, r + res) - min(t0, r - res)) for t0, r, t1, res in samples)


class TcSampler(object):
    """Background egress-root qdisc sampler writing tagged v2 rows."""

    def __init__(self, fabric, path, interval_s=0.05, snapshot=None):
        self.fabric, self.path, self.interval_s = fabric, path, interval_s
        self.snapshot = snapshot or fabric.snapshot_qdiscs
        self.rows, self.error = 0, None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def _run(self):
        try:
            with open(self.path, "x") as stream:
                while not self.stop_event.is_set():
                    row = {"tc_samples_format_version": TC_FORMAT_VERSION, "t_epoch": time.time(),
                           "devs": self.snapshot()}
                    stream.write(json.dumps(row, sort_keys=True) + "\n")
                    stream.flush()
                    self.rows += 1
                    self.stop_event.wait(self.interval_s)
        except Exception as error:  # surfaced as capture_loss by stop()
            self.error = str(error)

    def start(self):
        self.thread.start()

    def halt(self):
        self.stop_event.set()
        self.thread.join(timeout=5.0)

    def check(self):
        if self.thread.is_alive() or self.error or not self.rows:
            raise AttemptFailure("capture_loss", "tc sampler failed (rows=%d): %s" % (self.rows, self.error))


def parse_proc_stat_line(text):
    """Parse the aggregate `cpu ...` line from /proc/stat into a tick dict."""
    fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    for line in text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            return dict((name, int(parts[idx])) for idx, name in enumerate(fields) if idx < len(parts))
    return None


def parse_pid_stat(text):
    """Parse /proc/<pid>/stat safely even when comm contains spaces or parens."""
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen < 0 or rparen <= lparen:
        return None
    comm = text[lparen + 1:rparen]
    rest = text[rparen + 2:].split()
    if len(rest) < 18:
        return None
    # After ')': rest[0]=state (field 3), rest[11]=utime (field 14), rest[12]=stime (15), rest[17]=num_threads (20).
    return dict(comm=comm, utime=int(rest[11]), stime=int(rest[12]), threads=int(rest[17]))


def _compute_steal_pct(start_ticks, end_ticks):
    if not start_ticks or not end_ticks:
        return None
    fields = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    deltas = dict((k, max(0, end_ticks.get(k, 0) - start_ticks.get(k, 0))) for k in fields)
    total = sum(deltas.values())
    if total <= 0:
        return None
    return round(100.0 * deltas["steal"] / float(total), 4)


class StallSampler(object):
    """Lightweight 1 ms periodic timer-stall and /proc/stat L2-steal sampler (Python 3.6)."""

    def __init__(self, path, origin_ns, period_ns=1000000, threshold_ms=5.0, proc_stat_path="/proc/stat"):
        self.path = path
        self.origin_ns = int(origin_ns)
        self.period_ns = int(period_ns)
        self.threshold_ms = float(threshold_ms)
        self.proc_stat_path = proc_stat_path
        self.priority = "default"
        self.error = None
        self.result = None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def _read_proc_stat(self):
        try:
            with open(self.proc_stat_path, "r") as stream:
                return parse_proc_stat_line(stream.read())
        except (IOError, OSError):
            return None

    def _set_priority(self):
        for name, policy in (("sched_fifo:50", getattr(os, "SCHED_FIFO", None)),
                             ("sched_rr:50", getattr(os, "SCHED_RR", None))):
            if policy is None or not hasattr(os, "sched_setscheduler"):
                continue
            try:
                os.sched_setscheduler(0, policy, os.sched_param(50))
                self.priority = name
                return
            except OSError:
                continue

    def _run(self):
        self._set_priority()
        start_ticks = self._read_proc_stat()
        oversleeps = []
        top_stalls = []
        period_ns = self.period_ns
        next_target = mono_ns() + period_ns
        while not self.stop_event.is_set():
            remaining = next_target - mono_ns()
            if remaining > 0:
                time.sleep(remaining / 1e9)
            actual = mono_ns()
            over = actual - next_target
            if over < 0:
                over = 0
            oversleeps.append(over)
            if len(top_stalls) < 10 or over > top_stalls[-1][0]:
                top_stalls.append((over, actual - self.origin_ns))
                top_stalls.sort(key=lambda item: item[0], reverse=True)
                if len(top_stalls) > 10:
                    top_stalls.pop()
            next_target += period_ns
            if actual > next_target:
                next_target = actual + period_ns
        end_ticks = self._read_proc_stat()
        count = len(oversleeps)
        if count:
            ordered = sorted(oversleeps)
            max_ms = round(ordered[-1] / 1e6, 4)
            p99_idx = min(count - 1, max(0, int((count * 99 + 99) // 100) - 1))
            p50_idx = min(count - 1, max(0, int((count * 50 + 99) // 100) - 1))
            p99_ms = round(ordered[p99_idx] / 1e6, 4)
            p50_ms = round(ordered[p50_idx] / 1e6, 4)
            stalled = bool(max_ms > self.threshold_ms)
        else:
            max_ms = p99_ms = p50_ms = None
            stalled = False
        self.result = dict(
            schema_version=1,
            period_ms=round(period_ns / 1e6, 4),
            threshold_ms=self.threshold_ms,
            priority=self.priority,
            samples=count,
            max_oversleep_ms=max_ms,
            p99_oversleep_ms=p99_ms,
            p50_oversleep_ms=p50_ms,
            steal_pct=_compute_steal_pct(start_ticks, end_ticks),
            start_cpu_ticks=start_ticks,
            end_cpu_ticks=end_ticks,
            stalled=stalled,
            top_stalls=[dict(offset_ns=off, oversleep_ms=round(ov / 1e6, 4)) for ov, off in top_stalls],
        )
        try:
            with open(self.path, "x") as stream:
                json.dump(self.result, stream, indent=2, sort_keys=True)
        except Exception as error:
            self.error = str(error)

    def start(self):
        self.thread.start()

    def halt(self):
        self.stop_event.set()
        self.thread.join(timeout=5.0)


class CpuSampler(object):
    """Low-overhead /proc CPU sampler for calibration attempts (host + h1/h8 PID namespaces)."""

    def __init__(self, host_pids, path, interval_s=0.5, proc_root="/proc"):
        self.host_pids = dict(host_pids or {})
        self.path = path
        self.interval_s = float(interval_s)
        self.proc_root = proc_root
        self.clk_tck = int(os.sysconf("SC_CLK_TCK"))
        self.cpu_count = int(os.cpu_count() or 1)
        self.ns_by_host = {}
        for hname, pid in self.host_pids.items():
            try:
                self.ns_by_host[hname] = os.readlink(os.path.join(self.proc_root, str(pid), "ns", "pid"))
            except OSError:
                pass
        self.host_by_ns = dict((ns, hname) for hname, ns in self.ns_by_host.items())
        self.rows, self.error = 0, None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def sample_once(self):
        host_ticks = None
        try:
            with open(os.path.join(self.proc_root, "stat"), "r") as fh:
                host_ticks = parse_proc_stat_line(fh.read())
        except OSError:
            pass
        endpoints = dict((hname, []) for hname in sorted(self.host_pids))
        if self.host_by_ns:
            try:
                entries = os.listdir(self.proc_root)
            except OSError:
                entries = []
            for name in entries:
                if not name.isdigit():
                    continue
                try:
                    ns = os.readlink(os.path.join(self.proc_root, name, "ns", "pid"))
                except OSError:
                    continue
                hname = self.host_by_ns.get(ns)
                if hname is None:
                    continue
                try:
                    with open(os.path.join(self.proc_root, name, "stat"), "r") as fh:
                        parsed = parse_pid_stat(fh.read())
                except OSError:
                    continue
                if parsed is not None:
                    parsed["pid"] = int(name)
                    endpoints[hname].append(parsed)
        return dict(t_mono_ns=mono_ns(), t_epoch=time.time(), clk_tck=self.clk_tck,
                    cpu_count=self.cpu_count, host=host_ticks, endpoints=endpoints)

    def _run(self):
        try:
            with open(self.path, "x") as stream:
                while not self.stop_event.is_set():
                    stream.write(json.dumps(self.sample_once(), sort_keys=True) + "\n")
                    stream.flush()
                    self.rows += 1
                    self.stop_event.wait(self.interval_s)
        except Exception as error:
            self.error = str(error)

    def start(self):
        self.thread.start()

    def halt(self):
        self.stop_event.set()
        self.thread.join(timeout=5.0)


class Endpoints(object):
    """docker exec into the Containernet endpoint containers (mn.h1, mn.h8)."""

    def __init__(self, run_id):
        self.run_id = run_id

    def popen(self, host, argv, cwd, env, log_path):
        args = ["docker", "exec", "-w", cwd]
        for key in sorted(env):
            args += ["-e", "%s=%s" % (key, env[key])]
        with open(log_path, "x") as log:
            return subprocess.Popen(args + ["mn." + host] + list(argv), stdout=log, stderr=subprocess.STDOUT)

    def run(self, host, script, timeout=10):
        proc = subprocess.Popen(["docker", "exec", "mn." + host, "sh", "-c", script],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err

    def link_shared_dir(self, host):
        # Adapter commands use /run/trp; point it at this run's bind mount.
        rc, _, err = self.run(host, "rm -f /run/trp && ln -s /shared/results/%s /run/trp" % self.run_id)
        if rc:
            raise AttemptFailure("endpoint_failure", "cannot link /run/trp on %s: %s" % (host, err.strip()))


_PATTERN_CHUNK = bytes(range(256)) * 4096


def object_content(size):
    """Deterministic object bytes; trp.runner derives the planned digests from the same rule."""
    pattern = bytes(range(256))
    return (pattern * (size // 256 + 1))[:size]


def write_objects(out_dir, objects):
    www = os.path.join(out_dir, "www")
    os.makedirs(www)
    chunk_len = len(_PATTERN_CHUNK)
    for obj_id, spec in sorted(objects.items()):
        path = spec["path"]
        if os.path.isabs(path) or ".." in path.split("/"):
            raise AttemptFailure("endpoint_failure", "unsafe fixture path for object %s" % obj_id)
        target = os.path.join(www, path)
        parent = os.path.dirname(target)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        remaining = int(spec["bytes"])
        digest = hashlib.sha256()
        with open(target, "xb") as stream:
            while remaining >= chunk_len:
                stream.write(_PATTERN_CHUNK)
                digest.update(_PATTERN_CHUNK)
                remaining -= chunk_len
            if remaining:
                tail = _PATTERN_CHUNK[:remaining]
                stream.write(tail)
                digest.update(tail)
        if digest.hexdigest() != spec["sha256"]:
            raise AttemptFailure("endpoint_failure", "object %s digest does not match the content rule" % obj_id)


def tls_fixture_commands(out_dir):
    tls = os.path.join(out_dir, "tls")
    ca_key, leaf_csr, cnf = [os.path.join(tls, name) for name in ("ca.key", "leaf.csr", "x509.cnf")]
    return (
        ["openssl", "req", "-x509", "-config", cnf, "-extensions", "ca_ext", "-newkey", "rsa:2048", "-nodes",
         "-days", "2", "-subj", "/CN=trp-attempt-ca", "-keyout", ca_key, "-out", os.path.join(tls, "ca.pem")],
        ["openssl", "req", "-new", "-config", cnf, "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=trp.test",
         "-keyout", os.path.join(out_dir, "key.pem"), "-out", leaf_csr],
        ["openssl", "x509", "-req", "-in", leaf_csr, "-CA", os.path.join(tls, "ca.pem"), "-CAkey", ca_key,
         "-CAcreateserial", "-days", "2", "-extfile", cnf, "-extensions", "leaf_ext",
         "-out", os.path.join(out_dir, "cert.pem")],
    )


def write_fixtures(out_dir, objects):
    write_objects(out_dir, objects)
    tls = os.path.join(out_dir, "tls")
    os.makedirs(tls)
    with open(os.path.join(tls, "x509.cnf"), "x") as stream:
        stream.write(TLS_OPENSSL_CNF)
    for argv in tls_fixture_commands(out_dir):
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        _, err = proc.communicate()
        if proc.returncode:
            raise AttemptFailure("endpoint_failure", "TLS fixture generation failed: %s" % err.strip())


def write_worker_plans(out_dir, plan):
    os.makedirs(os.path.join(out_dir, "plans"))
    for session in plan["sessions"]:
        with open(os.path.join(out_dir, "plans", session["session_id"] + ".plan.json"), "x") as stream:
            json.dump(plan, stream, sort_keys=True)
    os.makedirs(os.path.join(out_dir, "events"))


def remove_private_keys(out_dir):
    # Keys exist only while the server runs; never leave them in evidence.
    for path in (os.path.join(out_dir, "key.pem"), os.path.join(out_dir, "tls", "ca.key")):
        if os.path.exists(path):
            os.unlink(path)


def listener_probe(stack):
    """Exit 0 when h8 has the server socket, 1 when not. The mvfst image has no ss."""
    # Match port 443 (01BB) and TCP LISTEN or unconnected UDP.
    proto, state = ("tcp", "0A") if stack == "tcp_tls" else ("udp", "07")
    return "awk '$2 ~ /:01BB$/ && $4 == \"%s\" {ready=1} END {exit !ready}' /proc/net/%s" % (state, proto)


def wait_listening(endpoints, stack, proc, timeout_s=6.0):
    script = listener_probe(stack)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AttemptFailure("endpoint_failure", "server exited early with %s" % proc.returncode)
        rc, _, err = endpoints.run("h8", script)
        if rc == 0:
            return
        if rc != 1:
            raise AttemptFailure("endpoint_failure", "cannot check server listener: %s" % err.strip())
        time.sleep(0.1)
    raise AttemptFailure("endpoint_failure", "server not listening on :443 within %.1fs" % timeout_s)


def dump_flows(fabric):
    try:
        return fabric.snapshot_flow_stats()
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "cannot dump flows: %s" % error)


def probe_clock(endpoints, hosts):
    samples, readers = [], []
    for host in hosts:
        t0 = mono_ns()
        rc, out, _ = endpoints.run(host, CLOCK_PROBE)
        t1 = mono_ns()
        fields = out.split()
        if rc or len(fields) != 2:
            return None, dict(method="unavailable on " + host, samples=[])
        samples.append((t0, int(round(float(fields[0]) * 1e9)), t1, int(round(float(fields[1]) * 1e9))))
    return clock_spread_ns(samples), dict(
        method="PROVISIONAL bracketed paired CLOCK_MONOTONIC reads (controller before/after docker exec) "
               "on %s at readiness; uncertainty = widest bracket containing each read" % ",".join(hosts),
        samples=[list(s) for s in samples])


def execute_v2(fabric, request, out_dir, endpoints, control, set_phase):
    """Design-v2 attempt: origin-relative seeded switch, instruments on by default."""
    import pilot_v2
    plan = request["workload_plan"]
    origin = plan["monotonic_origin_ns"]
    stack, path_case, mode = request["stack"], request["path_case"], request["update_mode"]
    switch_offset_ns = int(request["switch_offset_ns"])
    static = mode in ("static_a", "static_b")
    stop_at = origin + plan["observation_end_offset_ns"] + request["drain_grace_ns"]
    set_phase("endpoint_failure")
    objects = {key: dict(spec, path=spec["path"][1:] if spec["path"].startswith("/") else spec["path"])
               for key, spec in plan["objects"].items()}
    write_fixtures(out_dir, objects)
    write_worker_plans(out_dir, plan)
    os.makedirs(os.path.join(out_dir, "forwarding"))
    os.makedirs(os.path.join(out_dir, "logs"))
    for host in ("h1", "h8"):
        endpoints.link_shared_dir(host)

    set_phase("ovs_flow_install")
    try:
        fabric.set_active_path("A")
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "initial path A: %s" % error)
    flows = dict(initial_path="A", initial=dump_flows(fabric))
    if not verify_path_v2(flows["initial"], "A", "0x2"):
        raise AttemptFailure("ovs_flow_install", "initial forwarding is not on path A")
    cbr = request.get("cbr")
    if cbr is not None:
        try:
            fabric.install_cbr_pinned_flows()
        except (RuntimeError, OSError) as error:
            raise AttemptFailure("ovs_flow_install", "CBR pinned flows: %s" % error)
        # No broadcast ARP under secure fail-mode; pin the competitor pair statically.
        for host, ip, mac in (("h7", "10.0.0.2", "00:00:00:00:00:02"),
                              ("h2", "10.0.0.7", "00:00:00:00:00:07")):
            rc, _, err = endpoints.run(host, "ip neigh replace %s lladdr %s nud permanent dev %s-eth0"
                                       % (ip, mac, host))
            if rc:
                raise AttemptFailure("endpoint_failure", "CBR static ARP on %s: %s" % (host, err.strip()))

    set_phase("endpoint_failure")
    instrument = pilot_v2.V2Instrument(stack, out_dir, endpoints, origin, mono_ns)
    commands = {c["endpoint_id"]: c for c in request["commands"]}
    server = commands["server-h8"]
    procs, cbr_procs = {}, {}
    procs["server-h8"] = endpoints.popen("h8", server["argv"], server["cwd"], server["env"],
                                           os.path.join(out_dir, "logs", "server-h8.log"))
    sampler = None
    stall_sampler = None
    stall_cfg = request.get("stall_detector")
    use_stall = isinstance(stall_cfg, dict) and stall_cfg.get("enabled") is True
    try:
        instrument.start()
        wait_listening(endpoints, stack, procs["server-h8"])
        ready_ns = mono_ns()
        control["setup"]["server_ready_offset_ns"] = ready_ns - origin
        control["setup"]["elapsed_ns"] = ready_ns - origin + control["setup"]["allowance_ns"]
        if ready_ns >= origin:
            raise AttemptFailure("readiness_timeout", "fabric and server setup exceeded the workload origin")
        if cbr is not None:
            # Receiver first, so the first datagram already counts; both stop on their own.
            cbr_stop = origin + plan["observation_end_offset_ns"]
            for role, host, argv in (("receiver", cbr["receiver"], pilot_v2.cbr_receiver_argv(cbr_stop)),
                                     ("sender", cbr["sender"], pilot_v2.cbr_sender_argv("10.0.0.2", cbr_stop))):
                cbr_procs[role] = endpoints.popen(host, argv, "/", {},
                                                  os.path.join(instrument.path, "cbr-%s.log" % role))
        sleep_until(origin + 1)
        set_phase("capture_loss")
        # Includes the mode-S bottlenecks (l1-eth3, l4-eth4): backlog and drops through the switch.
        sampler = TcSampler(fabric, os.path.join(out_dir, "tc_samples.jsonl"), snapshot=fabric.snapshot_v2_qdiscs)
        sampler.start()
        if use_stall:
            inst_dir = os.path.join(out_dir, "instruments")
            if not os.path.isdir(inst_dir):
                os.mkdir(inst_dir)
            stall_sampler = StallSampler(
                os.path.join(inst_dir, "stall_detector.json"),
                origin,
                threshold_ms=float(stall_cfg.get("max_oversleep_ms", 5.0)),
            )
            stall_sampler.start()
        set_phase("endpoint_failure")
        tails = {}
        for session in plan["sessions"]:
            sid = session["session_id"]
            cmd = commands["client-h1-" + sid]
            procs[cmd["endpoint_id"]] = endpoints.popen("h1", cmd["argv"], cmd["cwd"], cmd["env"],
                                                          os.path.join(out_dir, "logs", cmd["endpoint_id"] + ".log"))
            tails[sid] = EventTail(os.path.join(out_dir, "events", sid + ".jsonl"))

        set_phase("readiness_timeout")
        if plan.get("workload") == "pageload":
            # Pageload readiness is P0 completion; switch is readiness + 12 s + phi*L.
            readiness_deadline = origin + plan["observation_end_offset_ns"] - int(plan["readiness_end_offset_ns"])
            _, milestones = await_readiness(tails, readiness_deadline)
            readiness = milestones["s0"]
            switch_offset_ns = readiness + int(request["switch_offset_ns"])
            stop_at = min(stop_at, origin + readiness + int(plan["readiness_end_offset_ns"]) + request["drain_grace_ns"])
            instrument.start_capture(path_case, switch_offset_ns)
        else:
            instrument.start_capture(path_case, switch_offset_ns)
            # The cohort must be ready 1 s before the seeded switch to hold a pre-switch baseline.
            witness, milestones = await_readiness(tails, origin + switch_offset_ns - 1000000000)
            readiness = witness - origin
        control.update(readiness_offset_ns=readiness, session_readiness_offset_ns=milestones)
        if stack == "tcp_tls":
            set_phase("endpoint_failure")
            rc, out, err = endpoints.run("h8", TCP_SENDER_CC_PROBE)
            control["tcp_sender_cc"] = out.strip() if rc == 0 else None
            if rc:
                raise AttemptFailure("endpoint_failure", "cannot read TCP sender h8 congestion control: %s" % err.strip())
            if control["tcp_sender_cc"] != "cubic":
                raise AttemptFailure("endpoint_failure", "TCP sender h8 must use cubic, found %r" % control["tcp_sender_cc"])
        uncertainty, clock = probe_clock(endpoints, ("h1", "h8"))
        control["clock"] = dict(clock, correlation_uncertainty_ns=uncertainty)

        set_phase("ovs_flow_install")
        control["switch_offset_ns"] = switch_offset_ns
        # Snapshot (cwnd, TcpExt, backlog) in the background just before the
        # switch; the flip itself waits for nothing but the seeded time.
        sleep_until(origin + switch_offset_ns - pilot_v2.AT_SWITCH_LEAD_NS)
        instrument.start_at_switch(fabric)
        sleep_until(origin + switch_offset_ns)
        control["transition_lateness_ns"] = mono_ns() - origin - switch_offset_ns
        if static:
            control["pseudo_event_offset_ns"] = mono_ns() - origin
            stamps = {}
        else:
            control["requested_offset_ns"] = switch_offset_ns
            applied = apply_v2_transition(fabric, path_case, origin, switch_offset_ns)
            stamps = applied.pop("install_stamps")
            control.update(applied)
        instrument.record_install(stamps)
        event = control["pseudo_event_offset_ns"] if static else instrument.install["data"]["end_offset_ns"]
        if event is not None:
            instrument.start_after_switch(event)
        final = "A" if (static or path_case == "n0") else "B"
        flows.update(final_path=final, final=dump_flows(fabric))
        control["path_verified"] = verify_path_v2(flows["final"], final, V2_N0_COOKIE if path_case == "n0" else "0x2")
        if not control["path_verified"]:
            raise AttemptFailure("ovs_flow_install", "forwarding is not on path %s after the switch" % final)

        set_phase("endpoint_failure")
        clients = [name for name in procs if name.startswith("client-")]
        while mono_ns() < stop_at and any(procs[name].poll() is None for name in clients):
            time.sleep(0.05)
    finally:
        if control["setup"]["elapsed_ns"] is None:
            control["setup"]["failed_after_ns"] = mono_ns() - origin + control["setup"]["allowance_ns"]
        for name, proc in procs.items():
            if proc.poll() is None:
                proc.kill()
            control["exit_codes"][name] = proc.wait()
        reports, cbr_deadline = {}, mono_ns() + 2000000000
        for role, proc in cbr_procs.items():
            # Both stop themselves at the observation end (the normal exit path
            # reaches here then); after a failure, kill them within 2 s.
            while proc.poll() is None and mono_ns() < cbr_deadline:
                time.sleep(0.05)
            if proc.poll() is None:
                proc.kill()
            control["exit_codes"]["cbr-" + role] = proc.wait()
            try:
                with open(os.path.join(instrument.path, "cbr-%s.log" % role)) as stream:
                    reports[role] = pilot_v2.last_json_line(stream.read())
            except (IOError, OSError):
                reports[role] = None
        if cbr is not None:
            instrument.record_cbr(dict(cbr, **pilot_v2.cbr_record(reports.get("sender"), reports.get("receiver"))))
        if stack in ("quiche", "mvfst"):
            # O40 QUIC server counters normally land here through the /run/trp link;
            # otherwise pull them from h8. A missing or empty file is recorded, never skipped.
            fname = "%s-server.jsonl" % stack
            dst = os.path.join(instrument.path, fname)
            missing = None
            if not os.path.isfile(dst):
                rc, out, err = endpoints.run("h8", "cat /run/trp/instruments/%s" % fname)
                if rc == 0 and out:
                    with open(dst, "w") as stream:
                        stream.write(out)
                else:
                    missing = "not on h8 (rc %s): %s" % (rc, err.strip()[:200])
            elif os.path.getsize(dst) == 0:
                missing = "empty file"
            control["quic_server_counters"] = "present" if missing is None else "missing: " + missing
        if stall_sampler is not None:
            stall_sampler.halt()
        if sampler is not None:
            sampler.halt()
        instrument.stop(control["pseudo_event_offset_ns"])
        with open(os.path.join(out_dir, "forwarding", "flows.json"), "x") as stream:
            json.dump(flows, stream, indent=2, sort_keys=True)
    sampler.check()
    control["tc_rows"] = sampler.rows
    bad = {name: code for name, code in control["exit_codes"].items()
           if name.startswith("client-") and code not in (0, 1)}
    if bad:
        raise AttemptFailure("endpoint_failure", "adapter exits outside the contract: %r" % bad)


def execute(fabric, request, out_dir, endpoints, control, set_phase):
    """Everything after fabric.start(); fills ``control`` as evidence accumulates."""
    if is_v2_request(request):
        return execute_v2(fabric, request, out_dir, endpoints, control, set_phase)
    plan, mode = request["workload_plan"], request["update_mode"]
    origin = plan["monotonic_origin_ns"]
    stack = request["stack"]
    set_phase("endpoint_failure")
    # Keep the HTTP origin-form paths in worker plans; strip exactly one URI slash for disk.
    objects = {key: dict(spec, path=spec["path"][1:] if spec["path"].startswith("/") else spec["path"])
               for key, spec in plan["objects"].items()}
    write_fixtures(out_dir, objects)
    write_worker_plans(out_dir, plan)
    os.makedirs(os.path.join(out_dir, "forwarding"))
    os.makedirs(os.path.join(out_dir, "logs"))
    for host in ("h1", "h8"):
        endpoints.link_shared_dir(host)

    set_phase("ovs_flow_install")
    initial = "B" if mode == "static_b" else "A"
    try:
        fabric.set_active_path(initial)
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "initial path %s: %s" % (initial, error))
    flows = dict(initial_path=initial, initial=dump_flows(fabric))
    if not verify_path(flows["initial"], initial):
        raise AttemptFailure("ovs_flow_install", "initial forwarding is not on path %s" % initial)

    set_phase("endpoint_failure")
    commands = {c["endpoint_id"]: c for c in request["commands"]}
    mechanism = None
    if request.get("instrumentation") == "mech-followup-v1":
        from pilot_mechanism import Mechanism
        mechanism = Mechanism(stack, out_dir, endpoints, commands)
        commands = mechanism.commands
    server = commands["server-h8"]
    procs = {}
    procs["server-h8"] = endpoints.popen("h8", server["argv"], server["cwd"], server["env"],
                                         os.path.join(out_dir, "logs", "server-h8.log"))
    sampler = None
    cpu_sampler = None
    stall_sampler = None
    ping_proc = None
    is_calibration = request.get("calibration") is True
    stall_cfg = request.get("stall_detector")
    use_stall = isinstance(stall_cfg, dict) and stall_cfg.get("enabled") is True
    try:
        if mechanism is not None:
            mechanism.start()
        wait_listening(endpoints, stack, procs["server-h8"])
        if mono_ns() >= origin:
            raise AttemptFailure("readiness_timeout", "fabric and server setup exceeded the workload origin")
        # Pinned adapters require the origin to have passed at launch.
        sleep_until(origin + 1)
        set_phase("capture_loss")
        sampler = TcSampler(fabric, os.path.join(out_dir, "tc_samples.jsonl"))
        sampler.start()
        if use_stall:
            inst_dir = os.path.join(out_dir, "instruments")
            if not os.path.isdir(inst_dir):
                os.mkdir(inst_dir)
            stall_sampler = StallSampler(
                os.path.join(inst_dir, "stall_detector.json"),
                origin,
                threshold_ms=float(stall_cfg.get("max_oversleep_ms", 5.0)),
            )
            stall_sampler.start()
        if is_calibration:
            # Keep sidecars out of top-level event-stream discovery (runner globs *.jsonl there).
            os.mkdir(os.path.join(out_dir, "calibration"))
            host_pids = dict((h, getattr(fabric.hosts[h], "pid", None))
                             for h in ("h1", "h8") if h in getattr(fabric, "hosts", {}))
            host_pids = dict((h, p) for h, p in host_pids.items() if isinstance(p, int) and p > 1)
            cpu_sampler = CpuSampler(host_pids, os.path.join(out_dir, "calibration", "cpu_samples.jsonl"))
            cpu_sampler.start()
            # -w: killing `docker exec` does not stop ping inside h1, so ping ends itself after the attempt window.
            ping_s = (plan["observation_end_offset_ns"] + request["drain_grace_ns"]) // 1000000000 + 1
            ping_proc = endpoints.popen("h1", ["ping", "-D", "-i", "0.5", "-w", str(ping_s), "-n", "10.0.0.8"],
                                        "/run/trp", {}, os.path.join(out_dir, "calibration", "rtt_ping.log"))
        set_phase("endpoint_failure")
        tails = {}
        for session in plan["sessions"]:
            sid = session["session_id"]
            cmd = commands["client-h1-" + sid]
            procs[cmd["endpoint_id"]] = endpoints.popen("h1", cmd["argv"], cmd["cwd"], cmd["env"],
                                                        os.path.join(out_dir, "logs", cmd["endpoint_id"] + ".log"))
            tails[sid] = EventTail(os.path.join(out_dir, "events", sid + ".jsonl"))

        set_phase("readiness_timeout")
        delay, window = request["transition_delay_ns"], request["post_transition_window_ns"]
        deadline = origin + plan["observation_end_offset_ns"] - delay - window
        witness, milestones = await_readiness(tails, deadline)
        readiness = witness - origin
        control.update(readiness_offset_ns=readiness, session_readiness_offset_ns=milestones)
        if stack == "tcp_tls":
            set_phase("endpoint_failure")
            rc, out, err = endpoints.run("h8", TCP_SENDER_CC_PROBE)
            control["tcp_sender_cc"] = out.strip() if rc == 0 else None
            if rc:
                raise AttemptFailure("endpoint_failure", "cannot read TCP sender h8 congestion control: %s" % err.strip())
            if control["tcp_sender_cc"] != "cubic":
                raise AttemptFailure("endpoint_failure", "TCP sender h8 must use cubic, found %r" % control["tcp_sender_cc"])
        uncertainty, clock = probe_clock(endpoints, ("h1", "h8"))
        control["clock"] = dict(clock, correlation_uncertainty_ns=uncertainty)

        set_phase("ovs_flow_install")
        target = readiness + delay
        if mechanism is not None:
            mechanism.window(origin + target)
        if mode not in ("static_a", "static_b"):
            control["requested_offset_ns"] = target
        sleep_until(origin + target)
        control["transition_lateness_ns"] = mono_ns() - origin - target
        control.update(apply_transition(fabric, mode, request["requested_interruption_ms"], origin, target))
        final = initial if mode in ("static_a", "static_b") else "B"
        flows.update(final_path=final, final=dump_flows(fabric))
        control["path_verified"] = verify_path(flows["final"], final)
        if not control["path_verified"]:
            raise AttemptFailure("ovs_flow_install", "forwarding is not on path %s after the transition" % final)

        set_phase("endpoint_failure")
        stop_at = origin + plan["observation_end_offset_ns"] + request["drain_grace_ns"]
        clients = [name for name in procs if name.startswith("client-")]
        while mono_ns() < stop_at and any(procs[name].poll() is None for name in clients):
            time.sleep(0.05)
    finally:
        for name, proc in procs.items():
            if proc.poll() is None:
                proc.kill()
            control["exit_codes"][name] = proc.wait()
        if ping_proc is not None:
            if ping_proc.poll() is None:
                ping_proc.kill()
            ping_proc.wait()
        if cpu_sampler is not None:
            cpu_sampler.halt()
        if stall_sampler is not None:
            stall_sampler.halt()
        if sampler is not None:
            sampler.halt()
        if mechanism is not None:
            mechanism.stop()
        if is_calibration:
            # Free up to 600 MB payload immediately so peak disk never accumulates across attempts.
            shutil.rmtree(os.path.join(out_dir, "www"), ignore_errors=True)
        with open(os.path.join(out_dir, "forwarding", "flows.json"), "x") as stream:
            json.dump(flows, stream, indent=2, sort_keys=True)
    sampler.check()
    control["tc_rows"] = sampler.rows
    # Adapter exit 0/1 are recorded outcomes; 2, signals and kills mean incomplete evidence.
    bad = {name: code for name, code in control["exit_codes"].items()
           if name.startswith("client-") and code not in (0, 1)}
    if bad:
        raise AttemptFailure("endpoint_failure", "adapter exits outside the contract: %r" % bad)


def new_control(request):
    return dict(control_version=CONTROL_VERSION, attempt_id=request["identity"]["attempt_id"], failure=None,
                readiness_offset_ns=None, session_readiness_offset_ns={}, pseudo_event_offset_ns=None,
                requested_offset_ns=None, control_start_offset_ns=None, control_end_offset_ns=None,
                transition_lateness_ns=None, operations=[], path_verified=None,
                clock=dict(method="not measured", samples=[], correlation_uncertainty_ns=None),
                tcp_sender_cc=None, exit_codes={}, tc_rows=0)


def run(fabric, request, out_dir, run_id, lifetime, endpoints=None):
    """Start the fabric, execute, tear down; always publish control.json. Returns 0 or 1."""
    control = new_control(request)
    v2 = is_v2_request(request)
    if v2:
        origin = request["workload_plan"]["monotonic_origin_ns"]
        start = mono_ns()
        control["setup"] = dict(allowance_ns=request["setup_allowance_ns"],
                                controller_start_offset_ns=start - origin, fabric_elapsed_ns=None,
                                server_ready_offset_ns=None, elapsed_ns=None)
    phase = ["container_start"]
    try:
        with lifetime(fabric, request["stack"]):
            started = mono_ns() if v2 else None
            fabric.start()
            if v2:
                control["setup"]["fabric_elapsed_ns"] = mono_ns() - started
            execute(fabric, request, out_dir, endpoints or Endpoints(run_id), control, lambda p: phase.__setitem__(0, p))
            phase[0] = "unclean_teardown"  # fabric.stop() runs as the context exits
    except AttemptFailure as failure:
        control["failure"] = dict(failure_class=failure.failure_class, reason=failure.reason)
    except BaseException as error:
        control["failure"] = dict(failure_class=phase[0], reason="%s: %s" % (type(error).__name__, error))
        if not isinstance(error, Exception):
            raise
    finally:
        remove_private_keys(out_dir)
        if v2:
            path = os.path.join(out_dir, "instruments", "packet_checks.json")
            if not os.path.exists(path):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "x") as stream:
                    json.dump(dict(status="not_collected", reason="attempt ended before packet summary"), stream)
        with open(os.path.join(out_dir, "control.json"), "x") as stream:
            json.dump(control, stream, indent=2, sort_keys=True)
    return 1 if control["failure"] else 0
