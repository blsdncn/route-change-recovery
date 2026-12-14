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
import subprocess
import threading
import time

CONTROL_VERSION = 1
TC_FORMAT_VERSION = 2
TERMINAL = ("ok", "error", "timeout", "censored", "not_started")
# Keep in sync with trp/backends/pilot.py FAILURE_CLASSES (a host test asserts it).
FAILURE_CLASSES = ("container_start", "ovs_flow_install", "readiness_timeout", "capture_loss",
                   "endpoint_failure", "unclean_teardown", "host_health")
UPLINK_PORT = {"A": 1, "B": 2}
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

    def __init__(self, fabric, path, interval_s=0.05):
        self.fabric, self.path, self.interval_s = fabric, path, interval_s
        self.rows, self.error = 0, None
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True

    def _run(self):
        try:
            with open(self.path, "x") as stream:
                while not self.stop_event.is_set():
                    row = {"tc_samples_format_version": TC_FORMAT_VERSION, "t_epoch": time.time(),
                           "devs": self.fabric.snapshot_qdiscs()}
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


def object_content(size):
    """Deterministic object bytes; trp.runner derives the planned digests from the same rule."""
    pattern = bytes(range(256))
    return (pattern * (size // 256 + 1))[:size]


def write_objects(out_dir, objects):
    www = os.path.join(out_dir, "www")
    os.makedirs(www)
    for obj_id, spec in sorted(objects.items()):
        path = spec["path"]
        if os.path.isabs(path) or ".." in path.split("/"):
            raise AttemptFailure("endpoint_failure", "unsafe fixture path for object %s" % obj_id)
        body = object_content(spec["bytes"])
        if hashlib.sha256(body).hexdigest() != spec["sha256"]:
            raise AttemptFailure("endpoint_failure", "object %s digest does not match the content rule" % obj_id)
        with open(os.path.join(www, path), "xb") as stream:
            stream.write(body)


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


def execute(fabric, request, out_dir, endpoints, control, set_phase):
    """Everything after fabric.start(); fills ``control`` as evidence accumulates."""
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
    server = commands["server-h8"]
    procs = {}
    procs["server-h8"] = endpoints.popen("h8", server["argv"], server["cwd"], server["env"],
                                         os.path.join(out_dir, "logs", "server-h8.log"))
    sampler = None
    try:
        wait_listening(endpoints, stack, procs["server-h8"])
        if mono_ns() >= origin:
            raise AttemptFailure("readiness_timeout", "fabric and server setup exceeded the workload origin")
        # Pinned adapters require the origin to have passed at launch.
        sleep_until(origin + 1)
        set_phase("capture_loss")
        sampler = TcSampler(fabric, os.path.join(out_dir, "tc_samples.jsonl"))
        sampler.start()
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
        if sampler is not None:
            sampler.halt()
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
    phase = ["container_start"]
    try:
        with lifetime(fabric, request["stack"]):
            fabric.start()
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
        with open(os.path.join(out_dir, "control.json"), "x") as stream:
            json.dump(control, stream, indent=2, sort_keys=True)
    return 1 if control["failure"] else 0
