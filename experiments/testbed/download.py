"""One download, from building the network to tearing it down. Python 3.6, standard library only.

controller.py calls main() inside the Containernet container. It writes raw evidence and
control.json into the attempt folder. runner/validation.py judges that evidence on the host.

    main() -> run() -> fabric.start() -> execute() -> fabric.stop()

Every time is an offset from the planned origin of the run. The client starts 0.5 s after the
origin, and the route switches at the planned time whatever the client is doing.
"""

import contextlib
import hashlib
import json
import os
import re
import signal
import subprocess
import tarfile
import tempfile
import threading
import time

from mininet.log import setLogLevel

from experiments.instrumentation.evidence import AT_SWITCH_LEAD_NS, RX_SAMPLE_NAME, Evidence, RxSampler, \
    interface_rx_check
from experiments.instrumentation.queues import TcSampler
from experiments.instrumentation.stalls import StallSampler
from experiments.instrumentation.taps import TCP_SENDER_LOG_BYTES
from experiments.testbed.common import AttemptFailure, mono_ns, sleep_until
from experiments.testbed.network import (
    BINDING_ALIAS, BINDING_COOKIE, BINDING_PORT, COOKIE_20_20, H1_IP, H1_MAC, H8_IP, SNAPSHOT_DEVS, LeafSpineFabric,
    binding_flow_lines)

CONTROL_VERSION = 1
TERMINAL = ("ok", "error", "timeout", "censored", "not_started")
UPLINK_PORT = {"A": 1, "B": 2}
# The TCP client checks certificates strictly, so the CA and the leaf need these extensions.
# Sections, not -addext, so the OpenSSL 1.1 in the controller accepts it.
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
QUIC_CLIENT_EXITS = (0, 124)  # finished, or still running at the end of the observation
MIN_RX_BYTES = 1000000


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


def apply_transition(fabric, route, origin_ns, switch_offset_ns, binding="none", client_port=None):
    """Move both edge leaves to sp2 in place, and translate the client address when asked."""
    rel = lambda seconds: int(round(seconds * 1e9)) - origin_ns  # noqa: E731
    try:
        stamps = fabric.switch_route(2, COOKIE_20_20 if route == "20-20" else "0x2",
                                     binding=binding, client_port=client_port)
    except (RuntimeError, OSError) as error:
        raise AttemptFailure("ovs_flow_install", "route switch failed: %s" % error)
    name = "replace transit rules via sp2 (port 2)"
    operations = [dict(switch_id=switch, operation="%s, %s direction" % (name, direction),
                       requested_offset_ns=switch_offset_ns,
                       start_offset_ns=rel(stamps["mono_install_%s_start" % direction]),
                       end_offset_ns=rel(stamps["mono_install_%s_end" % direction]), status="ok", error=None)
                  for direction, switch in (("data", "l4"), ("ack", "l1"))]
    result = dict(control_start_offset_ns=rel(stamps["mono_start"]), control_end_offset_ns=rel(stamps["mono_end"]),
                  operations=operations, install_stamps=stamps)
    if binding != "none":
        data, ack = operations
        l1 = (ack["start_offset_ns"], ack["end_offset_ns"])
        l4 = (data["start_offset_ns"], data["end_offset_ns"])
        result["binding_install"] = dict(basis="ovs-ofctl release-to-exit brackets: control plane only, "
                                               "not datapath or packet timing",
                                         l1_offset_ns=l1, l4_offset_ns=l4,
                                         l1_minus_l4_end_ns=l1[1] - l4[1],
                                         l1_minus_l4_bounds_ns=(l1[0] - l4[1], l1[1] - l4[0]))
    return result


def uplink_ports(dump_text, cookies=("0x2", "0x4")):
    """Output ports of the transit rules (either cookie) plus observed cookies."""
    ports, seen = set(), set()
    for line in dump_text.splitlines():
        if "actions=output:" not in line:
            continue
        for cookie in cookies:
            if "cookie=%s," % cookie in line:
                ports.add(int(line.rsplit("actions=output:", 1)[1].split(",")[0].strip()))
                seen.add(cookie)
    return ports, seen


def verify_path(dumps, path, cookie=None):
    """Both edge leaves forward only toward the expected spine, under `cookie` when given."""
    want = {UPLINK_PORT[path]}
    for switch in ("l1", "l4"):
        ports, seen = uplink_ports(dumps[switch])
        if ports != want or (cookie is not None and seen != {cookie}):
            return False
    return True


def clock_spread_ns(samples):
    """Widest interval containing each bracketed endpoint read.

    Each sample is (controller_before_ns, endpoint_read_ns, controller_after_ns,
    endpoint_resolution_ns). On one kernel the read must fall inside its bracket.
    """
    if not samples:
        return None
    return max(int(max(t1, r + res) - min(t0, r - res)) for t0, r, t1, res in samples)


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

    def pid(self, host):
        """Host PID of the endpoint's init process (the controller runs with --pid=host)."""
        proc = subprocess.Popen(["docker", "inspect", "--format", "{{.State.Pid}}", "mn." + host],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        out, err = proc.communicate(timeout=10)
        if proc.returncode or not out.strip().isdigit() or int(out) <= 1:
            raise AttemptFailure("endpoint_failure", "cannot find the PID of %s: %s" % (host, err.strip()))
        return int(out)

    def link_shared_dir(self, host):
        # Adapter commands use /run/trp; point it at this run's bind mount.
        rc, _, err = self.run(host, "rm -f /run/trp && ln -s /shared/results/%s /run/trp" % self.run_id)
        if rc:
            raise AttemptFailure("endpoint_failure", "cannot link /run/trp on %s: %s" % (host, err.strip()))


_PATTERN_CHUNK = bytes(range(256)) * 4096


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
    """Exit 0 when h8 has the server socket, 1 when not. Some images have no ss."""
    proto, state = ("tcp", "0A") if stack == "tcp" else ("udp", "07")
    probe = "awk '$2 ~ /:01BB$/ && $4 == \"%s\" {ready=1} END {exit !ready}'" % state
    if stack != "tcp":  # Some images listen on [::]:443 for IPv4-mapped clients.
        return "cat /proc/net/%s /proc/net/%s6 2>/dev/null | %s" % (proto, proto, probe)
    return probe + " /proc/net/" + proto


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


def binding_readback(origin, target):
    sleep_until(target)
    row = dict(target_offset_ns=target - origin, start_offset_ns=mono_ns() - origin)
    try:
        row["l1"] = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "l1"],
            universal_newlines=True, stderr=subprocess.PIPE, timeout=1)
    except (OSError, subprocess.SubprocessError) as error:
        row["error"] = str(error)
    row["end_offset_ns"] = mono_ns() - origin
    return row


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
        method="bracketed paired CLOCK_MONOTONIC reads (controller before/after docker exec) "
               "on %s at readiness; uncertainty = widest bracket containing each read" % ",".join(hosts),
        samples=[list(s) for s in samples])


def archive_quic_logs(out_dir, plan):
    """Archive each endpoint's log folder after teardown. The host copies only flat files."""
    def regular(info):
        return info if info.isdir() or info.isreg() else None

    path = os.path.join(out_dir, "instruments")
    status = {}
    for role in ["server"] + [s["session_id"] for s in plan["sessions"]]:
        name = "interop-" + role
        source = os.path.join(path, name)
        temp = None
        try:
            if not os.path.isdir(source) or os.path.islink(source):
                raise OSError("no role log directory")
            with tempfile.NamedTemporaryFile(dir=path, delete=False) as stream:
                temp = stream.name
                with tarfile.open(fileobj=stream, mode="w:gz") as archive:
                    archive.add(source, arcname=name, filter=regular)
            os.replace(temp, source + "-logs.tgz")
            temp = None
            status[role] = "archived"
        except (OSError, tarfile.TarError) as error:
            status[role] = "missing: %s" % error
        finally:
            if temp is not None:
                os.unlink(temp)
    return status


def quic_readiness(procs, instrument_path, origin, switch_offset_ns, now_ns=mono_ns, sleep=time.sleep):
    """QUIC readiness at switch - 1 s: the client is running and h1 has received data."""
    sleep_until(origin + switch_offset_ns - 1000000000, now_ns, sleep)
    witness = now_ns()
    ended = dict((name, proc.poll()) for name, proc in procs.items()
                 if name.startswith("client-") and proc.poll() is not None)
    if ended:
        raise AttemptFailure("readiness_timeout", "client exited before the switch: %r" % ended)
    try:
        with open(os.path.join(instrument_path, RX_SAMPLE_NAME)) as stream:
            rows = [json.loads(line) for line in stream if line.endswith("\n")]
    except (IOError, OSError, ValueError):
        rows = []
    received = rows[-1]["rx_bytes"] - rows[0]["rx_bytes"] if rows else 0
    if received < MIN_RX_BYTES:
        raise AttemptFailure("readiness_timeout", "h1 received %d bytes before the switch" % received)
    return witness - origin, {}


def record_offloads(endpoints, path):
    rows = {}
    for iface in ("h1-eth0", "h8-eth0") + tuple(SNAPSHOT_DEVS):
        try:
            if iface in ("h1-eth0", "h8-eth0"):
                rc, out, err = endpoints.run(iface.split("-")[0], "ethtool -k " + iface, timeout=1)
            else:
                proc = subprocess.run(["ethtool", "-k", iface], stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, universal_newlines=True, timeout=1)
                rc, out, err = proc.returncode, proc.stdout, proc.stderr
            rows[iface] = dict(exit_code=rc, stdout=out, stderr=err)
        except (OSError, subprocess.TimeoutExpired) as error:
            rows[iface] = dict(exit_code=None, error=str(error))
    with open(os.path.join(path, "offloads.json"), "x") as stream:
        json.dump(rows, stream, indent=2, sort_keys=True)


NETPARITY_READBACK = (("routes", ["ip", "-o", "-4", "route", "show"]), ("routes6", ["ip", "-o", "-6", "route", "show"]),
                      ("links", ["ip", "-o", "link", "show"]))


def record_netparity(endpoints, path):
    """Route, MTU and offload readback in each endpoint's network namespace after the
    clients exit. The controller's own ip/ethtool read every image the same way."""
    rows = {}
    for host in ("h1", "h8"):
        try:
            prefix = ["nsenter", "-t", str(endpoints.pid(host)), "-n"]
        except (AttemptFailure, subprocess.TimeoutExpired) as error:  # evidence only: never fail the attempt
            rows[host] = dict(error=getattr(error, "reason", str(error)))
            continue
        rows[host] = {}
        for key, argv in NETPARITY_READBACK + (("offloads", ["ethtool", "-k", host + "-eth0"]),):
            try:
                proc = subprocess.run(prefix + argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      universal_newlines=True, timeout=2)
                rows[host][key] = dict(exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
            except (OSError, subprocess.TimeoutExpired) as error:
                rows[host][key] = dict(exit_code=None, error=str(error))
    with open(os.path.join(path, "netparity.json"), "x") as stream:
        json.dump(rows, stream, indent=2, sort_keys=True)


def prepare_binding(endpoints, live):
    """Give h8 a route to the alias address. Every download gets it, so the server setup is the same."""
    if live:
        argv = ["nsenter", "-t", str(endpoints.pid("h1")), "-n", "cat", "/proc/sys/net/ipv4/ip_local_port_range"]
        first, last = map(int, subprocess.check_output(argv, universal_newlines=True, timeout=2).split())
        if first <= BINDING_PORT <= last:
            raise AttemptFailure("endpoint_failure", "binding port overlaps the client ephemeral range")
    prefix = ["nsenter", "-t", str(endpoints.pid("h8")), "-n", "ip"]
    route = [BINDING_ALIAS + "/32", "dev", "h8-eth0", "scope", "link"]
    neighbor = [BINDING_ALIAS, "lladdr", H1_MAC, "nud", "permanent", "dev", "h8-eth0"]
    for kind, args in (("route", route), ("neigh", neighbor)):
        subprocess.check_call(prefix + [kind, "replace"] + args, timeout=2)
    return dict(route=subprocess.check_output(prefix + ["route", "get", BINDING_ALIAS], timeout=2).decode().strip(),
                neighbor=subprocess.check_output(prefix + ["neigh", "show", "to", BINDING_ALIAS],
                                                timeout=2).decode().strip())


def binding_client_port(probe):
    """The source port of the running client, read from its first captured packet."""
    try:
        out, err = probe.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        raise AttemptFailure("readiness_timeout", "no client packet identifying the old binding")
    match = re.search(r"%s\.(\d+) > %s\.443:" % (re.escape(H1_IP), re.escape(H8_IP)), out)
    port = int(match.group(1)) if match else 0
    if probe.returncode or not 1 <= port <= 65535 or port == BINDING_PORT:
        raise AttemptFailure("readiness_timeout", "cannot identify the old binding: %s %s" % (out.strip(), err.strip()))
    return port


TCP_SENDER_LOG = r'''
import json, subprocess, sys, time
start, end, remaining = map(int, sys.argv[1:])
ns = time.monotonic_ns
time.sleep(max(0, (start - ns()) / 1e9))
while ns() < end:
    before = ns()
    try:
        ss = subprocess.run(['ss', '-tinHO', '( sport = :443 )'], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, universal_newlines=True, check=True, timeout=0.2).stdout
        cache = subprocess.run(['ip', 'tcp_metrics', 'show'], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, check=True, timeout=0.2).stdout
        row = dict(sockets=ss, tcp_metrics=cache)
    except (OSError, subprocess.SubprocessError) as error:
        row = dict(error=str(error))
    row.update(before_ns=before, after_ns=ns())
    line = json.dumps(row)
    remaining -= len(line.encode('utf-8')) + 1
    if remaining < 0:
        sys.exit(2)
    print(line, flush=True)
    time.sleep(max(0, (before + 50000000 - ns()) / 1e9))
'''


def execute(fabric, request, out_dir, endpoints, control, set_phase):
    """Everything after fabric.start(). Fills ``control`` as evidence accumulates."""
    plan = request["workload_plan"]
    origin = plan["monotonic_origin_ns"]
    stack, route, binding = request["stack"], request["path_case"], request["transition"]["binding"]
    switch_offset_ns = int(request["switch_offset_ns"])
    static = request["update_mode"] == "static_b"
    rebind = binding != "none"
    if binding not in ("none", "port", "ip-port") or (static and rebind):
        raise AttemptFailure("ovs_flow_install", "invalid address change for this route")
    tcp = stack == "tcp"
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
    if not verify_path(flows["initial"], "A", "0x2"):
        raise AttemptFailure("ovs_flow_install", "initial forwarding is not on path A")
    set_phase("endpoint_failure")
    evidence = Evidence(stack, out_dir, endpoints, origin, mono_ns)
    control["binding_alias_setup"] = prepare_binding(endpoints, rebind)
    commands = {c["endpoint_id"]: c for c in request["commands"]}
    server = commands["server-h8"]
    procs, rx = {}, None
    procs["server-h8"] = endpoints.popen("h8", server["argv"], server["cwd"], server["env"],
                                           os.path.join(out_dir, "logs", "server-h8.log"))
    sampler = None
    stall_sampler = None
    binding_probe = readback_thread = None
    try:
        evidence.start()
        record_offloads(endpoints, evidence.path)
        wait_listening(endpoints, stack, procs["server-h8"])
        ready_ns = mono_ns()
        control["setup"]["server_ready_offset_ns"] = ready_ns - origin
        control["setup"]["elapsed_ns"] = ready_ns - origin + control["setup"]["allowance_ns"]
        if ready_ns >= origin:
            raise AttemptFailure("readiness_timeout", "fabric and server setup exceeded the workload origin")
        if rebind:
            proto = "tcp" if tcp else "udp"
            binding_probe = subprocess.Popen(
                ["nsenter", "-t", str(endpoints.pid("h1")), "-m", "-n",
                 "tcpdump", "-p", "-nn", "-l", "-c", "1", "-i", "h1-eth0",
                 "ip and %s and src host 10.0.0.1 and dst host 10.0.0.8 and dst port 443" % proto],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if request.get("interface_rx"):
            rx = RxSampler(evidence.path, "/proc/%d/net/dev" % endpoints.pid("h1"), origin,
                           origin + plan["observation_end_offset_ns"], mono_ns)
            rx.start()
        evidence.start_capture(switch_offset_ns, request["migration_taps"], plan["observation_end_offset_ns"],
                               alias=BINDING_ALIAS if binding == "ip-port" else None)
        if tcp:
            procs["migration-sender-h8"] = endpoints.popen(
                "h8", ["python3", "-c", TCP_SENDER_LOG, str(origin + switch_offset_ns - 1000000000),
                       str(stop_at), str(TCP_SENDER_LOG_BYTES)], "/", {},
                os.path.join(evidence.path, "h8-migration-sender.jsonl"))
        sleep_until(origin + 1)
        set_phase("capture_loss")
        sampler = TcSampler(os.path.join(out_dir, "tc_samples.jsonl"), fabric.snapshot_queues)
        sampler.start()
        stall_sampler = StallSampler(os.path.join(evidence.path, "stall_detector.json"), origin,
                                     threshold_ms=float(request["stall_detector"]["max_oversleep_ms"]))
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
        if tcp:
            # The client must be receiving 1 s before the switch.
            witness, milestones = await_readiness(tails, origin + switch_offset_ns - 1000000000)
            readiness = witness - origin
        else:
            # The QUIC images write no event stream we can follow while they run.
            readiness, milestones = quic_readiness(procs, evidence.path, origin, switch_offset_ns)
            control["readiness_basis"] = "client running and h1 receiving at switch - 1 s"
        control.update(readiness_offset_ns=readiness, session_readiness_offset_ns=milestones)
        if tcp:
            set_phase("endpoint_failure")
            rc, out, err = endpoints.run("h8", TCP_SENDER_CC_PROBE)
            control["tcp_sender_cc"] = out.strip() if rc == 0 else None
            if rc:
                raise AttemptFailure("endpoint_failure",
                                     "cannot read TCP sender h8 congestion control: %s" % err.strip())
            if control["tcp_sender_cc"] != "cubic":
                raise AttemptFailure("endpoint_failure",
                                     "TCP sender h8 must use cubic, found %r" % control["tcp_sender_cc"])
        uncertainty, clock = probe_clock(endpoints, ("h1", "h8"))
        control["clock"] = dict(clock, correlation_uncertainty_ns=uncertainty)

        if rebind:
            client_port = binding_client_port(binding_probe)
            control["binding_tuple"] = dict(client_port=client_port, external_port=BINDING_PORT,
                                            external_ip=BINDING_ALIAS if binding == "ip-port" else H1_IP)
        set_phase("ovs_flow_install")
        control["switch_offset_ns"] = switch_offset_ns
        # Snapshot (cwnd, TcpExt, backlog) in the background just before the
        # switch; the flip itself waits for nothing but the seeded time.
        sleep_until(origin + switch_offset_ns - AT_SWITCH_LEAD_NS)
        evidence.start_at_switch(fabric)
        sleep_until(origin + switch_offset_ns)
        control["transition_lateness_ns"] = mono_ns() - origin - switch_offset_ns
        if static:
            control["pseudo_event_offset_ns"] = mono_ns() - origin
            stamps = dict(cutover_variant="paired_purge")
        else:
            control["requested_offset_ns"] = switch_offset_ns
            applied = apply_transition(fabric, route, origin, switch_offset_ns, binding=binding,
                                       client_port=client_port if rebind else None)
            stamps = applied.pop("install_stamps")
            control.update(applied)
        evidence.record_install(stamps)
        evidence.start_after_switch(control["pseudo_event_offset_ns"] if static else
                                    evidence.install["data"]["end_offset_ns"])
        final = "A" if static else "B"
        flows.update(final_path=final, final=dump_flows(fabric))
        control["path_verified"] = verify_path(flows["final"], final, COOKIE_20_20 if route == "20-20" else "0x2")
        if not control["path_verified"]:
            raise AttemptFailure("ovs_flow_install", "forwarding is not on path %s after the switch" % final)

        if rebind:
            expected = binding_flow_lines(binding, client_port, stamps["out_port"]).splitlines()
            seen = [line for line in flows["final"]["l1"].splitlines() if "cookie=" + BINDING_COOKIE + "," in line]
            if len(seen) != len(expected):
                raise AttemptFailure("ovs_flow_install",
                                     "wrong binding rule count: %d != %d" % (len(seen), len(expected)))
            readback_at = origin + evidence.install["ack"]["end_offset_ns"] + 1000000000
            if readback_at <= stop_at:
                def sample_binding():
                    flows["binding_after_1s"] = binding_readback(origin, readback_at)

                readback_thread = threading.Thread(target=sample_binding, daemon=True)
                readback_thread.start()
        set_phase("endpoint_failure")
        clients = [name for name in procs if name.startswith("client-")]
        while mono_ns() < stop_at and any(procs[name].poll() is None for name in clients):
            time.sleep(0.05)
        if not tcp and all(procs[name].poll() is not None for name in clients):
            control["clients_done_offset_ns"] = mono_ns() - origin  # a finite download ends the observation
        if rebind:
            flows["end"] = dump_flows(fabric)
        record_netparity(endpoints, evidence.path)
    finally:
        if binding_probe is not None:
            if binding_probe.poll() is None:
                binding_probe.kill()
            binding_probe.wait()
            binding_probe.stdout.close()
            binding_probe.stderr.close()
        if control["setup"]["elapsed_ns"] is None:
            control["setup"]["failed_after_ns"] = mono_ns() - origin + control["setup"]["allowance_ns"]
        for name, proc in procs.items():
            if proc.poll() is None:
                proc.kill()
            control["exit_codes"][name] = proc.wait()
        if rx is not None:
            rx.finish()
            rx_end = min(plan["observation_end_offset_ns"],
                         control.get("clients_done_offset_ns") or plan["observation_end_offset_ns"])
            check = interface_rx_check(evidence.path, plan["start_offset_ns"], rx_end)
            if rx.error:
                check.update(complete=False, issues=check["issues"] + ["sampler: " + rx.error])
            control["interface_rx"] = check
            control["interface_rx_complete"] = check["complete"]
        if stall_sampler is not None:
            stall_sampler.halt()
        if sampler is not None:
            sampler.halt()
        evidence.stop(control["pseudo_event_offset_ns"])
        if readback_thread is not None:
            readback_thread.join()
        with open(os.path.join(out_dir, "forwarding", "flows.json"), "x") as stream:
            json.dump(flows, stream, indent=2, sort_keys=True)
    sampler.check()
    control["tc_rows"] = sampler.rows
    allowed = (0, 1) if tcp else QUIC_CLIENT_EXITS
    bad = {name: code for name, code in control["exit_codes"].items()
           if name.startswith("client-") and code not in allowed}
    if bad:
        raise AttemptFailure("endpoint_failure", "client stopped with an unexpected exit code: %r" % bad)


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
    control["binding"] = request["transition"]["binding"]
    origin = request["workload_plan"]["monotonic_origin_ns"]
    control["setup"] = dict(allowance_ns=request["setup_allowance_ns"], controller_start_offset_ns=mono_ns() - origin,
                            fabric_elapsed_ns=None, server_ready_offset_ns=None, elapsed_ns=None)
    phase = ["container_start"]
    quic = request["stack"] != "tcp"
    driver_failure = None
    try:
        with lifetime(fabric, request["stack"]):
            started = mono_ns()
            fabric.start()
            control["setup"]["fabric_elapsed_ns"] = mono_ns() - started
            try:
                execute(fabric, request, out_dir, endpoints or Endpoints(run_id), control,
                        lambda p: phase.__setitem__(0, p))
            except AttemptFailure as error:
                if not quic:
                    raise
                driver_failure = error
            phase[0] = "unclean_teardown"  # fabric.stop() runs as the context exits
        if quic:  # docker exec can exit while the server still has /logs open.
            control["interop_logs"] = archive_quic_logs(out_dir, request["workload_plan"])
            if driver_failure is not None:
                raise driver_failure
    except AttemptFailure as failure:
        control["failure"] = dict(failure_class=failure.failure_class, reason=failure.reason)
    except BaseException as error:
        control["failure"] = dict(failure_class=phase[0], reason="%s: %s" % (type(error).__name__, error))
        if not isinstance(error, Exception):
            raise
    finally:
        remove_private_keys(out_dir)
        path = os.path.join(out_dir, "instruments", "packet_checks.json")
        if not os.path.exists(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "x") as stream:
                json.dump(dict(status="not_collected", reason="attempt ended before packet summary"), stream)
        with open(os.path.join(out_dir, "control.json"), "x") as stream:
            json.dump(control, stream, indent=2, sort_keys=True)
    return 1 if control["failure"] else 0


def _unwind_on_signal(signum, _frame):
    # Unwind through the existing trial and fabric finally blocks exactly once.
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def _fabric_lifetime(fabric, transport):
    signals = (signal.SIGTERM, signal.SIGINT)
    previous = {signum: signal.getsignal(signum) for signum in signals}
    try:
        try:
            yield
        finally:
            # Block delivery to this thread during the swap. The outer finally
            # also covers a Python handler already pending or a signal delivered
            # to another thread: the handler ignores both before unwinding.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
            try:
                signal.pthread_sigmask(signal.SIG_BLOCK, signals)
                for signum in signals:
                    signal.signal(signum, signal.SIG_IGN)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    finally:
        try:
            print("Stopping the network for %s" % transport)
        finally:
            try:
                fabric.stop()
            except Exception as error:
                raise AttemptFailure("unclean_teardown", str(error)) from error
            finally:
                for signum in signals:
                    signal.signal(signum, previous[signum])


def main(request_path, run_id):
    signal.signal(signal.SIGTERM, _unwind_on_signal)
    signal.signal(signal.SIGINT, _unwind_on_signal)
    setLogLevel("warning")
    with open(request_path) as stream:
        request = json.load(stream)
    paths, image = request["paths"], request["endpoint_image"]
    roles = request.get("reference") or {}
    client, server = roles.get("client") or {}, roles.get("server") or {}
    fabric = LeafSpineFabric(client_image=client.get("image") or image, server_image=image,
                             path_a=paths["a"], path_b=paths["b"] or paths["a"],
                             start_overrides=dict(h1=client.get("entrypoint"), h8=server.get("entrypoint")))
    return run(fabric, request, os.path.dirname(os.path.abspath(request_path)), run_id, _fabric_lifetime)
