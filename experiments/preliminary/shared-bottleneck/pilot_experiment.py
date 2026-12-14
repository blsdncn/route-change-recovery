#!/usr/bin/env python3
"""End-to-end Containernet pilot runner for CS 6457 transport recovery experiments.

Runs inside containernet/containernet:latest (Python 3.6 compatible).
Sweeps transports (tcp_tls, quiche, mvfst), workloads (bulk, sparse), and
scenarios (baseline vs SDN Path A -> Path B rule update) on LeafSpineFabric.
"""

import argparse
import contextlib
import json
import os
import signal
import subprocess
import threading
import time

from mininet.log import setLogLevel

from topology import H8_IP, LeafSpineFabric


WORK_ROOT = "/work"
BULK_FILENAME = "bulk.bin"
SMALL_FILENAME = "small.bin"
SMALL_BYTES = 1024

IMAGE_MAP = {
    "tcp_tls": "pilot-tcp-tls:local",
    "quiche": "pilot-quiche:local",
    "mvfst": "pilot-mvfst:local",
}


def run_cmd(args, check=True):
    """Run subprocess command safely in Python 3.6."""
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    out, err = proc.communicate()
    if check and proc.returncode != 0:
        raise RuntimeError(
            "Command failed (%s): %s\nstdout=%s\nstderr=%s"
            % (proc.returncode, " ".join(args), out, err)
        )
    return proc.returncode, out, err


def docker_exec(container_name, bash_cmd, check=False):
    """Execute a bash -c command inside a running Containernet host container."""
    return run_cmd(
        ["docker", "exec", container_name, "bash", "-c", bash_cmd],
        check=check,
    )


def ensure_shared_fixtures(run_dir, bulk_mb):
    """Create TLS cert/key, deterministic payload files, and nginx config."""
    certs_dir = os.path.join(run_dir, "certs")
    www_dir = os.path.join(run_dir, "www")
    cfg_dir = os.path.join(run_dir, "configs")
    os.makedirs(certs_dir, exist_ok=True)
    os.makedirs(www_dir, exist_ok=True)
    os.makedirs(cfg_dir, exist_ok=True)

    cert_path = os.path.join(certs_dir, "cert.pem")
    key_path = os.path.join(certs_dir, "priv.key")
    run_cmd(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "7",
            "-nodes",
            "-subj",
            "/CN=10.0.0.8",
            "-addext",
            "subjectAltName=IP:10.0.0.8",
        ],
        check=True,
    )

    bulk_bytes = int(bulk_mb) * 1024 * 1024
    bulk_path = os.path.join(www_dir, BULK_FILENAME)
    with open("/dev/urandom", "rb") as src, open(bulk_path, "wb") as dst:
        remaining = bulk_bytes
        while remaining > 0:
            chunk = src.read(min(1048576, remaining))
            dst.write(chunk)
            remaining -= len(chunk)

    small_path = os.path.join(www_dir, SMALL_FILENAME)
    with open("/dev/urandom", "rb") as src, open(small_path, "wb") as dst:
        dst.write(src.read(SMALL_BYTES))

    return bulk_bytes


def write_nginx_conf(run_dir, run_rel):
    """Write nginx HTTP/2 + TLS 1.3 config using /shared container mount paths."""
    cfg_path = os.path.join(run_dir, "configs", "nginx.conf")
    shared_run = "/shared/" + run_rel
    # Workers must run as root: the launcher's result dir is root-owned 0750, and
    # try_files turns the default nobody worker's EACCES into a 404.
    conf = """user root;
worker_processes 1;
pid /tmp/nginx.pid;
error_log /tmp/nginx_error.log warn;

events {
    worker_connections 256;
}

http {
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;

    client_body_temp_path /tmp/nginx_body;
    proxy_temp_path /tmp/nginx_proxy;
    fastcgi_temp_path /tmp/nginx_fcgi;
    uwsgi_temp_path /tmp/nginx_uwsgi;
    scgi_temp_path /tmp/nginx_scgi;

    server {
        listen 10.0.0.8:443 ssl http2;
        server_name 10.0.0.8;

        ssl_certificate %s/certs/cert.pem;
        ssl_certificate_key %s/certs/priv.key;
        ssl_protocols TLSv1.2 TLSv1.3;

        root %s/www;
        location / {
            try_files $uri =404;
        }
    }
}
""" % (
        shared_run,
        shared_run,
        shared_run,
    )
    with open(cfg_path, "w") as fh:
        fh.write(conf)


def build_server_cmd(transport, workload, run_rel, trial_id):
    """Build foreground server command for mn.h8 using /shared paths."""
    shared_run = "/shared/" + run_rel
    shared_trial = shared_run + "/" + trial_id
    www = shared_run + "/www"
    cert = shared_run + "/certs/cert.pem"
    key = shared_run + "/certs/priv.key"

    if transport == "tcp_tls":
        return (
            "mkdir -p /tmp/nginx_body /tmp/nginx_proxy /tmp/nginx_fcgi "
            "/tmp/nginx_uwsgi /tmp/nginx_scgi && "
            "exec nginx -c %s/configs/nginx.conf -g 'daemon off;'"
            % shared_run
        )

    if transport == "quiche":
        extra = " --max-streams-bidi 1" if workload == "sparse" else ""
        return (
            "export RUST_LOG=info QLOGDIR=%s/qlog && "
            "exec /quiche/quiche-server --listen 10.0.0.8:443 "
            "--root %s --cert %s --key %s "
            "--cc-algorithm cubic --disable-gso --no-retry "
            "--max-data 104857600 --max-window 25165824 "
            "--max-stream-data 104857600 --max-stream-window 16777216%s"
            % (shared_trial, www, cert, key, extra)
        )

    if transport == "mvfst":
        return (
            "exec /proxygen/_build/proxygen/bin/hq "
            "--mode=server --host=10.0.0.8 --port=443 "
            "--cert=%s --key=%s --httpversion=1.1 --static_root=%s "
            "--congestion=cubic --pacing=true "
            "--conn_flow_control=107374182 --stream_flow_control=107374182 "
            "--logdir=%s/log --qlogger_path=%s/qlog --logtostderr=true --v=1"
            % (cert, key, www, shared_trial, shared_trial)
        )

    raise ValueError("Unsupported transport: %s" % transport)


def build_client_cmd(transport, workload, run_rel, trial_id, sparse_requests, sparse_gap_ms):
    """Build foreground client command for mn.h1 using /shared paths."""
    shared_trial = "/shared/" + run_rel + "/" + trial_id
    dl_dir = shared_trial + "/dl"

    if transport == "tcp_tls":
        if workload == "bulk":
            return (
                "curl -k --http2 -sS -w '%%{json}\\n' "
                "-o %s/%s https://10.0.0.8:443/%s"
                % (dl_dir, BULK_FILENAME, BULK_FILENAME)
            )
        return (
            "python3 /shared/bin/tcp_sparse_client.py "
            "--url https://10.0.0.8:443/%s --requests %d --gap-ms %.3f "
            "--expected-bytes %d --out %s/tcp_sparse.jsonl"
            % (SMALL_FILENAME, sparse_requests, sparse_gap_ms, SMALL_BYTES, shared_trial)
        )

    if transport == "quiche":
        base = (
            "export RUST_LOG=info QLOGDIR=%s/qlog && "
            "exec /quiche/quiche-client --no-verify --http-version HTTP/3 "
            "--wire-version 1 --cc-algorithm cubic "
            "--max-data 104857600 --max-window 25165824 "
            "--max-stream-data 104857600 --max-stream-window 16777216 "
            "--idle-timeout 30000 --dump-responses %s"
            % (shared_trial, dl_dir)
        )
        if workload == "bulk":
            return "%s https://10.0.0.8:443/%s" % (base, BULK_FILENAME)
        return "%s -n %d https://10.0.0.8:443/%s" % (base, sparse_requests, SMALL_FILENAME)

    if transport == "mvfst":
        base = (
            "exec /proxygen/_build/proxygen/bin/hq "
            "--mode=client --host=10.0.0.8 --port=443 --protocol=h3 --httpversion=1.1 "
            "--congestion=cubic --conn_flow_control=107374182 --stream_flow_control=107374182 "
            "--log_response=true --log_response_headers=false --log_run_time=true "
            "--logtostderr=true --outdir=%s --logdir=%s/log --qlogger_path=%s/qlog --v=2"
            % (dl_dir, shared_trial, shared_trial)
        )
        if workload == "bulk":
            return "%s --path=/%s" % (base, BULK_FILENAME)
        return (
            "%s --path=/%s --num_requests=%d --sequential=true --gap_ms=%d"
            % (base, SMALL_FILENAME, sparse_requests, int(round(sparse_gap_ms)))
        )

    raise ValueError("Unsupported transport: %s" % transport)


def wait_server_listening(transport, srv_proc, timeout_s=6.0):
    """Poll mn.h8 until port 443 is bound or raise if server died."""
    proto_flag = "-lnt" if transport == "tcp_tls" else "-lnu"
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if srv_proc.poll() is not None:
            raise RuntimeError("Server exited prematurely with code %s" % srv_proc.returncode)
        rc, out, _ = docker_exec("mn.h8", "ss %s | grep -q ':443 '" % proto_flag, check=False)
        if rc == 0:
            return
        time.sleep(0.1)
    raise RuntimeError("Timed out waiting for %s server on 10.0.0.8:443" % transport)


def cleanup_endpoints():
    """Ensure no stale server or tcpdump processes linger between trials."""
    docker_exec("mn.h8", "pkill -9 -x nginx; pkill -9 -x quiche-server; pkill -9 -x hq; true")
    docker_exec("mn.h1", "pkill -9 -x tcpdump; pkill -9 -x curl; pkill -9 -x quiche-client; pkill -9 -x hq; true")
    time.sleep(0.2)


def validate_download(trial_dir, transport, workload, bulk_bytes, sparse_requests):
    """Verify exact payload/RPC completion and return downloaded bytes."""
    dl_dir = os.path.join(trial_dir, "dl")
    if workload == "bulk":
        target = os.path.join(dl_dir, BULK_FILENAME)
        if not os.path.exists(target):
            return False, 0, bulk_bytes
        got = os.path.getsize(target)
        return got == bulk_bytes, got, bulk_bytes

    # Sparse workload validation per stack:
    expected_total = SMALL_BYTES * sparse_requests
    if transport == "tcp_tls":
        sp_file = os.path.join(trial_dir, "tcp_sparse.jsonl")
        if not os.path.exists(sp_file):
            return False, 0, expected_total
        with open(sp_file, "r") as fh:
            lines = [ln for ln in fh if ln.strip()]
        return len(lines) == sparse_requests, len(lines) * SMALL_BYTES, expected_total

    if transport == "quiche":
        # quiche-client -n N with --dump-responses writes small.bin; check sqlog distinct streams.
        target = os.path.join(dl_dir, SMALL_FILENAME)
        has_file = os.path.exists(target) and os.path.getsize(target) == SMALL_BYTES
        sqlogs = sorted(
            f for f in os.listdir(os.path.join(trial_dir, "qlog")) if f.startswith("client-")
        )
        completed_sids = set()
        if sqlogs:
            with open(os.path.join(trial_dir, "qlog", sqlogs[0]), "r", errors="ignore") as fh:
                for ln in fh:
                    cleaned = ln.lstrip("\x1e \t")
                    if not cleaned:
                        continue
                    try:
                        ev = json.loads(cleaned)
                    except ValueError:
                        continue
                    if ev.get("name") == "http3:frame_parsed":
                        d = ev.get("data", {})
                        if d.get("frame", {}).get("frame_type") == "data":
                            sid = d.get("stream_id")
                            if sid is not None:
                                completed_sids.add(sid)
        ok = has_file and len(completed_sids) == sparse_requests
        return ok, len(completed_sids) * SMALL_BYTES, expected_total

    if transport == "mvfst":
        files = [f for f in os.listdir(dl_dir) if f.startswith(SMALL_FILENAME)]
        valid_files = sum(
            1 for f in files if os.path.getsize(os.path.join(dl_dir, f)) == SMALL_BYTES
        )
        return valid_files == sparse_requests, valid_files * SMALL_BYTES, expected_total

    return False, 0, expected_total


def run_trial(
    fabric,
    run_dir,
    run_rel,
    transport,
    workload,
    scenario,
    bulk_bytes,
    sparse_requests,
    sparse_gap_ms,
    flip_delay_s,
    blackout_ms,
    max_trial_s=60.0,
):
    """Execute a single isolated trial on the running LeafSpineFabric."""
    trial_id = "%s__%s__%s" % (transport, workload, scenario)
    trial_dir = os.path.join(run_dir, trial_id)
    for sub in ("dl", "log", "qlog"):
        os.makedirs(os.path.join(trial_dir, sub), exist_ok=True)

    cleanup_endpoints()
    fabric.set_active_path("A")
    time.sleep(0.3)

    # Sanity check Path A connectivity before starting server/client.
    rc_ping, out_ping, _ = docker_exec("mn.h1", "ping -c 1 -W 2 %s" % H8_IP)
    if rc_ping != 0:
        raise RuntimeError("Pre-trial ping failed on Path A for %s:\n%s" % (trial_id, out_ping))

    srv_log_fh = open(os.path.join(trial_dir, "server.log"), "w")
    cli_out_fh = open(os.path.join(trial_dir, "client.stdout"), "w")
    cli_err_fh = open(os.path.join(trial_dir, "client.log"), "w")
    tcpdump_log_fh = open(os.path.join(trial_dir, "tcpdump.log"), "w")

    tc_stop = threading.Event()
    tc_samples_path = os.path.join(trial_dir, "tc_samples.jsonl")

    def _tc_poller():
        with open(tc_samples_path, "w") as tc_fh:
            while not tc_stop.is_set():
                row = {"tc_samples_format_version": 2, "t_epoch": time.time(), "devs": fabric.snapshot_qdiscs()}
                tc_fh.write(json.dumps(row) + "\n")
                tc_fh.flush()
                tc_stop.wait(0.05)

    srv_proc = None
    tcpdump_proc = None
    cli_proc = None
    tc_thread = threading.Thread(target=_tc_poller)
    tc_thread.daemon = True

    update_result = None
    timed_out = False
    t_client_start = None
    t_client_end = None

    try:
        srv_cmd = build_server_cmd(transport, workload, run_rel, trial_id)
        srv_proc = subprocess.Popen(
            ["docker", "exec", "mn.h8", "bash", "-c", srv_cmd],
            stdout=srv_log_fh,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        wait_server_listening(transport, srv_proc)

        pcap_shared = "/shared/%s/%s/client.pcap" % (run_rel, trial_id)
        td_cmd = (
            "exec tcpdump -i h1-eth0 -s 128 -n -U -w %s 'host 10.0.0.8 and (tcp or udp)'"
            % pcap_shared
        )
        tcpdump_proc = subprocess.Popen(
            ["docker", "exec", "mn.h1", "bash", "-c", td_cmd],
            stdout=tcpdump_log_fh,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
        )
        time.sleep(0.25)

        tc_thread.start()

        cli_cmd = build_client_cmd(
            transport, workload, run_rel, trial_id, sparse_requests, sparse_gap_ms
        )
        t_client_start = time.time()
        cli_proc = subprocess.Popen(
            ["docker", "exec", "mn.h1", "bash", "-c", cli_cmd],
            stdout=cli_out_fh,
            stderr=cli_err_fh,
            universal_newlines=True,
        )

        flipped = False
        while cli_proc.poll() is None:
            now = time.time()
            elapsed = now - t_client_start
            if scenario == "update" and not flipped and elapsed >= flip_delay_s:
                update_result = fabric.trigger_sdn_update(blackout_ms=blackout_ms)
                flipped = True
            if elapsed >= max_trial_s:
                timed_out = True
                docker_exec("mn.h1", "pkill -9 -x curl; pkill -9 -x quiche-client; pkill -9 -x hq; true")
                cli_proc.kill()
                break
            time.sleep(0.02)

        t_client_end = time.time()
        if scenario == "update" and not flipped:
            # Transfer finished before target flip time; record unflipped flag clearly.
            update_result = {"skipped_finished_early": True}

        time.sleep(0.25)
    finally:
        tc_stop.set()
        if tc_thread.is_alive():
            tc_thread.join(timeout=2.0)

        docker_exec("mn.h1", "pkill -INT -x tcpdump || true")
        if tcpdump_proc is not None:
            try:
                tcpdump_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                tcpdump_proc.kill()
                tcpdump_proc.wait()

        cleanup_endpoints()
        if srv_proc is not None and srv_proc.poll() is None:
            try:
                srv_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                srv_proc.kill()
                srv_proc.wait()

        for fh in (srv_log_fh, cli_out_fh, cli_err_fh, tcpdump_log_fh):
            fh.close()

    exit_code = cli_proc.returncode if cli_proc is not None else -1
    dl_ok, dl_bytes, expected_bytes = validate_download(
        trial_dir, transport, workload, bulk_bytes, sparse_requests
    )
    ok = (exit_code == 0) and (not timed_out) and dl_ok
    if scenario == "update" and update_result and update_result.get("skipped_finished_early"):
        ok = False

    completion_s = (
        (t_client_end - t_client_start) if (t_client_start and t_client_end) else 0.0
    )

    flow_stats = fabric.snapshot_flow_stats()
    with open(os.path.join(trial_dir, "ovs_flows.json"), "w") as fh:
        json.dump(flow_stats, fh, indent=2)

    record = {
        "trial_id": trial_id,
        "transport": transport,
        "workload": workload,
        "scenario": scenario,
        "ok": ok,
        "timed_out": timed_out,
        "client_exit_code": exit_code,
        "downloaded_bytes": dl_bytes,
        "expected_bytes": expected_bytes,
        "completion_time_s": completion_s,
        "flip_delay_s": flip_delay_s if scenario == "update" else None,
        "blackout_ms": blackout_ms if scenario == "update" else 0.0,
        "t_client_start_epoch": t_client_start,
        "t_client_end_epoch": t_client_end,
        "update_result": update_result,
    }
    print(
        "[TRIAL] %-28s ok=%s T=%.3fs bytes=%d/%d update=%s"
        % (trial_id, ok, completion_s, dl_bytes, expected_bytes, update_result)
    )
    return record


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
            print("[PILOT] Stopping fabric for transport=%s" % transport)
        finally:
            try:
                fabric.stop()
            finally:
                for signum in signals:
                    signal.signal(signum, previous[signum])


def run_attempt_mode(request_path, run_id):
    """One campaign attempt from a host PilotBackend request (fresh fabric per attempt)."""
    import pilot_attempt

    with open(request_path) as stream:
        request = json.load(stream)
    paths = request["paths"]
    image = request["endpoint_image"]
    cbr = request.get("cbr") or {}
    extra_hosts = tuple(h for h in (cbr.get("sender"), cbr.get("receiver")) if h)
    fabric = LeafSpineFabric(client_image=image, server_image=image, include_all_hosts=False,
                             path_a=paths["a"], path_b=paths["b"] or paths["a"],
                             extra_hosts=extra_hosts)
    return pilot_attempt.run(fabric, request, os.path.dirname(os.path.abspath(request_path)), run_id,
                             _fabric_lifetime)


def main():
    signal.signal(signal.SIGTERM, _unwind_on_signal)
    signal.signal(signal.SIGINT, _unwind_on_signal)
    parser = argparse.ArgumentParser(description="Containernet SDN transport recovery pilot")
    parser.add_argument("--transports", default="tcp_tls,quiche,mvfst")
    parser.add_argument("--workloads", default="bulk,sparse")
    parser.add_argument("--scenarios", default="baseline,update")
    parser.add_argument("--bulk-mb", type=int, default=12)
    parser.add_argument("--sparse-requests", type=int, default=80)
    parser.add_argument("--sparse-gap-ms", type=float, default=0.0)
    parser.add_argument("--bw-mbps", type=float, default=20.0)
    parser.add_argument("--path-a-delay", type=float, default=5.0)
    parser.add_argument("--path-b-delay", type=float, default=15.0)
    parser.add_argument("--max-queue", type=int, default=60)
    parser.add_argument("--flip-delay-bulk", type=float, default=1.8)
    parser.add_argument("--flip-delay-sparse", type=float, default=0.6)
    parser.add_argument("--blackout-ms", type=float, default=120.0)
    parser.add_argument("--all-hosts", action="store_true", default=True)
    parser.add_argument("--active-only", action="store_true", help="Instantiate only h1 & h8")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--attempt-request", default=None, help="Run one PilotBackend attempt and exit")
    args = parser.parse_args()
    if args.attempt_request:
        setLogLevel("warning")
        return run_attempt_mode(args.attempt_request, args.run_id)

    setLogLevel("warning")

    transports = [t.strip() for t in args.transports.split(",") if t.strip()]
    workloads = [w.strip() for w in args.workloads.split(",") if w.strip()]
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    include_all_hosts = False if args.active_only else bool(args.all_hosts)

    run_id = args.run_id or time.strftime("run_%Y%m%d_%H%M%S")
    run_rel = os.path.join("results", run_id)
    run_dir = os.path.join(WORK_ROOT, run_rel)
    os.makedirs(run_dir, exist_ok=True)

    host_root = os.environ.get("PILOT_HOST_DIR", WORK_ROOT)

    print("[PILOT] Generating payloads/certs under %s" % run_dir)
    bulk_bytes = ensure_shared_fixtures(run_dir, args.bulk_mb)
    write_nginx_conf(run_dir, run_rel)

    manifest = {
        "run_id": run_id,
        "config": {
            "transports": transports,
            "workloads": workloads,
            "scenarios": scenarios,
            "bulk_mb": args.bulk_mb,
            "bulk_bytes": bulk_bytes,
            "sparse_requests": args.sparse_requests,
            "sparse_gap_ms": args.sparse_gap_ms,
            "bw_mbps": args.bw_mbps,
            "path_a_hop_delay_ms": args.path_a_delay,
            "path_b_hop_delay_ms": args.path_b_delay,
            "max_queue_size": args.max_queue,
            "flip_delay_bulk_s": args.flip_delay_bulk,
            "flip_delay_sparse_s": args.flip_delay_sparse,
            "blackout_ms": args.blackout_ms,
            "include_all_hosts": include_all_hosts,
        },
        "trials": [],
    }
    manifest_path = os.path.join(run_dir, "trials_manifest.json")

    for transport in transports:
        img = IMAGE_MAP[transport]
        print("\n[PILOT] Starting Containernet fabric for transport=%s (%s)" % (transport, img))
        fabric = LeafSpineFabric(
            client_image=img,
            server_image=img,
            bg_image="pilot-tcp-tls:local",
            bw_mbps=args.bw_mbps,
            path_a_hop_delay_ms=args.path_a_delay,
            path_b_hop_delay_ms=args.path_b_delay,
            max_queue_size=args.max_queue,
            include_all_hosts=include_all_hosts,
            host_results_dir=host_root,
        )
        with _fabric_lifetime(fabric, transport):
            fabric.start()
            for workload in workloads:
                flip_delay = (
                    args.flip_delay_bulk if workload == "bulk" else args.flip_delay_sparse
                )
                for scenario in scenarios:
                    rec = run_trial(
                        fabric=fabric,
                        run_dir=run_dir,
                        run_rel=run_rel,
                        transport=transport,
                        workload=workload,
                        scenario=scenario,
                        bulk_bytes=bulk_bytes,
                        sparse_requests=args.sparse_requests,
                        sparse_gap_ms=args.sparse_gap_ms,
                        flip_delay_s=flip_delay,
                        blackout_ms=args.blackout_ms,
                    )
                    manifest["trials"].append(rec)
                    with open(manifest_path, "w") as mf:
                        json.dump(manifest, mf, indent=2)

    print("\n[PILOT] Finished run_id=%s -> %s" % (run_id, run_dir))


if __name__ == "__main__":
    raise SystemExit(main())
