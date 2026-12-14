"""Opt-in sidecar collection in the controller (Python 3.6)."""
import json
import os
import subprocess
import time


# A single persistent exec per endpoint; no Docker roundtrip per sample.
TCP_SAMPLER = '''
import json, pathlib, subprocess, sys, time
out = pathlib.Path("/run/trp/mechanism")
host = sys.argv[1]
clock = lambda: time.clock_gettime_ns(time.CLOCK_MONOTONIC)
stop = out / "stop"
window = out / "window"
cap = 960_000  # leave room for the two bounded kernel counter snapshots

def snapshot():
    return [line for line in pathlib.Path("/proc/net/netstat").read_text().splitlines()
            if line.startswith("TcpExt:")]

with (out / (host + ".tcp.jsonl")).open("x", buffering=1) as f:
    print(json.dumps({"before": snapshot(), "at_ns": clock()}), file=f)
    while not stop.exists():
        if window.exists():
            first, end = json.loads(window.read_text())
            break
        time.sleep(0.01)
    else:
        first = end = clock()
    target = first
    while target < end and not stop.exists():
        before = clock()
        if before < target:
            time.sleep((target - before) / 1e9)
            before = clock()
        try:
            ss = subprocess.check_output(["ss", "-tinH", "( sport = :443 or dport = :443 )"],
                                         timeout=0.1, text=True)
            error = None
        except (subprocess.SubprocessError, OSError) as exc:
            ss, error = "", str(exc)
        after = clock()
        row = json.dumps(dict(before_ns=before, after_ns=after, ss=ss, error=error))
        if len(row) + 1 > cap:
            print(json.dumps({"truncated": True, "at_ns": after}), file=f)
            break
        print(row, file=f)
        cap -= len(row) + 1
        target += max(1, (after - target + 9_999_999) // 10_000_000) * 10_000_000
    while not stop.exists():
        time.sleep(0.01)
    print(json.dumps({"after": snapshot(), "at_ns": clock()}), file=f)
'''


class Mechanism:
    def __init__(self, stack, out_dir, endpoints, commands):
        self.stack, self.out_dir, self.endpoints = stack, out_dir, endpoints
        self.path = os.path.join(out_dir, "mechanism")
        self.procs = []
        os.mkdir(self.path)
        env_key = {"quiche": "QLOGDIR", "mvfst": "TRP_MVFST_QLOGDIR"}.get(stack)
        self.commands = {key: dict(cmd, env=dict(cmd["env"], **{env_key: "/run/trp/mechanism"}))
                         if env_key else cmd for key, cmd in commands.items()}
        # nice: the sampler yields CPU to the measured endpoints; a slipped poll is a coverage gap.
        self.samplers = [dict(endpoint_id="tcp-sampler-" + host, cwd="/run/trp", env={},
                              argv=["nice", "-n", "10", "python3", "-c", TCP_SAMPLER, host])
                         for host in ("h1", "h8")] if stack == "tcp_tls" else []
        with open(os.path.join(self.path, "commands.json"), "x") as stream:
            json.dump(list(self.commands.values()) + self.samplers, stream, sort_keys=True)

    @staticmethod
    def clock_pair():
        lo, wall, hi = time.monotonic(), time.time(), time.monotonic()
        return [int(round(t * 1e9)) for t in (lo, wall, hi)]

    def start(self):
        if self.stack == "quiche":
            self.clock_before = self.clock_pair()
        for cmd in self.samplers:
            host = cmd["argv"][-1]
            self.procs.append(self.endpoints.popen(host, cmd["argv"], cmd["cwd"], cmd["env"],
                                                   os.path.join(self.out_dir, "logs", cmd["endpoint_id"] + ".log")))

    def window(self, target):
        if self.samplers:
            with open(os.path.join(self.path, "window.tmp"), "x") as stream:
                json.dump([target - 1_000_000_000, target + 3_000_000_000], stream)
            os.rename(os.path.join(self.path, "window.tmp"), os.path.join(self.path, "window"))

    def stop(self):
        if self.stack == "quiche":
            with open(os.path.join(self.path, "qlog-clock.json"), "x") as stream:
                json.dump([self.clock_before, self.clock_pair()], stream)
        if self.samplers:
            with open(os.path.join(self.path, "stop"), "x"):
                pass
            for proc in self.procs:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for name in ("stop", "window"):
                path = os.path.join(self.path, name)
                if os.path.exists(path):
                    os.unlink(path)
