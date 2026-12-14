"""Pin a paused QEMU instance's vCPUs to distinct physical cores, then resume it."""

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time


def main(path, vcpus, cpus):
    cores = [
        Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list")
        .read_text()
        .strip()
        for cpu in cpus
    ]
    if len(cores) != vcpus or len(set(cores)) != vcpus:
        raise ValueError("Specify exactly one host CPU per distinct physical core")

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        for attempt in range(100):
            try:
                sock.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if attempt == 99:
                    raise
                time.sleep(0.1)
        creds = struct.Struct("3i")
        pid, _, _ = creds.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size))
        workers = os.sched_getaffinity(pid)
        if workers.intersection(map(int, cpus)):
            raise ValueError("vCPU pin targets overlap the QEMU worker affinity")

        with sock.makefile("rb") as stream:
            if "QMP" not in json.loads(stream.readline()):
                raise RuntimeError("Missing QMP greeting")

            def execute(command):
                sock.sendall(json.dumps({"execute": command}).encode() + b"\n")
                while True:
                    reply = json.loads(stream.readline())
                    if "event" not in reply:
                        return reply["return"]

            execute("qmp_capabilities")
            threads = {
                entry["cpu-index"]: entry["thread-id"]
                for entry in execute("query-cpus-fast")
            }
            if set(threads) != set(range(vcpus)) or len(set(threads.values())) != vcpus:
                raise RuntimeError(f"Unexpected QEMU vCPU thread map: {threads}")
            for i, cpu in enumerate(cpus):
                tid = threads[i]
                subprocess.run(["taskset", "-pc", cpu, str(tid)], check=True)
                if os.sched_getaffinity(tid) != {int(cpu)}:
                    raise RuntimeError(f"Could not verify affinity for vCPU {i}")
            execute("cont")
            # KVM can spawn an auxiliary worker from a vCPU on its first run.
            time.sleep(1)
            vcpu_tids = set(threads.values())
            for entry in Path(f"/proc/{pid}/task").iterdir():
                tid = int(entry.name)
                if tid not in vcpu_tids:
                    try:
                        if os.sched_getaffinity(tid) != workers:
                            os.sched_setaffinity(tid, workers)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3].split(","))
