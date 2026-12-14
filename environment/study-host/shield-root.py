#!/usr/bin/python3 -I
"""Optional root helper for runtime-only host CPU shielding during VM runs.

Reads /etc/experiment-shield.conf (USER_UID= and VCPU_PIN=), which must be a
root-owned regular file not writable by group or others. Confines system slices
and selected user processes to non-VM CPUs at runtime and restores them on off.
"""

import fcntl
import json
import os
import re
import subprocess
import sys

CONF = "/etc/experiment-shield.conf"
STATE_DIR = "/run/experiment-shield"
STATE = STATE_DIR + "/state"
SYS_CPU = "/sys/devices/system/cpu"
CGROUP = "/sys/fs/cgroup"
PROC = "/proc"
SYSTEMCTL = "/usr/bin/systemctl"
LOGGER = "/usr/bin/logger"
ARGS = ("on", "off", "status")
ALLOWLIST = ("kwin_wayland", "systemd")
VM_UNIT = "experiment-vm.service"
CPULIST = re.compile(r"^(\d+(-\d+)?)(,\d+(-\d+)?)*$")
SESSION = re.compile(r"^session-[A-Za-z0-9]+\.scope$")
SAFE_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}


class ShieldError(Exception):
    pass


def parse_cpulist(text):
    text = text.strip()
    if not text:
        return set()
    if not CPULIST.match(text):
        raise ShieldError(f"bad CPU list {text!r}")
    out = set()
    for part in text.split(","):
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b or a)
        if hi < lo:
            raise ShieldError(f"bad CPU range {part!r}")
        out |= set(range(lo, hi + 1))
    return out


def format_cpulist(cpus):
    return ",".join(str(c) for c in sorted(cpus))


def read_conf(path=CONF, require_root=True):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ShieldError(f"cannot stat {path}: {exc}") from exc
    if not (st.st_mode & 0o170000 == 0o100000):
        raise ShieldError(f"{path} is not a regular file")
    if require_root and st.st_uid != 0:
        raise ShieldError(f"{path} is not owned by root")
    if st.st_mode & 0o022:
        raise ShieldError(f"{path} is group- or other-writable")
    conf = {}
    with open(path, encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep or key not in ("USER_UID", "VCPU_PIN") or key in conf:
                raise ShieldError(f"{path}:{lineno}: unexpected line")
            conf[key] = value.strip()
    if set(conf) != {"USER_UID", "VCPU_PIN"}:
        raise ShieldError(f"{path} must set USER_UID and VCPU_PIN")
    if not re.match(r"^[1-9]\d{0,9}$", conf["USER_UID"]):
        raise ShieldError("USER_UID must be a non-zero number")
    if not re.match(r"^\d{1,4}(,\d{1,4})*$", conf["VCPU_PIN"]):
        raise ShieldError("VCPU_PIN must be a comma list of CPU numbers")
    pins = [int(x) for x in conf["VCPU_PIN"].split(",")]
    if len(set(pins)) != len(pins):
        raise ShieldError("VCPU_PIN has duplicates")
    return int(conf["USER_UID"]), pins


def host_cpus(pins, sys_cpu=SYS_CPU):
    online = parse_cpulist(open(os.path.join(sys_cpu, "online"), encoding="utf-8").read())
    vm = set()
    for p in pins:
        if p not in online:
            raise ShieldError(f"vCPU pin {p} is not an online CPU")
        siblings_path = os.path.join(sys_cpu, f"cpu{p}", "topology", "thread_siblings_list")
        vm |= parse_cpulist(open(siblings_path, encoding="utf-8").read())
    host = online - vm
    if not host:
        raise ShieldError("no HOST CPUs left")
    if host & set(pins):
        raise ShieldError("HOST CPUs include a vCPU pin")
    return host, online


def units(user_uid, cgroup=CGROUP):
    out = ["system.slice", "init.scope"]
    user_dir = os.path.join(cgroup, "user.slice", f"user-{user_uid}.slice")
    if os.path.isdir(user_dir):
        out += sorted(
            name for name in os.listdir(user_dir)
            if SESSION.match(name) and os.path.isdir(os.path.join(user_dir, name))
        )
    return out


def proc_uids(status_text):
    match = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", status_text, re.M)
    return {int(x) for x in match.groups()} if match else set()


def allowlisted(user_uid, proc=PROC):
    out = []
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        try:
            comm = open(os.path.join(proc, pid, "comm"), encoding="utf-8").read().strip()
            if comm not in ALLOWLIST:
                continue
            if proc_uids(open(os.path.join(proc, pid, "status"), encoding="utf-8").read()) != {user_uid}:
                continue
            cg = open(os.path.join(proc, pid, "cgroup"), encoding="utf-8").read()
        except OSError:
            continue
        if VM_UNIT in cg:
            continue
        if comm == "systemd" and f"/user@{user_uid}.service/init.scope" not in cg:
            continue
        out.append(int(pid))
    return sorted(out)


def log(msg):
    subprocess.run([LOGGER, "-t", "experiment-shield", msg], env=SAFE_ENV, check=False)


def allowed_cpus(unit):
    out = subprocess.run(
        [SYSTEMCTL, "show", "-p", "AllowedCPUs", "--value", unit],
        env=SAFE_ENV,
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout.strip()
    if out and not CPULIST.match(out):
        raise ShieldError(f"unexpected AllowedCPUs {out!r} on {unit}")
    return out


def set_allowed(unit, value):
    if value and not CPULIST.match(value):
        raise ShieldError(f"refusing AllowedCPUs {value!r}")
    subprocess.run(
        [SYSTEMCTL, "set-property", "--runtime", unit, "AllowedCPUs=" + value],
        env=SAFE_ENV,
        check=True,
    )
    log(f"set {unit} AllowedCPUs={value or '(unrestricted)'}")


def set_affinity(pid, cpus):
    done = 0
    for tid in os.listdir(os.path.join(PROC, str(pid), "task")):
        try:
            os.sched_setaffinity(int(tid), cpus)
            done += 1
        except OSError:
            pass
    log(f"affinity pid {pid} ({done} threads) -> {format_cpulist(cpus)}")


def read_state():
    try:
        with open(STATE, encoding="utf-8") as handle:
            state = json.load(handle)
    except FileNotFoundError:
        return None
    for unit, value in state.get("units", {}).items():
        if not (unit in ("system.slice", "init.scope") or SESSION.match(unit)) or (value and not CPULIST.match(value)):
            raise ShieldError(f"state file has an unexpected entry {unit!r}={value!r}")
    return state


def lock_state():
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)
    fd = os.open(STATE_DIR, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def cmd_on(user_uid, pins):
    host, _ = host_cpus(pins)
    hs = format_cpulist(host)
    state = read_state() or {"units": {}}
    us = units(user_uid)
    new = {u: allowed_cpus(u) for u in us if u not in state["units"]}
    if new:
        state["units"].update(new)
        with open(STATE + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(state, handle)
        os.replace(STATE + ".tmp", STATE)
        log("on: recorded pre-change values " + json.dumps(new))
    for u in us:
        set_allowed(u, hs)
    for pid in allowlisted(user_uid):
        set_affinity(pid, host)
    log(f"on: HOST={hs}")
    cmd_status(user_uid, pins)


def cmd_off(user_uid, pins):
    _, online = host_cpus(pins)
    state = read_state()
    if state is None:
        log("off: no state file; nothing recorded to restore")
        print(f"no state file {STATE}: units left as they are")
    else:
        present = set(units(user_uid))
        for u, value in state["units"].items():
            if u in present:
                set_allowed(u, value)
            else:
                log(f"off: {u} has ended; nothing to restore")
    for pid in allowlisted(user_uid):
        set_affinity(pid, online)
    if state is not None:
        os.remove(STATE)
        log("off: restored and removed state")
    cmd_status(user_uid, pins)


def cmd_status(user_uid, pins):
    host, _ = host_cpus(pins)
    print(f"HOST_CPUS={format_cpulist(host)} VCPU_PIN={format_cpulist(pins)} USER_UID={user_uid}")
    for u in units(user_uid):
        path = (
            os.path.join(CGROUP, u)
            if u in ("system.slice", "init.scope")
            else os.path.join(CGROUP, "user.slice", f"user-{user_uid}.slice", u)
        )
        try:
            eff = open(os.path.join(path, "cpuset.cpus.effective"), encoding="utf-8").read().strip()
        except OSError:
            eff = "n/a"
        print(f"{u:<24s} AllowedCPUs={allowed_cpus(u):<8s} effective={eff}")
    for pid in allowlisted(user_uid):
        try:
            comm = open(f"{PROC}/{pid}/comm", encoding="utf-8").read().strip()
            print(f"pid {pid} {comm} affinity {format_cpulist(os.sched_getaffinity(pid))}")
        except OSError:
            pass
    print("state file: " + ("present" if os.path.exists(STATE) else "none"))


def main(argv):
    if len(argv) != 2 or argv[1] not in ARGS:
        sys.stderr.write("usage: shield-root.py on|off|status\n")
        return 2
    os.umask(0o022)
    os.environ.clear()
    os.environ.update(SAFE_ENV)
    try:
        if argv[1] != "status" and os.geteuid() != 0:
            raise ShieldError("must run as root")
        user_uid, pins = read_conf()
        if argv[1] != "status":
            lock_state()
        {"on": cmd_on, "off": cmd_off, "status": cmd_status}[argv[1]](user_uid, pins)
    except (ShieldError, OSError, subprocess.CalledProcessError) as exc:
        sys.stderr.write(f"shield-root: {exc}\n")
        if argv[1] != "status":
            log(f"{argv[1]} failed: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
