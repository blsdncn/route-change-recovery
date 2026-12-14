"""Start the testbed for one attempt and make sure nothing is left behind.

Runs on the host as root. The testbed itself runs in a privileged container that shares the
host's network, so this file treats the host with care:

  check()    refuses to start when anything with our names already exists
  launch()   starts the container, waits, cleans up, and compares the host with how it was

Cleanup removes a container or link only after its label, alias or MAC address shows that this
attempt created it. If that fails, launch() reports unclean_teardown and the run must stop.
"""

import errno
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import time
import uuid

from experiments.testbed import resources

CODE = Path(__file__).resolve().parents[1]
LOCK = Path("/run/route-change-recovery.lock")
MODULES = ("openvswitch", "sch_netem", "sch_htb", "veth", "tls")
CONTROLLER, CLEANER = "rcr-testbed-", "rcr-cleanup-"
WALL_LIMIT_S = 300  # a download takes about a minute
OUTPUTS = ("control.json", "tc_samples.jsonl", "events", "forwarding", "logs", "instruments")


class HostError(RuntimeError):
    """The host is not ready, or another run is using it."""


ERRORS = (HostError, resources.UnsafeState, OSError, subprocess.SubprocessError, ValueError, KeyError)


class HostLock:
    """One run at a time on this machine. The kernel drops the lock when the process ends."""

    def __init__(self, path=LOCK):
        self.path, self.fd = path, None

    def __enter__(self):
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(fd)
            if error.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            raise HostError("another run is already using this machine. Wait for it to finish.") from error
        self.fd = fd
        return self

    def __exit__(self, *_):
        os.close(self.fd)  # never delete the file: another run may be waiting on it


class StopRequest:
    """Turns Ctrl-C and SIGTERM into a flag, so that cleanup always runs to its end."""

    def __init__(self):
        self.signum = None

    def __call__(self, signum, _frame):
        if self.signum is None:
            print("\nStopping. Cleaning up the network first, which takes up to a minute.", flush=True)
        self.signum = self.signum or signum

    def __enter__(self):
        self.previous = {number: signal.signal(number, self) for number in (signal.SIGINT, signal.SIGTERM,
                                                                            signal.SIGHUP)}
        return self

    def __exit__(self, *_):
        for number, handler in self.previous.items():
            signal.signal(number, handler)


def inventory():
    """Every link, container and network namespace on the host."""
    links = sorted((row["ifindex"], name) for name, row in resources.interface_inventory().items())
    return dict(links=links, containers=resources.container_inventory(),
                namespaces=sorted(resources.run(["ip", "netns", "list"]).splitlines()))


def leftovers():
    """Names on the host that only the testbed, or another Open vSwitch, would create."""
    found = [name for name in resources.container_inventory() if name.startswith(("mn.", CONTROLLER, CLEANER))]
    found += [name for name, row in resources.interface_inventory().items()
              if resources.project_link(name) or row.get("linkinfo", {}).get("info_kind") == "openvswitch"]
    return sorted(found + resources.ovs_processes())


def check():
    """Raise unless the host is free of testbed resources."""
    found = leftovers()
    if found:
        raise HostError("refusing to start: these already exist on this machine: " + ", ".join(found) +
                        ". They belong to Open vSwitch or to a run that did not clean up. "
                        "In a disposable VM, a reboot and `docker rm` of these containers clears them.")


def prepare():
    """Load the kernel modules. The testbed container is not allowed to."""
    subprocess.run(["modprobe", "-a", *MODULES], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def image_ids():
    """Verify the images on the daemon we will use, once before the first download."""
    from environment import verify

    client = verify.DockerClient(("docker", "--host=unix:///var/run/docker.sock"))
    recorded = verify.local_images(docker=client)
    checked = verify.verify_all(output_path=None, docker=client)
    for key, entry in checked.items():
        if recorded[key]["id"] != entry["id"]:
            raise HostError(f"Docker has another image than the verified one for {key}. Run ./setup.sh again.")
    return {key: entry["id"] for key, entry in checked.items()}


def _container(name, attempt_id, token, *options):
    command = ["--name", name, "--pull=never", "--privileged", "--network=host", *options]
    for key, value in resources.labels(attempt_id, token).items():
        command += ["--label", f"{key}={value}"]
    # Mount only this package. The container never sees the rest of the checkout.
    return command + ["--mount", f"type=bind,src={CODE},dst=/trp-code/experiments,readonly",
                      "--entrypoint", "/usr/bin/python3"]


def controller_command(attempt_id, token, stage, images):
    options = ["--pid=host", "--ulimit", "nofile=524288:524288",
               "--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock,readonly",
               "--mount", f"type=bind,src={stage},dst=/work/results/{attempt_id}"]
    endpoints = {key: value for key, value in images.items() if key != "containernet"}
    for key, value in dict(TRP_RUN_ID=attempt_id, TRP_TOKEN=token, TRP_RESULTS_DIR=str(stage),
                           TRP_ENDPOINT_IMAGES=json.dumps(endpoints)).items():
        options += ["--env", f"{key}={value}"]
    return ["docker", "--host=unix:///var/run/docker.sock", "run",
            *_container(CONTROLLER + attempt_id, attempt_id, token, *options), images["containernet"],
            "-I", "-B", "-u", "/trp-code/experiments/testbed/controller.py",
            f"/work/results/{attempt_id}/pilot_request.json"]


def launch(attempt_dir, attempt_id, images, stop, wall_limit_s=WALL_LIMIT_S):
    """Run one attempt. Returns None, or (failure, reason). Always cleans up."""
    attempt_dir = Path(attempt_dir)
    token, stage = uuid.uuid4().hex, attempt_dir / ".stage"
    stage.mkdir(mode=0o755)
    shutil.copyfile(attempt_dir / "pilot_request.json", stage / "pilot_request.json")
    try:
        check()
        before = inventory()
    except ERRORS as error:
        return ("unclean_teardown", str(error))
    failure = None
    try:
        failure = _run_controller(controller_command(attempt_id, token, stage, images),
                                  attempt_dir / "testbed.log", stop, wall_limit_s)
    except OSError as error:
        failure = ("container_start", str(error))
    finally:
        try:
            clean_up(attempt_id, token, images["containernet"])
            check()
            after = inventory()
            if after != before:
                changed = [kind for kind in before if before[kind] != after[kind]]
                raise HostError(f"the host's {' and '.join(changed)} are not the same as before the download")
        except ERRORS as error:
            failure = ("unclean_teardown", str(error))
    try:
        remove_keys(stage)
        copy_outputs(stage, attempt_dir)
        shutil.rmtree(stage)
    except OSError as error:
        failure = failure or ("capture_loss", f"cannot copy the recordings: {error}")
    return failure


def _run_controller(command, log_path, stop, wall_limit_s):
    deadline = time.monotonic() + wall_limit_s
    with open(log_path, "x") as log:
        # Its own session, so Ctrl-C reaches us first and we stop the container in order.
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            while True:
                try:
                    code = process.wait(timeout=0.5)
                    break
                except subprocess.TimeoutExpired:
                    if stop.signum:
                        return ("interrupted", "stopped by the user")
                    if time.monotonic() > deadline:
                        return ("container_start", f"the download took longer than {wall_limit_s} s")
        finally:
            if process.poll() is None:
                process.kill()  # only the Docker client. clean_up() stops the container.
                process.wait()
    if code not in (0, 1):  # 1 means that control.json holds the reason
        return ("container_start", f"the testbed stopped with exit code {code}. See {log_path.name}.")
    return None


def clean_up(attempt_id, token, containernet_id):
    """Remove whatever this attempt left: containers, links, then the Open vSwitch datapath."""
    controller, cleaner = CONTROLLER + attempt_id, CLEANER + attempt_id
    for info in resources.owned_containers([controller], attempt_id, token, containernet_id).values():
        if info["State"]["Running"]:
            # SIGTERM lets the testbed clean up after itself. SIGKILL follows after 20 s.
            resources.docker("stop", "--time", "20", info["Id"], timeout=35)
        if resources.container_info(info["Id"])["State"]["Running"]:
            raise HostError(f"container {controller} does not stop")
    errors = []
    for action in (lambda: resources.remove_containers(resources.ENDPOINTS, attempt_id, token),
                   lambda: resources.remove_veths(resources.LINKS, token),
                   lambda: _remove_datapath(cleaner, attempt_id, token, containernet_id),
                   lambda: resources.remove_containers([controller], attempt_id, token)):
        try:
            action()
        except ERRORS as error:
            errors.append(str(error))
    if errors:
        raise HostError("; ".join(dict.fromkeys(errors)))


def _remove_datapath(cleaner, attempt_id, token, containernet_id):
    if resources.ovs_processes():
        raise HostError("Open vSwitch processes are still running")
    live, names = resources.interface_inventory(), resources.BRIDGES + (resources.DATAPATH,)
    if resources.DATAPATH not in live:
        if set(names).intersection(live):
            raise HostError("bridge links remain without their datapath")
        return
    resources.require_alias(live[resources.DATAPATH], token, "openvswitch")
    # The tools that can delete it are only in the Containernet image. No Docker socket, no writable mount.
    try:
        resources.docker("run", *_container(cleaner, attempt_id, token), containernet_id, "-I", "-B", "-u",
                         "/trp-code/experiments/testbed/recover_datapath.py", attempt_id, token, *names, timeout=60)
    finally:
        resources.remove_containers([cleaner], attempt_id, token)


def remove_keys(stage):
    """A killed testbed may leave the private keys it made for this download."""
    for path in (stage / "key.pem", stage / "tls" / "ca.key"):
        if not path.parent.is_symlink():
            path.unlink(missing_ok=True)


def copy_outputs(stage, attempt_dir):
    """Copy the recordings only, one level deep. Skip links, and never replace a file."""
    for name in OUTPUTS:
        source, target = stage / name, attempt_dir / name
        if source.is_symlink():
            continue
        if source.is_dir():
            target.mkdir(mode=0o755)
            for child in sorted(source.iterdir()):
                if not child.is_symlink() and child.is_file():
                    _copy_file(child, target / child.name)
        elif source.is_file():
            _copy_file(source, target)


def _copy_file(source, target):
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as reader:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return
        with open(target, "xb") as writer:
            shutil.copyfileobj(reader, writer)
