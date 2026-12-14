"""Check whether this machine can reproduce results, extract raw data, or run experiments.

Standard library only so `make doctor` and `./setup.sh` work on a fresh machine
before any virtual environment or host packages are installed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
from typing import Any, Callable, Mapping, Sequence

from environment import verify

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_UBUNTU_VERSION = "26.04"
MIN_PYTHON = (3, 10)
MIN_MEMORY_GIB = 3.5
RECOMMENDED_MEMORY_GIB = 8
MIN_DISK_SETUP_GIB = 15.0
MIN_DISK_RUN_GIB = 5.0
REQUIRED_MIN_API_VERSION = (1, 24)

REQUIRED_KERNEL_MODULES = ("openvswitch", "sch_netem", "sch_htb", "veth", "tls")
LEVEL2_TOOLS = ("tshark", "zstd")
LEVEL3_TOOLS = ("docker", "tshark", "zstd", "modprobe", "ip", "tc", "git", "curl", "openssl")

_VM_VIRT_TYPES = frozenset(
    {
        "kvm",
        "qemu",
        "vmware",
        "oracle",
        "microsoft",
        "xen",
        "amazon",
        "bochs",
        "parallels",
        "bhyve",
        "apple",
        "zvm",
        "vm-other",
        "acrn",
        "powervm",
        "qnx",
    }
)


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str  # "pass", "warn", "fail"
    summary: str
    fix: str = ""
    levels: tuple[int, ...] = (3,)


@dataclass
class SystemProbe:
    """Injectable OS and tool probes so every doctor check can be tested offline."""

    system: Callable[[], str] = platform.system
    machine: Callable[[], str] = platform.machine
    release: Callable[[], str] = platform.release
    python_version: Callable[[], tuple[int, int, int]] = lambda: sys.version_info[:3]
    read_text: Callable[[Path], str | None] = lambda path: _read_text_optional(path)
    exists: Callable[[Path], bool] = lambda path: path.exists()
    is_socket: Callable[[Path], bool] = lambda path: _is_socket(path)
    which: Callable[[str], str | None] = shutil.which
    disk_free_bytes: Callable[[Path], int] = lambda path: shutil.disk_usage(path).free
    run: Callable[[Sequence[str], int], tuple[int, str, str]] = lambda cmd, timeout=15: _run_cmd(cmd, timeout)
    env: Mapping[str, str] = field(default_factory=lambda: os.environ)
    docker_client_factory: Callable[[], verify.DockerClient] = verify.DockerClient


def _read_text_optional(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(path.stat().st_mode)
    except OSError:
        return False


def _run_cmd(cmd: Sequence[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out: {' '.join(cmd)}"
    except OSError as exc:
        return 1, "", str(exc)


def parse_os_release(text: str) -> dict[str, str]:
    data: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        data[key.strip()] = value
    return data


def parse_meminfo_gib(text: str) -> float | None:
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                kib = int(parts[1])
                return kib / (1024.0 * 1024.0)
    return None


def parse_api_version(text: str) -> tuple[int, int] | None:
    raw = text.strip()
    parts = raw.split(".")
    if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    return int(parts[0]), int(parts[1])


def check_python(probe: SystemProbe) -> CheckResult:
    ver = probe.python_version()
    ver_str = ".".join(str(part) for part in ver[:3])
    if ver[:2] < MIN_PYTHON:
        return CheckResult(
            name="python",
            status="fail",
            summary=f"Python {ver_str} found; Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required",
            fix=f"Install Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer.",
            levels=(1, 2, 3),
        )
    return CheckResult(
        name="python",
        status="pass",
        summary=f"Python {ver_str}",
        levels=(1, 2, 3),
    )


def check_os(probe: SystemProbe) -> CheckResult:
    sys_name = probe.system()
    if sys_name != "Linux":
        return CheckResult(
            name="os",
            status="fail",
            summary=f"Operating system is {sys_name}; experiments require Linux",
            fix="Use an x86-64 Ubuntu 26.04 Linux VM for experiments (Level 1 works here with Python only).",
            levels=(3,),
        )
    return CheckResult(name="os", status="pass", summary="Linux", levels=(3,))


def check_arch(probe: SystemProbe) -> CheckResult:
    arch = probe.machine()
    if arch != "x86_64":
        return CheckResult(
            name="arch",
            status="fail",
            summary=f"Architecture is {arch}; experiments require x86_64 (amd64)",
            fix=(
                "Run experiments on an x86-64 Ubuntu 26.04 VM. "
                "The pinned upstream QUIC endpoint images and Go toolchain target linux/amd64 only."
            ),
            levels=(3,),
        )
    return CheckResult(name="arch", status="pass", summary="x86_64", levels=(3,))


def check_ubuntu(probe: SystemProbe, allow_unverified_os: bool = False) -> CheckResult:
    if probe.system() != "Linux":
        return CheckResult(
            name="ubuntu",
            status="fail",
            summary="Not running Ubuntu 26.04 LTS",
            fix="Use an x86-64 Ubuntu 26.04 LTS VM for experiments.",
            levels=(3,),
        )
    raw = probe.read_text(Path("/etc/os-release"))
    if not raw:
        return CheckResult(
            name="ubuntu",
            status="warn" if allow_unverified_os else "fail",
            summary="Could not read /etc/os-release (unverified OS)",
            fix="Use Ubuntu 26.04 LTS, or pass --allow-unverified-os to continue as unverified.",
            levels=(3,),
        )
    info = parse_os_release(raw)
    distro_id = info.get("ID", "unknown")
    version_id = info.get("VERSION_ID", "unknown")
    pretty = info.get("PRETTY_NAME") or f"{distro_id} {version_id}"
    if distro_id == "ubuntu" and version_id == EXPECTED_UBUNTU_VERSION:
        return CheckResult(name="ubuntu", status="pass", summary=pretty, levels=(3,))
    if allow_unverified_os:
        return CheckResult(
            name="ubuntu",
            status="warn",
            summary=f"{pretty} (unverified; tested on Ubuntu {EXPECTED_UBUNTU_VERSION} LTS)",
            levels=(3,),
        )
    return CheckResult(
        name="ubuntu",
        status="fail",
        summary=f"{pretty}; tested target is Ubuntu {EXPECTED_UBUNTU_VERSION} LTS",
        fix=(
            f"Use an Ubuntu {EXPECTED_UBUNTU_VERSION} LTS VM, or pass --allow-unverified-os "
            "to override and mark the environment unverified."
        ),
        levels=(3,),
    )


def detect_virtualization(probe: SystemProbe) -> tuple[str, str]:
    """Return (kind, label) where kind is 'vm', 'container', or 'none'."""
    if probe.system() != "Linux":
        return "none", probe.system()
    if probe.which("systemd-detect-virt"):
        rc_vm, out_vm, _ = probe.run(["systemd-detect-virt", "--vm"], 10)
        label_vm = out_vm.strip()
        if rc_vm == 0 and label_vm and label_vm != "none":
            return "vm", label_vm
        rc_ct, out_ct, _ = probe.run(["systemd-detect-virt", "--container"], 10)
        label_ct = out_ct.strip()
        if rc_ct == 0 and label_ct and label_ct != "none":
            return "container", label_ct
        return "none", "bare metal"

    product = (probe.read_text(Path("/sys/class/dmi/id/product_name")) or "").strip()
    sys_vendor = (probe.read_text(Path("/sys/class/dmi/id/sys_vendor")) or "").strip()
    combined = f"{sys_vendor} {product}".lower()
    for marker in ("kvm", "qemu", "virtualbox", "vmware", "hyper-v", "xen", "parallels", "bochs", "bhyve"):
        if marker in combined:
            return "vm", product or marker
    cpuinfo = probe.read_text(Path("/proc/cpuinfo")) or ""
    if "hypervisor" in cpuinfo.split():
        return "vm", "hypervisor"
    return "none", "bare metal"


def check_vm(probe: SystemProbe, allow_bare_metal: bool = False) -> CheckResult:
    if probe.system() != "Linux":
        return CheckResult(
            name="vm",
            status="fail",
            summary="Not inside a Linux VM",
            fix="Create a disposable Ubuntu 26.04 x86-64 VM before running setup or experiments.",
            levels=(3,),
        )
    kind, label = detect_virtualization(probe)
    if kind == "vm":
        return CheckResult(name="vm", status="pass", summary=f"Virtual machine ({label})", levels=(3,))
    if kind == "container":
        return CheckResult(
            name="vm",
            status="fail",
            summary=f"Running inside a container ({label}), not a full VM",
            fix="Run setup and experiments inside a full Linux VM (Containernet needs its own kernel and Docker daemon).",
            levels=(3,),
        )
    if allow_bare_metal:
        return CheckResult(
            name="vm",
            status="warn",
            summary="Not inside a VM (bare-metal override enabled; experiments modify host networking)",
            levels=(3,),
        )
    return CheckResult(
        name="vm",
        status="fail",
        summary="Not inside a virtual machine",
        fix=(
            "Experiments modify host networking (Open vSwitch bridges, veth pairs, tc qdiscs). "
            "Run inside a disposable VM, or pass --allow-bare-metal if this is a dedicated test machine."
        ),
        levels=(3,),
    )


def check_memory(probe: SystemProbe) -> CheckResult:
    mem_gib: float | None = None
    if probe.system() == "Linux":
        raw = probe.read_text(Path("/proc/meminfo"))
        if raw:
            mem_gib = parse_meminfo_gib(raw)
    if mem_gib is None:
        return CheckResult(
            name="memory",
            status="warn",
            summary="Could not determine system memory",
            fix=f"Ensure the VM has at least 4 GiB RAM ({RECOMMENDED_MEMORY_GIB} GiB recommended).",
            levels=(3,),
        )
    if mem_gib < MIN_MEMORY_GIB:
        return CheckResult(
            name="memory",
            status="fail",
            summary=f"{mem_gib:.1f} GiB RAM available; need at least 4 GiB ({RECOMMENDED_MEMORY_GIB} GiB recommended)",
            fix=f"Increase VM memory to at least 4 GiB ({RECOMMENDED_MEMORY_GIB} GiB recommended).",
            levels=(3,),
        )
    return CheckResult(name="memory", status="pass", summary=f"{mem_gib:.1f} GiB RAM", levels=(3,))


def check_disk(probe: SystemProbe, path: Path = REPO_ROOT, min_gib: float = MIN_DISK_SETUP_GIB) -> CheckResult:
    try:
        free_bytes = probe.disk_free_bytes(path)
    except OSError as exc:
        return CheckResult(
            name="disk",
            status="fail",
            summary=f"Could not inspect free disk space at {path}: {exc}",
            fix=f"Ensure {path} is accessible with at least {min_gib:.0f} GiB free.",
            levels=(3,),
        )
    free_gib = free_bytes / (1024.0 ** 3)
    if free_gib < min_gib:
        return CheckResult(
            name="disk",
            status="fail",
            summary=f"{free_gib:.1f} GiB free on {path}; need at least {min_gib:.0f} GiB",
            fix=f"Free disk space or enlarge the VM disk to provide at least {min_gib:.0f} GiB free.",
            levels=(3,),
        )
    return CheckResult(name="disk", status="pass", summary=f"{free_gib:.1f} GiB free", levels=(3,))


def check_level2_tools(probe: SystemProbe) -> CheckResult:
    missing = [tool for tool in LEVEL2_TOOLS if not probe.which(tool)]
    if missing:
        return CheckResult(
            name="extract_tools",
            status="fail",
            summary=f"Missing tools for raw-recording extraction: {', '.join(missing)}",
            fix=f"Install {', '.join(missing)} (for example via ./setup.sh or your system package manager).",
            levels=(2,),
        )
    return CheckResult(name="extract_tools", status="pass", summary="tshark and zstd found", levels=(2,))


def check_host_tools(probe: SystemProbe) -> CheckResult:
    missing = [tool for tool in LEVEL3_TOOLS if not probe.which(tool)]
    if missing:
        return CheckResult(
            name="host_tools",
            status="fail",
            summary=f"Missing host commands: {', '.join(missing)}",
            fix="Run ./setup.sh to install Docker, TShark, zstd, and networking utilities.",
            levels=(3,),
        )
    return CheckResult(name="host_tools", status="pass", summary="All required host commands found", levels=(3,))


def check_kernel_modules(probe: SystemProbe) -> CheckResult:
    if probe.system() != "Linux":
        return CheckResult(
            name="kernel_modules",
            status="fail",
            summary="Linux kernel modules are unavailable on this OS",
            fix="Use an Ubuntu 26.04 Linux VM for experiments.",
            levels=(3,),
        )
    release = probe.release()
    modules_dir = Path("/lib/modules") / release
    if not probe.exists(modules_dir):
        return CheckResult(
            name="kernel_modules",
            status="fail",
            summary=f"Missing kernel modules directory {modules_dir}",
            fix=f"Install linux-modules-{release} and linux-modules-extra-{release}, or boot a standard Ubuntu kernel.",
            levels=(3,),
        )
    if not probe.which("modprobe"):
        return CheckResult(
            name="kernel_modules",
            status="fail",
            summary="modprobe is not installed",
            fix="Run ./setup.sh (installs kmod) to inspect and load kernel modules.",
            levels=(3,),
        )
    missing: list[str] = []
    for mod in REQUIRED_KERNEL_MODULES:
        if probe.exists(Path("/sys/module") / mod):
            continue
        rc, _, _ = probe.run(["modprobe", "-n", mod], 10)
        if rc != 0:
            missing.append(mod)
    if missing:
        return CheckResult(
            name="kernel_modules",
            status="fail",
            summary=f"Missing kernel module support for: {', '.join(missing)}",
            fix=f"Run ./setup.sh or install linux-modules-extra-{release}.",
            levels=(3,),
        )
    return CheckResult(
        name="kernel_modules",
        status="pass",
        summary=f"Kernel modules available ({', '.join(REQUIRED_KERNEL_MODULES)})",
        levels=(3,),
    )


def _check_daemon_min_api(probe: SystemProbe, docker_accessible: bool) -> tuple[bool, str]:
    """Return (ok, detail) for Docker min-api-version <= 1.24."""
    if docker_accessible:
        rc, out, _ = probe.run(["docker", "version", "--format", "{{.Server.MinAPIVersion}}"], 10)
        if rc == 0 and out.strip():
            parsed = parse_api_version(out.strip())
            if parsed is not None:
                if parsed <= REQUIRED_MIN_API_VERSION:
                    return True, f"MinAPIVersion={out.strip()}"
                return False, f"Docker server MinAPIVersion is {out.strip()} (Containernet needs <= 1.24)"

    raw_cfg = probe.read_text(Path("/etc/docker/daemon.json"))
    if raw_cfg is not None:
        try:
            cfg = json.loads(raw_cfg)
        except json.JSONDecodeError:
            return False, "/etc/docker/daemon.json is not valid JSON"
        if isinstance(cfg, dict):
            min_api = cfg.get("min-api-version")
            if isinstance(min_api, str):
                parsed = parse_api_version(min_api)
                if parsed is not None and parsed <= REQUIRED_MIN_API_VERSION:
                    return True, f"daemon.json min-api-version={min_api}"
            return False, '/etc/docker/daemon.json does not set "min-api-version": "1.24"'
    return False, 'Docker min-api-version is not configured to "1.24" for Containernet'


def check_docker(probe: SystemProbe) -> tuple[CheckResult, bool]:
    """Check local rootful Docker daemon and Containernet API compatibility.

    Returns (CheckResult, docker_accessible).
    """
    if not probe.which("docker"):
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary="Docker is not installed",
                fix="Run ./setup.sh to install and configure Docker.",
                levels=(3,),
            ),
            False,
        )

    docker_host = probe.env.get("DOCKER_HOST", "")
    if docker_host and docker_host != "unix:///var/run/docker.sock":
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary=f"DOCKER_HOST is set to {docker_host}; local /var/run/docker.sock is required",
                fix="Unset DOCKER_HOST so experiments use the local rootful Docker daemon.",
                levels=(3,),
            ),
            False,
        )

    sock = Path("/var/run/docker.sock")
    if not probe.is_socket(sock):
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary="Local Docker socket /var/run/docker.sock not found",
                fix="Start Docker (sudo systemctl enable --now docker) or run ./setup.sh.",
                levels=(3,),
            ),
            False,
        )

    rc, out, err = probe.run(["docker", "info", "--format", "{{json .SecurityOptions}}"], 10)
    if rc != 0:
        detail = (err or out).strip().splitlines()[0] if (err or out).strip() else f"exit {rc}"
        api_ok, api_note = _check_daemon_min_api(probe, docker_accessible=False)
        extra = "" if api_ok else f"; also {api_note}"
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary=f"Cannot access Docker daemon ({detail}{extra})",
                fix="Add your user to the docker group (sudo usermod -aG docker $USER and re-login) or run ./setup.sh.",
                levels=(3,),
            ),
            False,
        )

    if "rootless" in out.lower():
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary="Rootless Docker is unsupported; experiments require a rootful daemon",
                fix="Use the system rootful Docker daemon (docker.io).",
                levels=(3,),
            ),
            True,
        )

    api_ok, api_note = _check_daemon_min_api(probe, docker_accessible=True)
    if not api_ok:
        return (
            CheckResult(
                name="docker",
                status="fail",
                summary=api_note,
                fix='Set "min-api-version": "1.24" in /etc/docker/daemon.json and restart Docker (or run ./setup.sh).',
                levels=(3,),
            ),
            True,
        )

    return (
        CheckResult(name="docker", status="pass", summary=f"Rootful Docker ready ({api_note})", levels=(3,)),
        True,
    )


def check_images(
    probe: SystemProbe,
    docker_accessible: bool,
    lock_path: Path = verify.DEFAULT_LOCK_PATH,
    local_path: Path = verify.DEFAULT_LOCAL_PATH,
) -> CheckResult:
    if not probe.exists(local_path):
        return CheckResult(
            name="images",
            status="fail",
            summary=f"Missing {local_path.name}; images have not been prepared and verified",
            fix="Run ./setup.sh to pull, build, and verify all required Docker images.",
            levels=(3,),
        )
    try:
        mapping = verify.local_images(
            local_path=local_path,
            lock_path=lock_path,
            docker=probe.docker_client_factory() if docker_accessible else None,
            recheck=docker_accessible,
        )
    except verify.VerificationError as exc:
        return CheckResult(
            name="images",
            status="fail",
            summary=str(exc),
            fix="Run ./setup.sh (or python3 -m environment.verify) to repair local image verification.",
            levels=(3,),
        )
    if not docker_accessible:
        return CheckResult(
            name="images",
            status="warn",
            summary=f"{len(mapping)} image IDs recorded in {local_path.name} (not rechecked because Docker is inaccessible)",
            fix="Fix Docker daemon access so recorded image IDs can be rechecked.",
            levels=(3,),
        )
    return CheckResult(
        name="images",
        status="pass",
        summary=f"All {len(mapping)} locked images verified and present in Docker",
        levels=(3,),
    )


def run_preflight(
    probe: SystemProbe | None = None,
    allow_unverified_os: bool = False,
    allow_bare_metal: bool = False,
    repo_root: Path = REPO_ROOT,
    local_path: Path = verify.DEFAULT_LOCAL_PATH,
) -> list[CheckResult]:
    """Host checks run before setup modifies the machine."""
    active = probe or SystemProbe()
    min_disk = MIN_DISK_RUN_GIB if active.exists(local_path) else MIN_DISK_SETUP_GIB
    return [
        check_python(active),
        check_os(active),
        check_arch(active),
        check_ubuntu(active, allow_unverified_os=allow_unverified_os),
        check_vm(active, allow_bare_metal=allow_bare_metal),
        check_memory(active),
        check_disk(active, path=repo_root, min_gib=min_disk),
    ]


def run_doctor(
    probe: SystemProbe | None = None,
    allow_unverified_os: bool = False,
    allow_bare_metal: bool = False,
    repo_root: Path = REPO_ROOT,
    lock_path: Path = verify.DEFAULT_LOCK_PATH,
    local_path: Path = verify.DEFAULT_LOCAL_PATH,
) -> dict[str, Any]:
    """Run all host and image checks and determine supported artifact levels."""
    active = probe or SystemProbe()
    checks = run_preflight(
        probe=active,
        allow_unverified_os=allow_unverified_os,
        allow_bare_metal=allow_bare_metal,
        repo_root=repo_root,
        local_path=local_path,
    )
    checks.append(check_level2_tools(active))
    checks.append(check_host_tools(active))
    checks.append(check_kernel_modules(active))
    docker_result, docker_accessible = check_docker(active)
    checks.append(docker_result)
    checks.append(
        check_images(active, docker_accessible=docker_accessible, lock_path=lock_path, local_path=local_path)
    )

    by_name = {item.name: item for item in checks}
    level1_ok = by_name["python"].status != "fail"
    level2_ok = level1_ok and by_name["extract_tools"].status != "fail"
    level3_ok = all(item.status != "fail" for item in checks if 3 in item.levels)

    fixes: list[str] = []
    for item in checks:
        if item.status == "fail" and item.fix and item.fix not in fixes:
            fixes.append(item.fix)

    return {
        "checks": checks,
        "levels": {
            1: level1_ok,
            2: level2_ok,
            3: level3_ok,
        },
        "fixes": fixes,
        "ready_for_experiments": level3_ok,
    }


def format_report(report: Mapping[str, Any], preflight_only: bool = False) -> str:
    lines: list[str] = []
    header = "Setup preflight checks" if preflight_only else "Environment check"
    lines.append(header)
    lines.append("-" * len(header))
    for item in report["checks"]:
        tag = item.status.upper()
        lines.append(f"[{tag:4s}] {item.name}: {item.summary}")

    if not preflight_only:
        levels = report["levels"]
        lines.append("")
        lines.append("Artifact levels on this machine:")
        lines.append(
            f"  Level 1 (Reproduce paper results, `make reproduce`):     "
            f"{'SUPPORTED' if levels[1] else 'NOT READY'}"
        )
        lines.append(
            f"  Level 2 (Extract raw recordings, `make extract`):        "
            f"{'SUPPORTED' if levels[2] else 'NOT READY'}"
        )
        lines.append(
            f"  Level 3 (Run new experiments, `make demo`, `make run`):  "
            f"{'SUPPORTED' if levels[3] else 'NOT READY'}"
        )

    fixes = report["fixes"]
    if fixes:
        lines.append("")
        lines.append("How to fix:")
        for idx, fix in enumerate(fixes, 1):
            lines.append(f"  {idx}. {fix}")
    return "\n".join(lines)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check whether this machine supports reproducing results, extracting raw data, or running experiments."
    )
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Run only pre-setup host checks (OS, architecture, VM, memory, disk).",
    )
    parser.add_argument(
        "--allow-unverified-os",
        action="store_true",
        help=f"Warn instead of failing on Linux distributions other than Ubuntu {EXPECTED_UBUNTU_VERSION} LTS.",
    )
    parser.add_argument(
        "--allow-bare-metal",
        action="store_true",
        help="Warn instead of failing when running outside a virtual machine.",
    )
    parser.add_argument("--json", action="store_true", help="Output check results as JSON.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.preflight:
        checks = run_preflight(
            allow_unverified_os=args.allow_unverified_os,
            allow_bare_metal=args.allow_bare_metal,
        )
        ok = all(item.status != "fail" for item in checks)
        fixes = []
        for item in checks:
            if item.status == "fail" and item.fix and item.fix not in fixes:
                fixes.append(item.fix)
        report: dict[str, Any] = {
            "checks": checks,
            "levels": {1: True, 2: False, 3: ok},
            "fixes": fixes,
            "ready_for_experiments": ok,
        }
    else:
        report = run_doctor(
            allow_unverified_os=args.allow_unverified_os,
            allow_bare_metal=args.allow_bare_metal,
        )

    if args.json:
        payload = {
            "checks": [
                {
                    "name": item.name,
                    "status": item.status,
                    "summary": item.summary,
                    "fix": item.fix,
                    "levels": list(item.levels),
                }
                for item in report["checks"]
            ],
            "levels": {str(k): v for k, v in report["levels"].items()},
            "fixes": report["fixes"],
            "ready_for_experiments": report["ready_for_experiments"],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_report(report, preflight_only=args.preflight))

    return 0 if report["ready_for_experiments"] else 1


if __name__ == "__main__":
    sys.exit(main())
