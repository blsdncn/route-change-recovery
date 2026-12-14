"""Fast dev-mode campaign/attempt runner for the disposable guest VM (root, no freeze, no baseline).

Runs the exact same Containernet fabric code (topology.py, pilot_attempt.py, PilotBackend,
CampaignRunner) directly from a synced working tree. Every result is stamped ``purpose: "dev"``,
which trp.analysis and the formal root launcher refuse for formal evidence or estimates.
"""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import uuid

from .backends.pilot import (
    DEFAULT_STALL_THRESHOLD_MS,
    LaunchError,
    PilotBackend,
    _copy_result_outputs,
    v2_pageload_medians,
    v2_setup_allowance_ns,
)
from .campaign import DESIGN_V2_CAMPAIGN, load_config
from .prereg_source import PreregistrationError, verify_tree
from .runner import CampaignRunner
from .schema import DESIGN_V2_PATH_CASES, PATH_CASES, WORKLOADS
from .storage import file_sha256, publish_json, read_json

_MODULES = ("openvswitch", "sch_netem", "sch_htb", "veth", "tls")
_FINGERPRINT_SYSCTLS = (
    "net.core.default_qdisc",
    "net.ipv4.ip_forward",
    "net.ipv4.tcp_ehash_entries",
    "net.ipv4.tcp_max_orphans",
    "net.ipv4.tcp_max_syn_backlog",
    "net.ipv4.tcp_max_tw_buckets",
    "net.ipv4.tcp_mem",
)
_PREREG_HASH_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*)?config[\s_-]*sha256\s*(?:\*\*)?\s*[:=]\s*(?:\*\*)?\s*`?([0-9a-f]{64})`?(?:\s|$|`)",
    re.IGNORECASE | re.MULTILINE,
)

_DEFAULT_PATHS = {
    "a": {
        "forward_mbps": 20, "reverse_mbps": 20, "hop_delay_ms": 5,
        "queue_policy": "fixed_packets", "qdisc_hierarchy": ["htb", "netem"],
        "queue_limit_packets": 120, "queue_limit_bytes": None,
    },
    "b": {
        "equivalent": {
            "forward_mbps": 20, "reverse_mbps": 20, "hop_delay_ms": 5,
            "queue_policy": "fixed_packets", "qdisc_hierarchy": ["htb", "netem"],
            "queue_limit_packets": 120, "queue_limit_bytes": None,
        },
        "lower_capacity": {
            "forward_mbps": 10, "reverse_mbps": 10, "hop_delay_ms": 5,
            "queue_policy": "fixed_packets", "qdisc_hierarchy": ["htb", "netem"],
            "queue_limit_packets": 120, "queue_limit_bytes": None,
        },
        "higher_rtt": {
            "forward_mbps": 20, "reverse_mbps": 20, "hop_delay_ms": 15,
            "queue_policy": "fixed_packets", "qdisc_hierarchy": ["htb", "netem"],
            "queue_limit_packets": 120, "queue_limit_bytes": None,
        },
    },
}


def _docker(*args, timeout=120, check=True):
    proc = subprocess.run(
        ["docker", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError("docker {} failed: {}".format(" ".join(args), proc.stderr.strip() or proc.stdout.strip()))
    return proc


def _resolve_image_id(ref):
    proc = _docker("image", "inspect", "--format", "{{.Id}}", ref, timeout=30)
    img_id = proc.stdout.strip()
    if not img_id:
        raise RuntimeError("could not resolve image id for {!r}".format(ref))
    return img_id


def _default_containernet_ref(code_dir):
    lock_path = Path(code_dir) / "ops" / "images.lock.json"
    if lock_path.is_file():
        ref = read_json(lock_path).get("containernet")
        if ref:
            return ref
    return "containernet/containernet:latest"


def build_dev_single_config(
    stack="tcp_tls",
    workload="sparse",
    path_case="source",
    update_mode="static_a",
    interruption_ms=120,
    seed=2026112099,
    repetitions=1,
    campaign_id="dev-single",
    design_version="dev-v1",
    code_dir=None,
):
    """Build a minimal ``purpose: dev`` config without requiring static controls."""
    cid = "{}--{}--{}--{}".format(stack, workload, path_case, update_mode)
    cfg = {
        "config_version": 1,
        "campaign_id": campaign_id,
        "design_version": design_version,
        "purpose": "dev",
        "stacks": [stack],
        "workloads": [workload],
        "conditions": [{"path_case": path_case, "update_mode": update_mode}],
        "paths": deepcopy(_DEFAULT_PATHS),
        "intentional_interruption_ms": int(interruption_ms),
        "equivalent_static_b_reuse": None,
        "order_seed": int(seed),
        "repetitions": int(repetitions),
        "workload_seeds": [int(seed) + i for i in range(int(repetitions))],
        "costs": {cid: {"runtime_s": 50, "storage_bytes": 2500000}},
        "campaign_overhead": {"runtime_s": 0, "storage_bytes": 0},
        "max_infrastructure_retries": 0,
        "design_inputs": {"workload_spec": None, "analysis_spec": None, "environment_lock": None},
    }
    if path_case in DESIGN_V2_PATH_CASES:
        base = Path(code_dir) if code_dir else Path(__file__).resolve().parents[1]
        v2 = read_json(base / "trp/configs/design_v2.json")
        cfg.update(v2_paths=v2["v2_paths"], setup_allowance_ns=v2["setup_allowance_ns"])
        if workload == "pageload":
            cfg["pageload_s20_median_plt_ns"] = v2["pageload_s20_median_plt_ns"]
        if path_case in ("n0", "du", "dd", "s20", "s150"):
            cfg["costs"][cid]["storage_bytes"] += 7_010_000
    return cfg


def force_dev_purpose(config, purpose="dev"):
    """Stamp ``purpose`` (dev or preregistered_dev); v2 plans still bind their workload, analysis and image lock."""
    if purpose not in ("dev", "preregistered_dev"):
        raise ValueError("dev_runner only supports purpose 'dev' or 'preregistered_dev', got {!r}".format(purpose))
    cfg = deepcopy(config)
    cfg["purpose"] = purpose
    if cfg["campaign_id"] != DESIGN_V2_CAMPAIGN:
        cfg["design_inputs"] = {"workload_spec": None, "analysis_spec": None, "environment_lock": None}
    return cfg


def parse_preregistered_config_sha256(prereg_path):
    """Extract the declared 64-hex ``config_sha256`` from a pre-registration markdown file."""
    path = Path(prereg_path)
    if not path.is_file():
        raise PreregistrationError("pre-registration file not found: {}".format(path))
    text = path.read_text(encoding="utf-8")
    matches = [g for m in _PREREG_HASH_RE.findall(text) for g in (m if isinstance(m, tuple) else (m,)) if g]
    if not matches:
        raise PreregistrationError(
            "pre-registration file {} does not declare a 64-hex config_sha256".format(path)
        )
    unique = sorted({m.lower() for m in matches})
    if len(unique) > 1:
        raise PreregistrationError(
            "pre-registration file {} declares conflicting config_sha256 values: {}".format(path, ", ".join(unique))
        )
    return unique[0]


def _default_cmd_runner(cmd, timeout=30):
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=timeout,
    )


def verify_preregistered_preflight(
    code_dir,
    config_path,
    prereg_path,
    *,
    dirty_flag=False,
    commit,
    source_tree,
    resolve_image_id=_resolve_image_id,
):
    """Verify the laptop's synced tree, the guest image IDs, and the config hash."""
    code_dir = Path(code_dir).resolve()
    config_path = Path(config_path).resolve()
    prereg_path = Path(prereg_path).resolve()

    if dirty_flag:
        raise PreregistrationError("refusing preregistered_dev campaign: code tree is marked dirty")
    if not re.fullmatch(r"[0-9a-f]{40}", commit or "") or commit == "0" * 40:
        raise PreregistrationError("missing or invalid --commit; launch via ops/vm/dev_run.sh")
    verify_tree(code_dir, source_tree)

    v2_lock_path = code_dir / "ops" / "images.v2.lock.json"
    if not v2_lock_path.is_file():
        raise PreregistrationError(
            "refusing preregistered_dev campaign: missing image lock file {}".format(v2_lock_path)
        )
    v2_lock = read_json(v2_lock_path)
    adapters = v2_lock.get("adapters") or {}
    if not adapters:
        raise PreregistrationError(
            "refusing preregistered_dev campaign: {} has no adapters entries".format(v2_lock_path)
        )
    verified_images = {}
    for stack, entry in sorted(adapters.items()):
        tag = entry.get("tag")
        expected_id = entry.get("id")
        if not tag or not expected_id:
            raise PreregistrationError(
                "refusing preregistered_dev campaign: malformed lock entry for {}".format(stack)
            )
        try:
            actual_id = resolve_image_id(tag)
        except Exception as error:
            raise PreregistrationError(
                "refusing preregistered_dev campaign: locked image {} ({}) missing from guest: {}".format(
                    tag, stack, error
                )
            ) from error
        if actual_id != expected_id:
            raise PreregistrationError(
                "refusing preregistered_dev campaign: locked image {} ({}) ID mismatch: expected {}, got {}".format(
                    tag, stack, expected_id, actual_id
                )
            )
        verified_images[stack] = {"tag": tag, "id": actual_id, "commit": entry.get("commit")}

    if not config_path.is_file():
        raise PreregistrationError("refusing preregistered_dev campaign: config file not found: {}".format(config_path))
    actual_config_sha = file_sha256(str(config_path))
    expected_config_sha = parse_preregistered_config_sha256(prereg_path)
    if actual_config_sha != expected_config_sha:
        raise PreregistrationError(
            "refusing preregistered_dev campaign: config sha256 mismatch for {}: file has {}, "
            "pre-registration {} expects {}".format(config_path, actual_config_sha, prereg_path, expected_config_sha)
        )

    return dict(
        commit=commit,
        source_tree=source_tree,
        config_sha256=actual_config_sha,
        preregistration_sha256=file_sha256(str(prereg_path)),
        verified_v2_images=verified_images,
    )


def _read_sysctl(key):
    path = Path("/proc/sys") / key.replace(".", "/")
    try:
        return " ".join(path.read_text(encoding="utf-8").split())
    except OSError:
        return None


def collect_guest_vm_fingerprint(containernet_ref, cmd_runner=_default_cmd_runner):
    """Collect lightweight guest VM fingerprint (kernel, Docker/OVS, vCPU pinning, sysctls)."""
    docker_version = None
    try:
        proc = cmd_runner(["docker", "version", "--format", "client={{.Client.Version}} server={{.Server.Version}}"])
        if proc.returncode == 0 and (proc.stdout or "").strip():
            docker_version = proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass

    try:
        proc = cmd_runner([
            "docker", "run", "--rm", "--pull=never", "--network=none",
            "--entrypoint", "ovs-vswitchd", containernet_ref, "--version",
        ])
        if proc.returncode:
            reason = (proc.stderr or "").strip() or "exit {}".format(proc.returncode)
            ovs_version = "unavailable: Containernet ovs-vswitchd --version: " + reason
        else:
            lines = (proc.stdout or "").strip().splitlines()
            ovs_version = lines[0] if lines else "unavailable: Containernet ovs-vswitchd returned no version"
    except (OSError, subprocess.SubprocessError) as error:
        ovs_version = "unavailable: Containernet ovs-vswitchd --version: {}".format(error)

    affinity = None
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = sorted(os.sched_getaffinity(0))
        except OSError:
            pass

    return dict(
        kernel=platform.release(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        cpu_count=os.cpu_count(),
        vcpu_pinning=dict(
            env_trp_vm_vcpu_pin=os.environ.get("TRP_VM_VCPU_PIN"),
            process_cpu_affinity=affinity,
        ),
        docker_version=docker_version,
        ovs_version=ovs_version,
        tcp_congestion_control=dict(
            guest_default=_read_sysctl("net.ipv4.tcp_congestion_control"),
            endpoint_netns="cubic",
            enforcement="topology.py: sets and verifies ENDPOINT_SYSCTLS in every endpoint network namespace",
        ),
        sysctls={k: _read_sysctl(k) for k in _FINGERPRINT_SYSCTLS},
    )


def _rel_if_under(path, root):
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError:
        return str(Path(path).resolve())


def build_campaign_manifest(
    *,
    code_dir,
    config_path,
    prereg_path,
    verified,
    host_label=None,
    start_time_utc=None,
    vm_fingerprint=None,
):
    """Build the O46 ``campaign_manifest.json`` document for a pre-registered dev campaign."""
    code_dir = Path(code_dir).resolve()
    lock_files = {}
    ops_dir = code_dir / "ops"
    if ops_dir.is_dir():
        for lp in sorted(ops_dir.glob("images*.lock.json")):
            if lp.is_file():
                lock_files[_rel_if_under(lp, code_dir)] = file_sha256(str(lp))

    qual_path = code_dir / "docs" / "results" / "laptop_qualification.json"
    platform_qualification = read_json(qual_path) if qual_path.is_file() else None

    return dict(
        manifest_version=1,
        purpose="preregistered_dev",
        commit=verified["commit"],
        source_tree=verified["source_tree"],
        config_path=_rel_if_under(config_path, code_dir),
        config_sha256=verified["config_sha256"],
        lock_files=lock_files,
        verified_v2_images=verified["verified_v2_images"],
        preregistration_path=_rel_if_under(prereg_path, code_dir),
        preregistration_sha256=verified["preregistration_sha256"],
        vm_fingerprint=(vm_fingerprint if vm_fingerprint is not None
                        else collect_guest_vm_fingerprint(_default_containernet_ref(code_dir))),
        host_label=host_label or os.environ.get("TRP_HOST_LABEL") or socket.gethostname(),
        start_time_utc=start_time_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        platform_qualification=platform_qualification,
    )


def campaign_manifest_staging_path(results_root):
    """Sibling of the results root that holds the manifest before the ledger binds the root.

    The ledger refuses a nonempty unbound campaign directory, so the manifest is written
    beside the root at launch and copied into it once ``campaign.json`` exists.
    """
    results_root = Path(results_root)
    return results_root.parent / (results_root.name + ".campaign_manifest.json")


def write_campaign_manifest(results_root, manifest):
    """Write the manifest at campaign start (beside the root); on resume, verify provenance matches."""
    results_root = Path(results_root)
    results_root.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = campaign_manifest_staging_path(results_root)
    existing_path = manifest_path if manifest_path.exists() else results_root / "campaign_manifest.json"
    if existing_path.exists():
        existing = read_json(existing_path)
        for key in ("purpose", "commit", "source_tree", "config_sha256", "preregistration_sha256", "lock_files"):
            if existing.get(key) != manifest.get(key):
                raise PreregistrationError(
                    "refusing to resume preregistered_dev campaign: existing campaign_manifest.json "
                    "differs on {!r}".format(key)
                )
        if not manifest_path.exists():
            publish_json(manifest_path, existing)
        return manifest_path
    publish_json(manifest_path, manifest)
    return manifest_path


def place_campaign_manifest(results_root, manifest_path):
    """Copy the staged manifest into a ledger-bound results root; return the in-root path or None."""
    results_root = Path(results_root)
    if not (results_root / "campaign.json").is_file():
        return None
    target = results_root / "campaign_manifest.json"
    if not target.exists():
        publish_json(target, read_json(manifest_path))
    return target


class DirectRootLauncher:
    """Unfrozen root launcher for the disposable guest VM (implements PilotBackend's launcher duck type)."""

    def __init__(self, code_dir, containernet_ref=None, wall_limit_s=300):
        self.code_dir = Path(code_dir).resolve()
        self.containernet_ref = containernet_ref or _default_containernet_ref(self.code_dir)
        self.wall_limit_s = int(wall_limit_s)

    def inventory(self):
        return []

    def remove(self, resource):
        return None

    def recover(self):
        return None

    def _preload_modules(self):
        subprocess.run(["modprobe", "-a", *_MODULES], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _cleanup_attempt(self, controller_name, cn_id):
        # Stop controller and any mn.* containers left behind in this disposable guest.
        _docker("rm", "-f", controller_name, timeout=30, check=False)
        ps = _docker("ps", "-a", "--format", "{{.Names}}", timeout=30, check=False)
        for name in (ps.stdout or "").splitlines():
            name = name.strip()
            if name.startswith("mn.") or name.startswith("trp-cn-") or name.startswith("trp-recovery-"):
                _docker("rm", "-f", name, timeout=30, check=False)
        if Path("/sys/class/net/ovs-system").exists():
            _docker(
                "run", "--rm", "--privileged", "--network=host",
                "--mount", "type=bind,src={},dst=/trp-code,readonly".format(self.code_dir),
                "--entrypoint", "/usr/bin/python3",
                cn_id, "-I", "-B", "-u", "/trp-code/ops/recover_datapath.py",
                timeout=30, check=False,
            )

    def launch(self, attempt_id, attempt_dir, ownership):
        if os.geteuid() != 0:
            raise LaunchError("container_start", "DirectRootLauncher must run as root inside the guest VM")
        attempt_dir = Path(attempt_dir).resolve()
        request_path = attempt_dir / "pilot_request.json"
        request = read_json(request_path)
        self._preload_modules()
        try:
            cn_id = _resolve_image_id(self.containernet_ref)
            ep_tag = request["endpoint_image"]
            ep_id = _resolve_image_id(ep_tag)
        except RuntimeError as error:
            raise LaunchError("container_start", str(error)) from error

        # Stage a clean per-attempt result directory for the container mount.
        stage_dir = attempt_dir / ".dev-stage"
        if stage_dir.exists():
            shutil.rmtree(str(stage_dir), ignore_errors=True)
        stage_dir.mkdir(mode=0o755, parents=True)
        shutil.copy2(str(request_path), str(stage_dir / "pilot_request.json"))

        controller_name = "trp-cn-dev-{}".format(attempt_id)
        token = uuid.uuid4().hex
        env_map = {
            "TRP_RUN_ID": attempt_id,
            "TRP_TOKEN": token,
            "TRP_CODE_DIR": str(self.code_dir),
            "TRP_RESULTS_DIR": str(stage_dir),
            "TRP_HOLD_READY": "0",
            "TRP_ENDPOINT_IMAGES": json.dumps({ep_tag: ep_id}),
        }
        cmd = [
            "docker", "run", "--rm", "--name", controller_name,
            "--pull=never", "--privileged", "--network=host", "--pid=host",
            "--ulimit", "nofile=524288:524288",
            "--label", "trp.managed=1",
            "--label", "trp.run_id=" + attempt_id,
            "--label", "trp.token=" + token,
            "--mount", "type=bind,src={},dst=/trp-code,readonly".format(self.code_dir),
            "--mount", "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock,readonly",
            "--mount", "type=bind,src={},dst=/work/results/{}".format(stage_dir, attempt_id),
            "--entrypoint", "/usr/bin/python3",
        ]
        for key, value in env_map.items():
            cmd += ["--env", "{}={}".format(key, value)]
        cmd += [
            cn_id, "-I", "-B", "-u", "/trp-code/ops/inside_pilot.py",
            "--attempt-request=/work/results/{}/pilot_request.json".format(attempt_id),
        ]

        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=self.wall_limit_s,
            )
            (attempt_dir / "dev_controller.log").write_text(
                "rc={}\n--- stdout ---\n{}\n--- stderr ---\n{}\n".format(
                    proc.returncode, proc.stdout or "", proc.stderr or ""
                ),
                encoding="utf-8",
            )
            _copy_result_outputs(stage_dir, attempt_dir)
        except subprocess.TimeoutExpired as error:
            raise LaunchError("container_start", "dev attempt timed out after {} s".format(self.wall_limit_s)) from error
        finally:
            self._cleanup_attempt(controller_name, cn_id)
            shutil.rmtree(str(stage_dir), ignore_errors=True)

        return {
            "images": [
                {"role": "containernet", "reference": self.containernet_ref, "content_id": cn_id, "digest": None},
                {"role": "endpoint", "reference": ep_tag, "content_id": ep_id, "digest": None},
            ],
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run a fast dev-mode attempt or small campaign inside the experiment VM.")
    parser.add_argument("--config", help="Campaign config JSON (forced to purpose=dev)")
    parser.add_argument("--results-root", required=True, help="Output directory under guest dev root")
    parser.add_argument("--code-dir", default=str(Path(__file__).resolve().parents[1]),
                        help="Working tree directory mounted into Containernet")
    parser.add_argument("--stack", default="tcp_tls", choices=("tcp_tls", "quiche", "mvfst"))
    parser.add_argument("--workload", default="sparse", choices=WORKLOADS)
    parser.add_argument("--path-case", default="source", choices=PATH_CASES + DESIGN_V2_PATH_CASES)
    parser.add_argument("--update-mode", default="static_a",
                        choices=("static_a", "static_b", "update_no_interruption", "update_with_interruption"))
    parser.add_argument("--interruption-ms", type=int, default=120)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--max-runs", type=int, default=None)
    parser.add_argument("--resume", action="store_true",
                        help="Continue an interrupted campaign under the same --results-root (same run name)")
    parser.add_argument("--diagnosis", default=None,
                        help="Recorded note that lets a resume continue after 'diagnosis_required' or "
                             "'retry_budget_exhausted' (two same-class failures in a row, or a run out of retries)")
    parser.add_argument("--stall-threshold-ms", type=float, default=DEFAULT_STALL_THRESHOLD_MS)
    parser.add_argument("--no-stall-detector", action="store_true")
    parser.add_argument("--commit", default="0" * 40, help="Host git commit SHA recorded in dev summary")
    parser.add_argument("--dirty", action="store_true", help="Mark dev source state as dirty")
    parser.add_argument("--source-tree", help="Git tree ID from the laptop preflight (preregistered only)")
    parser.add_argument("--preregistered", metavar="PREREG_MD",
                        help="Pre-registration markdown file; enforces O46 provenance checks and purpose=preregistered_dev")
    parser.add_argument("--host-label", default=None, help="Host label recorded in campaign_manifest.json")
    args = parser.parse_args(argv)

    results_root = Path(args.results_root).resolve()
    manifest_path = None

    if args.preregistered:
        if not args.config:
            parser.error("--preregistered requires --config (for a campaign run, not a single ad-hoc attempt)")
        try:
            verified = verify_preregistered_preflight(
                args.code_dir,
                args.config,
                args.preregistered,
                dirty_flag=bool(args.dirty),
                commit=args.commit,
                source_tree=args.source_tree,
            )
            config = force_dev_purpose(load_config(args.config), purpose="preregistered_dev")
            if "v2_paths" in config and config["setup_allowance_ns"] != v2_setup_allowance_ns():
                parser.error("setup_allowance_ns must match trp/configs/design_v2.json")
            if "pageload_s20_median_plt_ns" in config and config["pageload_s20_median_plt_ns"] != v2_pageload_medians():
                parser.error("pageload S-20 medians must match trp/configs/design_v2.json")
            manifest = build_campaign_manifest(
                code_dir=args.code_dir,
                config_path=args.config,
                prereg_path=args.preregistered,
                verified=verified,
                host_label=args.host_label,
            )
            manifest_path = write_campaign_manifest(results_root, manifest)
        except PreregistrationError as error:
            print(str(error), file=sys.stderr)
            return 2
        source_state = {"commit": verified["commit"], "dirty": False, "diff_text": ""}
        allow_dirty = False
    else:
        if args.config:
            config = force_dev_purpose(load_config(args.config))
        else:
            config = build_dev_single_config(
                stack=args.stack,
                workload=args.workload,
                path_case=args.path_case,
                update_mode=args.update_mode,
                interruption_ms=args.interruption_ms,
                repetitions=args.repetitions,
                code_dir=args.code_dir,
            )
        if "v2_paths" in config and config["setup_allowance_ns"] != v2_setup_allowance_ns():
            parser.error("setup_allowance_ns must match trp/configs/design_v2.json")
        if "pageload_s20_median_plt_ns" in config and config["pageload_s20_median_plt_ns"] != v2_pageload_medians():
            parser.error("pageload S-20 medians must match trp/configs/design_v2.json")
        source_state = {"commit": args.commit, "dirty": bool(args.dirty), "diff_text": ""}
        allow_dirty = True

    stall_cfg = (
        {"enabled": False, "max_oversleep_ms": float(args.stall_threshold_ms)}
        if args.no_stall_detector
        else {"enabled": True, "max_oversleep_ms": float(args.stall_threshold_ms)}
    )
    launcher = DirectRootLauncher(args.code_dir)
    backend = PilotBackend(launcher=launcher, stall_detector=stall_cfg)
    runner = CampaignRunner(
        config=config,
        results_root=results_root,
        backend=backend,
        lock_path=results_root.parent / ".dev.lock",
        resume=args.resume,
        diagnosis=args.diagnosis,
        max_runs=args.max_runs,
        allow_dirty=allow_dirty,
        reserve_bytes=0,
        allowance_bytes=10 ** 12,
        source_state=source_state,
        freeze_log=results_root / ".no_freeze_log",
        config_base_dir=Path(args.config).resolve().parent if args.config else None,
    )
    try:
        result = runner.run()
    finally:
        if manifest_path is not None:
            placed = place_campaign_manifest(results_root, manifest_path)
            if placed is not None:
                manifest_path = placed
    setup = {}
    for path in sorted(results_root.glob("attempts/*/control.json")):
        record = read_json(path)
        if "setup" in record:
            setup[path.parent.name] = record["setup"]
    if setup:
        (results_root / "v2_setup.json").write_text(json.dumps(setup, indent=2, sort_keys=True) + "\n",
                                                    encoding="utf-8")
    out_summary = {
        "status": result.get("status"),
        "stop_reason": result.get("stop_reason"),
        "purpose": config["purpose"],
        "results_root": str(results_root),
        "completed_attempts": result.get("completed_attempts"),
        "v2_setup_records": len(setup),
    }
    if manifest_path is not None:
        out_summary["campaign_manifest"] = str(manifest_path)
    print(json.dumps(out_summary, indent=2, sort_keys=True))
    return 0 if result.get("status") in ("completed", "stopped_max_runs") else 1


if __name__ == "__main__":
    sys.exit(main())
