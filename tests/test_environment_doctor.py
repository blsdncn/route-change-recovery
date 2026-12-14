"""Offline unit tests for environment/doctor.py, setup scripts, and public hygiene."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from environment import doctor, verify

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_DIR = REPO_ROOT / "environment"


def _ready_probe(
    *,
    system: str = "Linux",
    machine: str = "x86_64",
    release: str = "7.0.0-43-generic",
    py_ver: tuple[int, int, int] = (3, 12, 3),
    os_release: str = 'ID=ubuntu\nVERSION_ID="26.04"\nPRETTY_NAME="Ubuntu 26.04 LTS"\n',
    meminfo: str = "MemTotal:       8388608 kB\n",
    free_gib: float = 20.0,
    virt_vm: tuple[int, str, str] = (0, "kvm\n", ""),
    virt_ct: tuple[int, str, str] = (1, "none\n", ""),
    tools: set[str] | None = None,
    missing_mods: set[str] | None = None,
    has_modules_dir: bool = True,
    docker_sock: bool = True,
    docker_info: tuple[int, str, str] = (0, '["name=seccomp"]\n', ""),
    docker_min_api: tuple[int, str, str] = (0, "1.24\n", ""),
    daemon_json: str | None = '{"min-api-version": "1.24"}\n',
    env: dict[str, str] | None = None,
    existing_paths: set[Path] | None = None,
    docker_client: verify.DockerClient | None = None,
) -> doctor.SystemProbe:
    present_tools = (
        set(doctor.LEVEL3_TOOLS) | {"systemd-detect-virt"} if tools is None else set(tools)
    )
    absent_mods = set(missing_mods or ())
    extra_existing = set(existing_paths or ())

    def fake_read_text(path: Path) -> str | None:
        if path == Path("/etc/os-release"):
            return os_release
        if path == Path("/proc/meminfo"):
            return meminfo
        if path == Path("/etc/docker/daemon.json"):
            return daemon_json
        return None

    def fake_exists(path: Path) -> bool:
        if path == Path("/lib/modules") / release:
            return has_modules_dir
        if path in extra_existing:
            return True
        return False

    def fake_run(cmd, timeout=15):
        cmd_list = list(cmd)
        if cmd_list == ["systemd-detect-virt", "--vm"]:
            return virt_vm
        if cmd_list == ["systemd-detect-virt", "--container"]:
            return virt_ct
        if len(cmd_list) == 3 and cmd_list[:2] == ["modprobe", "-n"]:
            return (1, "", "not found") if cmd_list[2] in absent_mods else (0, "", "")
        if cmd_list[:3] == ["docker", "info", "--format"]:
            return docker_info
        if cmd_list[:3] == ["docker", "version", "--format"]:
            return docker_min_api
        return (1, "", f"unexpected command: {cmd_list}")

    return doctor.SystemProbe(
        system=lambda: system,
        machine=lambda: machine,
        release=lambda: release,
        python_version=lambda: py_ver,
        read_text=fake_read_text,
        exists=fake_exists,
        is_socket=lambda p: docker_sock and p == Path("/var/run/docker.sock"),
        which=lambda name: f"/usr/bin/{name}" if name in present_tools else None,
        disk_free_bytes=lambda _p: int(free_gib * (1024**3)),
        run=fake_run,
        env=env or {},
        docker_client_factory=lambda: docker_client or verify.DockerClient(),
    )


class _AllPresentDocker(verify.DockerClient):
    def __init__(self, ids: dict[str, str]) -> None:
        super().__init__(command=("fake-docker",))
        self.ids = ids

    def inspect_image(self, ref: str) -> dict:
        if ref in self.ids.values():
            return {"Id": ref}
        raise verify.VerificationError(f"No such image: {ref}")


class DoctorCheckTests(unittest.TestCase):
    def test_macos_arm_laptop_supports_level1_only(self) -> None:
        probe = _ready_probe(
            system="Darwin",
            machine="arm64",
            tools=set(),
            docker_sock=False,
        )
        report = doctor.run_doctor(probe=probe)
        self.assertTrue(report["levels"][1])
        self.assertFalse(report["levels"][2])
        self.assertFalse(report["levels"][3])
        self.assertFalse(report["ready_for_experiments"])
        text = doctor.format_report(report)
        self.assertIn("Level 1", text)
        self.assertIn("SUPPORTED", text)
        self.assertIn("How to fix:", text)

    def test_linux_arm_with_tshark_zstd_supports_levels_1_and_2(self) -> None:
        probe = _ready_probe(
            machine="aarch64",
            tools={"tshark", "zstd", "systemd-detect-virt"},
            docker_sock=False,
        )
        report = doctor.run_doctor(probe=probe)
        self.assertTrue(report["levels"][1])
        self.assertTrue(report["levels"][2])
        self.assertFalse(report["levels"][3])
        by_name = {c.name: c for c in report["checks"]}
        self.assertEqual(by_name["arch"].status, "fail")
        self.assertIn("x86_64", by_name["arch"].summary)

    def test_python_too_old_blocks_all_levels(self) -> None:
        probe = _ready_probe(py_ver=(3, 9, 18))
        report = doctor.run_doctor(probe=probe)
        self.assertFalse(report["levels"][1])
        self.assertFalse(report["levels"][2])
        self.assertFalse(report["levels"][3])

    def test_ubuntu_version_check_and_override(self) -> None:
        probe = _ready_probe(
            os_release='ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n'
        )
        fail_res = doctor.check_ubuntu(probe, allow_unverified_os=False)
        self.assertEqual(fail_res.status, "fail")
        self.assertIn("--allow-unverified-os", fail_res.fix)

        warn_res = doctor.check_ubuntu(probe, allow_unverified_os=True)
        self.assertEqual(warn_res.status, "warn")
        self.assertIn("unverified", warn_res.summary.lower())

    def test_vm_check_bare_metal_container_and_override(self) -> None:
        bare = _ready_probe(virt_vm=(1, "none\n", ""), virt_ct=(1, "none\n", ""))
        self.assertEqual(doctor.check_vm(bare, allow_bare_metal=False).status, "fail")
        self.assertEqual(doctor.check_vm(bare, allow_bare_metal=True).status, "warn")

        container = _ready_probe(virt_vm=(1, "none\n", ""), virt_ct=(0, "docker\n", ""))
        ct_res = doctor.check_vm(container, allow_bare_metal=True)
        self.assertEqual(ct_res.status, "fail")
        self.assertIn("container", ct_res.summary.lower())

    def test_memory_and_disk_thresholds(self) -> None:
        low_mem = _ready_probe(meminfo="MemTotal:       2097152 kB\n")
        self.assertEqual(doctor.check_memory(low_mem).status, "fail")

        ok_mem = _ready_probe(meminfo="MemTotal:       4000000 kB\n")
        self.assertEqual(doctor.check_memory(ok_mem).status, "pass")

        low_disk = _ready_probe(free_gib=8.0)
        self.assertEqual(doctor.check_disk(low_disk, min_gib=doctor.MIN_DISK_SETUP_GIB).status, "fail")
        self.assertEqual(doctor.check_disk(low_disk, min_gib=doctor.MIN_DISK_RUN_GIB).status, "pass")

    def test_kernel_modules_check(self) -> None:
        ok = doctor.check_kernel_modules(_ready_probe())
        self.assertEqual(ok.status, "pass")

        missing_ovs = doctor.check_kernel_modules(_ready_probe(missing_mods={"openvswitch", "sch_netem"}))
        self.assertEqual(missing_ovs.status, "fail")
        self.assertIn("openvswitch", missing_ovs.summary)
        self.assertIn("linux-modules-extra-", missing_ovs.fix)

        no_dir = doctor.check_kernel_modules(_ready_probe(has_modules_dir=False))
        self.assertEqual(no_dir.status, "fail")

    def test_docker_checks_cover_rootless_socket_permissions_and_min_api(self) -> None:
        res_ok, ok = doctor.check_docker(_ready_probe())
        self.assertEqual(res_ok.status, "pass")
        self.assertTrue(ok)

        res_rootless, _ = doctor.check_docker(_ready_probe(docker_info=(0, '["name=rootless"]\n', "")))
        self.assertEqual(res_rootless.status, "fail")
        self.assertIn("rootless", res_rootless.summary.lower())

        res_api, _ = doctor.check_docker(_ready_probe(docker_min_api=(0, "1.44\n", "")))
        self.assertEqual(res_api.status, "fail")
        self.assertIn("1.24", res_api.summary)

        res_perm, access = doctor.check_docker(
            _ready_probe(docker_info=(1, "", "permission denied while trying to connect"))
        )
        self.assertEqual(res_perm.status, "fail")
        self.assertFalse(access)

        res_host, _ = doctor.check_docker(_ready_probe(env={"DOCKER_HOST": "tcp://127.0.0.1:2375"}))
        self.assertEqual(res_host.status, "fail")

    def test_fully_prepared_vm_passes_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local_path = Path(tmp) / "images.local.json"
            ids = {name: f"sha256:{i:064x}" for i, name in enumerate(verify.REQUIRED_IMAGES, 1)}
            local_path.write_text(
                json.dumps({name: {"id": img_id} for name, img_id in ids.items()}, indent=2),
                encoding="utf-8",
            )
            probe = _ready_probe(
                free_gib=10.0,
                existing_paths={local_path},
                docker_client=_AllPresentDocker(ids),
            )
            report = doctor.run_doctor(probe=probe, local_path=local_path)
            self.assertTrue(report["levels"][1])
            self.assertTrue(report["levels"][2])
            self.assertTrue(report["levels"][3])
            self.assertTrue(report["ready_for_experiments"])
            self.assertEqual(report["fixes"], [])


class ScriptAndHygieneTests(unittest.TestCase):
    def test_cleanup_removes_read_only_go_modules(self):
        script = (ENV_DIR / "install.sh").read_text()
        cleanup = script[script.index("cleanup() {"):script.index("TOTAL_STEPS=")]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            module = work / "quic-go-build/gopath/pkg/mod/example"
            module.mkdir(parents=True)
            (module / "go.mod").write_text("module example")
            module.chmod(0o555)
            subprocess.run(["bash", "-euc", 'WORK_DIR="$1"\n' + cleanup, "test", str(work)], check=True)
            self.assertFalse(work.exists())

    def test_shell_scripts_pass_bash_syntax_check(self) -> None:
        scripts = [
            REPO_ROOT / "setup.sh",
            ENV_DIR / "install.sh",
            ENV_DIR / "study-host/start-vm.sh",
            ENV_DIR / "study-host/stop-vm.sh",
            ENV_DIR / "study-host/shield.sh",
        ]
        for script in scripts:
            proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"bash -n failed for {script}: {proc.stderr}")

    def test_setup_help_documents_system_changes_and_no_shielding(self) -> None:
        proc = subprocess.run([str(REPO_ROOT / "setup.sh"), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("System changes made by this script:", proc.stdout)
        self.assertIn("min-api-version", proc.stdout)
        self.assertIn("Does not configure CPU shielding", proc.stdout)
        self.assertIn("--allow-unverified-os", proc.stdout)
        self.assertIn("--allow-bare-metal", proc.stdout)


if __name__ == "__main__":
    unittest.main()
