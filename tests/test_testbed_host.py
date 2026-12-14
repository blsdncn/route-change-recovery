"""The launcher on the host: when it refuses, what it starts, and that it always cleans up."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from experiments.runner import storage
from experiments.testbed import host, resources

ATTEMPT, TOKEN = "a" * 32, "b" * 32
IMAGES = {"containernet": "sha256:" + "c" * 64, "quic-go": "sha256:" + "d" * 64}


class Quiet:
    """A host with nothing on it, where every cleanup step works."""

    def __init__(self, test, **changes):
        fakes = dict(interface_inventory=lambda: {"lo": dict(ifname="lo", ifindex=1)}, container_inventory=lambda: {},
                     run=lambda *a, **k: "", docker=lambda *a, **k: "", ovs_processes=lambda: [],
                     owned_containers=lambda *a: {}, remove_containers=lambda *a: None, remove_veths=lambda *a: None)
        fakes.update(changes)
        for name, fake in fakes.items():
            patcher = patch.object(resources, name, fake)
            patcher.start()
            test.addCleanup(patcher.stop)


class HostTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.stop = host.StopRequest()

    def launch(self, script, **options):
        """Launch with a small local script in place of the testbed container."""
        folder = self.tmp / "attempt-1"
        folder.mkdir()
        (folder / "pilot_request.json").write_text("{}")
        with patch.object(host, "controller_command",
                          lambda attempt, token, stage, images: [sys.executable, "-c", script, str(stage)]):
            return folder, host.launch(folder, ATTEMPT, IMAGES, self.stop, **options)

    def test_refuses_when_our_names_exist(self):
        for changes in (dict(container_inventory=lambda: {"mn.h1": "x"}),
                        dict(interface_inventory=lambda: {"l1-eth1": dict(ifname="l1-eth1", ifindex=9)}),
                        dict(ovs_processes=lambda: ["ovs-vswitchd"])):
            Quiet(self, **changes)
            with self.assertRaisesRegex(host.HostError, "refusing to start"):
                host.check()

    def test_only_one_run_at_a_time(self):
        with host.HostLock(self.tmp / "lock"):
            with self.assertRaisesRegex(host.HostError, "another run"):
                with host.HostLock(self.tmp / "lock"):
                    pass
        with host.HostLock(self.tmp / "lock"):
            pass

    def test_container_command(self):
        command = host.controller_command(ATTEMPT, TOKEN, Path("/stage"), IMAGES)
        mounts = [command[i + 1] for i, word in enumerate(command) if word == "--mount"]
        self.assertEqual(mounts, [
            "type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock,readonly",
            f"type=bind,src=/stage,dst=/work/results/{ATTEMPT}",
            f"type=bind,src={host.CODE},dst=/trp-code/experiments,readonly"])
        self.assertTrue((host.CODE / "testbed" / "controller.py").is_file())
        for key, value in resources.labels(ATTEMPT, TOKEN).items():
            self.assertIn(f"{key}={value}", command)
        self.assertIn("--pull=never", command)
        self.assertIn(IMAGES["containernet"], command)
        self.assertIn("TRP_ENDPOINT_IMAGES=" + json.dumps({"quic-go": IMAGES["quic-go"]}), command)

    def test_a_finished_attempt_keeps_only_the_recordings(self):
        Quiet(self)
        folder, failure = self.launch(
            "import os,sys; os.chdir(sys.argv[1]); os.mkdir('instruments'); os.mkdir('www')\n"
            "open('control.json','w').write('{}'); open('key.pem','w').write('secret')\n"
            "open('instruments/h1-switch.pcap','w').write('x'); open('www/bulk.bin','w').write('x')\n"
            "os.symlink('/etc/passwd','instruments/link')")
        self.assertIsNone(failure)
        self.assertEqual(sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file()),
                         ["control.json", "instruments/h1-switch.pcap", "pilot_request.json", "testbed.log"])

    def test_exit_codes_time_limit_and_stop_request(self):
        Quiet(self)
        for number, (script, options, expected) in enumerate((
                ("raise SystemExit(1)", {}, None), ("raise SystemExit(125)", {}, "container_start"),
                ("import time; time.sleep(30)", dict(wall_limit_s=0), "container_start"),
                ("import time; time.sleep(30)", dict(stopped=True), "interrupted"))):
            with self.subTest(script=script, options=options):
                if options.pop("stopped", False):
                    self.stop.signum = signal.SIGINT
                folder, failure = self.launch(script, **options)
                self.assertEqual(failure and failure[0], expected)
                folder.rename(self.tmp / f"done-{number}")

    def test_cleanup_failure_wins_over_every_other_result(self):
        def refuse(*_):
            raise resources.UnsafeState("container is not ours")
        Quiet(self, remove_containers=refuse)
        _, failure = self.launch("raise SystemExit(125)")
        self.assertEqual(failure, ("unclean_teardown", "container is not ours"))

    def test_a_changed_host_is_unclean(self):
        states = iter([{}, {}, {"lo": dict(ifname="lo", ifindex=1)}, {"lo": dict(ifname="lo", ifindex=1)},
                       {"lo": dict(ifname="lo", ifindex=1)}])
        Quiet(self, interface_inventory=lambda: next(states))
        _, failure = self.launch("")
        self.assertEqual(failure[0], "unclean_teardown")
        self.assertIn("links", failure[1])

    def test_cleanup_order_and_a_container_that_does_not_stop(self):
        calls, running = [], [True, False]
        info = dict(Id="f" * 64, State=dict(Running=True))
        Quiet(self, owned_containers=lambda *a: {"x": info},
              container_info=lambda cid: dict(State=dict(Running=running.pop())),
              docker=lambda *args, **k: calls.append(args[0]) or "",
              remove_containers=lambda names, *a: calls.append(names[0]),
              remove_veths=lambda *a: calls.append("links"))
        host.clean_up(ATTEMPT, TOKEN, IMAGES["containernet"])
        self.assertEqual(calls, ["stop", resources.ENDPOINTS[0], "links", host.CONTROLLER + ATTEMPT])
        with self.assertRaisesRegex(host.HostError, "does not stop"):
            host.clean_up(ATTEMPT, TOKEN, IMAGES["containernet"])

    def test_a_failed_or_timed_out_helper_and_its_controller_are_removed(self):
        dp = resources.DATAPATH
        live = {dp: dict(ifname=dp, ifalias=resources.alias(TOKEN, dp), linkinfo=dict(info_kind="openvswitch"))}
        for error in (resources.UnsafeState("helper failed"), subprocess.TimeoutExpired("helper", 60)):
            removed = []
            Quiet(self, interface_inventory=lambda: live,
                  remove_containers=lambda names, *args: removed.extend(names))
            with patch.object(resources, "docker", side_effect=error), self.assertRaises(host.HostError) as caught:
                host.clean_up(ATTEMPT, TOKEN, IMAGES["containernet"])
            self.assertIn("helper", str(caught.exception))
            self.assertEqual(removed[-2:], [host.CLEANER + ATTEMPT, host.CONTROLLER + ATTEMPT])

    def test_endpoint_failure_does_not_skip_independent_cleanup(self):
        def remove(names, *args):
            if names == resources.ENDPOINTS:
                raise resources.UnsafeState("foreign endpoint")
            calls.extend(names)

        calls = []
        Quiet(self, remove_containers=remove, remove_veths=lambda *a: calls.append("links"))
        with patch.object(host, "_remove_datapath") as cleanup, self.assertRaisesRegex(host.HostError, "foreign"):
            host.clean_up(ATTEMPT, TOKEN, IMAGES["containernet"])
        cleanup.assert_called_once()
        self.assertEqual(calls, ["links", host.CONTROLLER + ATTEMPT])

    def test_the_datapath_is_removed_only_when_it_is_ours(self):
        def row(alias):
            return {resources.DATAPATH: dict(ifname=resources.DATAPATH, ifindex=5, ifalias=alias,
                                             linkinfo=dict(info_kind="openvswitch"))}
        calls = []
        Quiet(self, interface_inventory=lambda: row(resources.alias(TOKEN, resources.DATAPATH)),
              docker=lambda *args, **k: calls.append(args) or "")
        host._remove_datapath("rcr-cleanup-x", ATTEMPT, TOKEN, IMAGES["containernet"])
        self.assertIn("/trp-code/experiments/testbed/recover_datapath.py", calls[0])
        self.assertNotIn("docker.sock", " ".join(calls[0]))
        Quiet(self, interface_inventory=lambda: row("someone else"), docker=lambda *a, **k: self.fail("touched"))
        with self.assertRaises(resources.UnsafeState):
            host._remove_datapath("rcr-cleanup-x", ATTEMPT, TOKEN, IMAGES["containernet"])

    def test_ctrl_c_only_sets_a_flag(self):
        with patch("builtins.print"), self.stop:
            os.kill(os.getpid(), signal.SIGINT)
            os.kill(os.getpid(), signal.SIGTERM)
            self.assertEqual(self.stop.signum, signal.SIGINT)
        self.assertIsNot(signal.getsignal(signal.SIGINT), self.stop)

    def test_copying_and_key_removal_never_follow_links(self):
        outside, stage, target = (self.tmp / name for name in ("outside", "stage", "target"))
        for folder in (outside, stage, target, stage / "logs"):
            folder.mkdir()
        for name in ("ca.key", "file"):
            (outside / name).write_text("host file")
        (stage / "tls").symlink_to(outside)
        (stage / "key.pem").symlink_to(outside / "file")
        (stage / "events").symlink_to(outside)
        (stage / "control.json").symlink_to(outside / "file")
        os.link(outside / "file", stage / "logs" / "hard")
        (stage / "logs" / "kept").write_text("log")
        host.remove_keys(stage)
        host.copy_outputs(stage, target)
        self.assertEqual(sorted(p.name for p in outside.iterdir()), ["ca.key", "file"])
        self.assertEqual([str(p.relative_to(target)) for p in target.rglob("*")], ["logs", "logs/kept"])
        with self.assertRaises(FileExistsError):
            host.copy_outputs(stage, target)

    def test_hand_back_ignores_links(self):
        outside, folder = self.tmp / "outside", self.tmp / "run"
        outside.write_text("host file")
        folder.mkdir()
        (folder / "link").symlink_to(outside)
        os.link(outside, folder / "hard")
        (folder / "inside").write_text("recording")
        touched = []
        with patch.object(os, "fchown", side_effect=lambda fd, uid, gid: touched.append(os.fstat(fd).st_ino)):
            storage.hand_back(folder, 1000, 1000)
        self.assertCountEqual(touched, [folder.stat().st_ino, (folder / "inside").stat().st_ino])

    def test_a_changed_image_is_refused(self):
        from environment import verify

        checked = {name: dict(id=f"sha256:{i:064x}") for i, name in enumerate(verify.REQUIRED_IMAGES)}
        with patch.object(verify, "local_images", return_value=checked.copy()) as local, \
                patch.object(verify, "verify_all", return_value=checked) as full:
            self.assertEqual(host.image_ids()["quic-go"], checked["quic-go"]["id"])
            full.assert_called_once_with(output_path=None, docker=local.call_args.kwargs["docker"])
            local.return_value["quic-go-patched"] = checked["quic-go"]
            with self.assertRaisesRegex(host.HostError, "quic-go-patched"):
                host.image_ids()
            local.return_value = dict.fromkeys(checked, checked["quic-go"])
            with self.assertRaises(host.HostError):
                host.image_ids()


if __name__ == "__main__":
    unittest.main()
