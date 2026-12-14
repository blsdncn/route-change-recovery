"""One download driven through fakes, and the checks the driver makes on the way."""

import ast
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from tests.test_testbed_network import download, network  # noqa: F401  stubs Mininet first
from experiments.endpoints import launch
from experiments.instrumentation import evidence, queues
from experiments.runner import planning
from experiments.testbed import controller, resources
from experiments.testbed.common import AttemptFailure, mono_ns

ROOT = Path(__file__).resolve().parents[1]
TC = Path(__file__).with_name("fixtures") / "tc"
MS = 10**6
READY = dict(status="active", connection_ready_offset_ns=1, first_byte_offset_ns=2)


def event(offset, **data):
    return json.dumps(dict(kind="session", event_offset_ns=offset, data=data)) + "\n"


class FakeFabric(object):
    def __init__(self):
        self.calls, self.path, self.cookie, self.extra = [], None, "0x2", ""

    def start(self):
        self.calls.append("start")

    def stop(self):
        self.calls.append("stop")

    def set_active_path(self, path):
        self.path = path

    def snapshot_flow_stats(self):
        line = " cookie=%s, priority=200,dl_dst=00:00:00:00:00:08 actions=output:%d\n"
        line = line % (self.cookie, download.UPLINK_PORT[self.path])
        return dict(l1=line + self.extra, l4=line)

    def snapshot_queues(self):
        return {"l1-eth1": queues.parse_tc_qdisc_text("l1-eth1", (TC / "stacked.txt").read_text())}

    def switch_route(self, out_port, cookie, binding, client_port):
        self.calls.append((out_port, cookie, binding, client_port))
        self.path, self.cookie = "B", cookie
        self.extra = network.binding_flow_lines(binding, client_port, out_port)
        now = time.monotonic()
        stamps = {"mono_install_%s_%s" % (way, edge): now for way in ("data", "ack") for edge in ("start", "end")}
        return dict(stamps, mono_start=now, mono_end=now, out_port=out_port, cookie=cookie,
                    cutover_variant="paired_purge", mono_purge_start=now, mono_purge_end=now)


class FakeProcess(object):
    def __init__(self, seconds=None, code=0):
        self.due = None if seconds is None else time.monotonic() + seconds
        self.code, self.returncode = code, None

    def poll(self):
        if self.returncode is None and self.due is not None and time.monotonic() >= self.due:
            self.returncode = self.code
        return self.returncode

    def kill(self):
        self.returncode = -9

    def wait(self):
        return self.returncode


class FakeEndpoints(object):
    SS = "ESTAB 0 1 10.0.0.8:443 10.0.0.1:40000\n\t cubic rto:204 cwnd:10 rtt:21.5\n"
    NETSTAT = "TcpExt: TCPTimeouts TCPLossProbes\nTcpExt: 2 7\n"

    def __init__(self, out, congestion_control="cubic", client_code=0):
        self.out, self.congestion_control, self.client_code = out, congestion_control, client_code
        self.started = []

    def pid(self, host):
        return 4242

    def link_shared_dir(self, host):
        pass

    def run(self, host, script, timeout=10):
        if script == download.CLOCK_PROBE:
            return 0, "%r 1e-09\n" % time.monotonic(), ""
        if script == download.TCP_SENDER_CC_PROBE:
            return 0, self.congestion_control + "\n", ""
        if script.startswith(evidence.SS_TCP):
            return 0, self.SS + evidence.SPLIT + "\n" + self.NETSTAT, ""
        return 0, self.NETSTAT if script == evidence.NETSTAT else "", ""

    def popen(self, host, argv, cwd, env, log_path):
        self.started.append(host)
        Path(log_path).write_text("")
        if host == "h8":
            return FakeProcess()
        if "--events" in argv:
            (self.out / argv[argv.index("--events") + 1]).write_text(event(1, **READY))
        return FakeProcess(0.15, self.client_code)


class FakeReceiveCounter(object):
    """Receive counters that cover the whole download."""

    error = None

    def __init__(self, path, *_):
        self.path = path

    def start(self):
        with open(os.path.join(self.path, evidence.RX_SAMPLE_NAME), "x") as stream:
            for offset in range(-200 * MS, 2000 * MS, 25 * MS):
                stream.write(json.dumps(dict(offset_ns=offset, rx_bytes=10**7 + offset // 100)) + "\n")

    def finish(self):
        pass


class FakeCapture(object):
    def __init__(self, record, switch, taps, horizon, alias=None):
        self.taps = taps

    def start(self):
        pass

    def finish(self, install, pseudo_event):
        return dict(captures=dict.fromkeys(self.taps, {}))


def write_fixtures(out, objects):
    for name in ("www", "tls"):
        Path(out, name).mkdir()
    for name in ("tls/ca.key", "key.pem", "cert.pem"):
        Path(out, name).touch()


def request_for(study, sender, route, change):
    plan = planning.build_plan(study, sender=sender, rounds=1)
    item = next(d for d in plan.downloads if (d.sender, d.route, d.change) == (sender, route, change))
    return planning.build_request(plan, item, attempt_id="a")


class DownloadTests(unittest.TestCase):
    def drive(self, sender="tcp", route="20-150", change="none", ahead_ms=200, **kwargs):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out, fabric = Path(tmp.name), FakeFabric()
        request = request_for("migration", sender, route, change)
        request["drain_grace_ns"] = 100 * MS
        request["workload_plan"].update(monotonic_origin_ns=mono_ns() + ahead_ms * MS, observation_end_offset_ns=300 * MS)
        endpoints = FakeEndpoints(out, **kwargs)

        @contextlib.contextmanager
        def lifetime(fabric, stack):
            try:
                yield
            finally:
                fabric.stop()

        with contextlib.ExitStack() as patches:
            for target, name, value in (
                    (download, "write_fixtures", write_fixtures), (download, "sleep_until", lambda *a, **k: None),
                    (download, "prepare_binding", lambda *a: {}), (download, "record_offloads", lambda *a: None),
                    (download, "record_netparity", lambda *a: None), (download, "RxSampler", FakeReceiveCounter),
                    (download, "binding_client_port", lambda probe: 40000),
                    (download.subprocess, "Popen", lambda *a, **k: Mock(poll=lambda: 0)),
                    (evidence, "Capture", FakeCapture)):
                patches.enter_context(patch.object(target, name, value))
            code = download.run(fabric, request, str(out), "run", lifetime, endpoints=endpoints)
        self.assertEqual((fabric.calls[0], fabric.calls[-1]), ("start", "stop"))
        self.assertFalse((out / "key.pem").exists() or (out / "tls/ca.key").exists())
        self.assertTrue((out / "cert.pem").exists())
        return code, fabric.calls[1:-1], out, json.loads((out / "control.json").read_text())

    def test_tcp_with_an_address_change(self):
        code, switches, out, control = self.drive(change="ip-port")
        self.assertEqual((code, control["failure"]), (0, None))
        self.assertEqual(switches, [(2, "0x2", "ip-port", 40000)])
        self.assertEqual(control["binding_tuple"],
                         dict(client_port=40000, external_ip="10.0.1.1", external_port=20000))
        self.assertEqual((control["path_verified"], control["tcp_sender_cc"]), (True, "cubic"))
        self.assertEqual(control["session_readiness_offset_ns"], {"s0": 1})
        self.assertEqual(control["exit_codes"], {"server-h8": -9, "client-h1-s0": 0, "migration-sender-h8": -9})
        self.assertLess(control["setup"]["server_ready_offset_ns"], 0)
        self.assertEqual([(op["switch_id"], op["status"]) for op in control["operations"]], [("l4", "ok"), ("l1", "ok")])
        at_switch = json.loads((out / "instruments/at_switch.json").read_text())
        self.assertEqual(at_switch["h8"]["sockets"]["10.0.0.8:443 10.0.0.1:40000"]["cwnd"], 10.0)
        self.assertEqual(json.loads((out / "instruments/tcpext.json").read_text())["deltas"]["h1"]["TCPTimeouts"], 0)
        flows = json.loads((out / "forwarding/flows.json").read_text())
        self.assertEqual((flows["initial_path"], flows["final_path"]), ("A", "B"))
        for name in ("instruments/of_install.json", "instruments/packet_checks.json",
                     "instruments/stall_detector.json", "tc_samples.jsonl", "plans/s0.plan.json"):
            self.assertTrue((out / name).is_file(), name)

    def test_quic_on_the_route_that_keeps_its_delay(self):
        code, switches, _, control = self.drive("quic-go", "20-20", "port", client_code=124)
        self.assertEqual((code, control["failure"]), (0, None))
        self.assertEqual(switches, [(2, "0x4", "port", 40000)])
        self.assertTrue(control["interface_rx_complete"], control["interface_rx"])
        self.assertIn("receiving", control["readiness_basis"])
        self.assertEqual(control["exit_codes"]["client-h1-s0"], 124)

    def test_wrong_sender_stops_before_the_switch(self):
        code, switches, _, control = self.drive(congestion_control="bbr")
        self.assertEqual((code, switches), (1, []))
        self.assertIn("must use cubic, found 'bbr'", control["failure"]["reason"])

    def test_slow_setup_stops_before_the_client_starts(self):
        code, switches, _, control = self.drive(ahead_ms=-1)
        self.assertEqual((code, switches, control["failure"]["failure_class"]), (1, [], "readiness_timeout"))
        self.assertNotIn("client-h1-s0", control["exit_codes"])

    def test_unexpected_client_exit_fails(self):
        _, _, _, control = self.drive("quic-go", change="none", client_code=launch.WRONG_FILE)
        self.assertEqual(control["failure"]["failure_class"], "endpoint_failure")
        self.assertIn("125", control["failure"]["reason"])

    def test_teardown_failure_takes_priority_over_a_failed_start(self):
        fabric = Mock()
        fabric.start.side_effect = RuntimeError("start failed")
        fabric.stop.side_effect = resources.UnsafeState("stop failed")
        with tempfile.TemporaryDirectory() as tmp, patch("builtins.print"):
            request = request_for("migration", "tcp", "20-150", "none")
            self.assertEqual(download.run(fabric, request, tmp, "run", download._fabric_lifetime), 1)
            failure = json.loads(Path(tmp, "control.json").read_text())["failure"]
        self.assertEqual(failure, dict(failure_class="unclean_teardown", reason="stop failed"))

    def test_teardown_failure_is_named(self):
        @contextlib.contextmanager
        def lifetime(fabric, stack):
            yield
            raise resources.UnsafeState("leftover link")

        with tempfile.TemporaryDirectory() as tmp, patch.object(download, "execute"):
            self.assertEqual(download.run(Mock(), request_for("migration", "tcp", "20-150", "none"), tmp, "run",
                                          lifetime), 1)
            control = json.loads(Path(tmp, "control.json").read_text())
        self.assertEqual(control["failure"]["failure_class"], "unclean_teardown")

    def test_server_logs_are_packed_after_teardown_also_when_the_download_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            qlog = Path(tmp, "instruments/interop-server/qlog")
            qlog.mkdir(parents=True)
            (qlog / "link").symlink_to(Path(tmp, "outside"))

            @contextlib.contextmanager
            def lifetime(fabric, stack):
                yield
                (qlog / "trace.sqlog").write_bytes(b"final row\n")

            with patch.object(download, "execute", side_effect=AttemptFailure("endpoint_failure", "client failed")):
                code = download.run(Mock(), request_for("migration", "quic-go", "20-20", "none"), tmp, "run", lifetime)
            control = json.loads(Path(tmp, "control.json").read_text())
            self.assertEqual((code, control["failure"]["reason"]), (1, "client failed"))
            self.assertEqual(control["interop_logs"], {"server": "archived", "s0": "missing: no role log directory"})
            with tarfile.open(Path(tmp, "instruments/interop-server-logs.tgz")) as archive:
                self.assertEqual(archive.extractfile("interop-server/qlog/trace.sqlog").read(), b"final row\n")
                self.assertNotIn("interop-server/qlog/link", archive.getnames())


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_tcp_waits_for_a_complete_first_byte_line(self):
        path, torn, clock = self.tmp / "s0.jsonl", event(40, **READY), [0]
        path.write_text(torn[:-1])

        def sleep(seconds):
            clock[0] += int(seconds * 1e9)
            if clock[0] >= 50 * MS:
                path.write_text(torn)

        witness, ready = download.await_readiness({"s0": download.EventTail(str(path))}, 10**9,
                                                  now_ns=lambda: clock[0], sleep=sleep)
        self.assertGreaterEqual(witness, 50 * MS)
        self.assertEqual(ready, dict(s0=40))

    def test_tcp_that_ended_or_started_too_late_is_not_ready(self):
        for line, deadline, now, reason in ((event(9, status="error"), 10**9, 0, "ended before"),
                                            (event(9, **READY), 10, 10, "deadline"), ("", 0, 1, "missing")):
            path = self.tmp / "s0.jsonl"
            path.write_text(line)
            with self.assertRaisesRegex(AttemptFailure, reason) as caught:
                download.await_readiness({"s0": download.EventTail(str(path))}, deadline, now_ns=lambda: now,
                                         sleep=lambda s: None)
            self.assertEqual(caught.exception.failure_class, "readiness_timeout")

    def test_quic_must_be_running_and_receiving(self):
        def check(code, received):
            (self.tmp / evidence.RX_SAMPLE_NAME).write_text(
                "".join(json.dumps(dict(rx_bytes=value)) + "\n" for value in (0, received)))
            clock = iter(range(10**10, 10**11, 10**9))
            return download.quic_readiness({"client-h1-s0": Mock(poll=lambda: code)}, str(self.tmp), 0, 7 * 10**9,
                                           now_ns=lambda: next(clock), sleep=lambda s: None)
        self.assertEqual(check(None, 2000000)[1], {})
        for code, received in ((1, 2000000), (None, 10)):
            with self.assertRaises(AttemptFailure) as caught:
                check(code, received)
            self.assertEqual(caught.exception.failure_class, "readiness_timeout")

    def test_forwarding_and_clock_checks(self):
        dump = (" cookie=0x0, priority=100,dl_dst=00:00:00:00:00:01 actions=output:3\n"
                " cookie=0x2, priority=200,dl_dst=00:00:00:00:00:08 actions=output:2\n")
        self.assertTrue(download.verify_path(dict(l1=dump, l4=dump), "B", "0x2"))
        self.assertFalse(download.verify_path(dict(l1=dump, l4=dump), "B", "0x4"))
        self.assertFalse(download.verify_path(dict(l1=dump, l4=""), "B"))
        self.assertEqual(download.clock_spread_ns([(100, 150, 200, 1), (0, 300, 10, 5)]), 305)

    def test_listener_probe_sees_an_ipv6_wildcard_socket(self):
        (self.tmp / "udp6").write_text("0: 00000000000000000000000000000000:01BB 0000:0000 07\n")
        script = download.listener_probe("quic-go").replace("/proc/net", str(self.tmp))
        self.assertEqual(subprocess.run(["sh", "-c", script]).returncode, 0)


class ClientWindowTests(unittest.TestCase):
    """The QUIC client launcher, after the part that needs root inside the image."""

    def window(self, child, start=0.0, stop=5.0, body=b"x" * 1000):
        with tempfile.TemporaryDirectory() as tmp:
            target, report = Path(tmp, "bulk.bin"), Path(tmp, "report.json")
            now = float(Path("/proc/uptime").read_text().split()[0])
            code = subprocess.run(
                ["sh", "-c", launch.WINDOW[len(launch.PREP):], "sh", "%.2f" % (now + start), "%.2f" % (now + stop),
                 str(report), str(target), str(len(body)), hashlib.sha256(body).hexdigest(), "sh", "-c", child],
                env=dict(os.environ, TRP_LOGS=tmp, OUT=str(target)), timeout=30).returncode
            return code, json.loads(report.read_text())

    def test_a_verified_file_finishes(self):
        code, report = self.window("printf '%01000d' 0 | tr 0 x > \"$OUT\"")
        self.assertEqual((code, report["rc"], report["body_bytes"]), (launch.FINISHED, 0, 1000))

    def test_a_wrong_file_or_a_failed_client_does_not(self):
        self.assertEqual(self.window("echo short > \"$OUT\"")[0], launch.WRONG_FILE)
        self.assertEqual(self.window("printf '%01000d' 0 > \"$OUT\"")[0], launch.WRONG_FILE)
        for code in (3, 124, 137):
            got, report = self.window("exit %d" % code)
            self.assertNotIn(got, (launch.FINISHED, launch.OUT_OF_TIME))
            self.assertEqual(report["child_rc"], code)

    def test_a_client_still_running_at_the_end_is_out_of_time(self):
        for child, expected in (("sleep 20", 124), ("trap '' TERM; sleep 20", 137)):
            code, report = self.window(child, stop=0.3)
            self.assertEqual((code, report["child_rc"]), (launch.OUT_OF_TIME, expected))


class FakeLibc(object):
    """Applies capset to a /proc status file, as the kernel would."""

    def __init__(self, status, held=False):
        self.status, self.held, self.calls = status, held, []

    def prctl(self, *args):
        self.calls.append(("prctl",) + args)
        return 0

    def capget(self, header, data):
        for name in ("effective", "permitted", "inheritable"):
            setattr(data[0], name, 0xffffffff)
        return 0

    def capset(self, header, data):
        self.calls.append("capset")
        if not self.held:
            value = "%016x" % data[0].effective
            self.status.write_text("".join("%s:\t%s\n" % (name, value) for name in controller.CAP_FIELDS))
        return 0


class ControllerTests(unittest.TestCase):
    def test_module_loading_is_given_up_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            status = Path(tmp, "status")
            status.write_text("".join("%s:\t%016x\n" % (name, 0xffffffff) for name in controller.CAP_FIELDS))
            with self.assertRaisesRegex(resources.UnsafeState, "CAP_SYS_MODULE still present"):
                controller.drop_module_capability(FakeLibc(status, held=True), str(status))
            libc = FakeLibc(status)
            controller.drop_module_capability(libc, str(status))
            self.assertEqual(libc.calls, [("prctl", 24, 16, 0, 0, 0), "capset"])
            libc.prctl = lambda *args: -1
            with self.assertRaisesRegex(resources.UnsafeState, "PR_CAPBSET_DROP failed"):
                controller.drop_module_capability(libc, str(status))
        with patch.object(controller, "drop_module_capability", side_effect=KeyError("stop")), \
                patch.object(controller, "docker") as docker, patch.object(controller, "run") as run:
            with self.assertRaises(KeyError):
                controller.main()
        docker.assert_not_called()
        run.assert_not_called()

    def test_code_for_the_container_stays_python_3_6_and_standard_library(self):
        host_only = {"host.py", "fabric_check.py"}
        files = [p for folder in ("testbed", "instrumentation") for p in (ROOT / "experiments" / folder).glob("*.py")
                 if p.name not in host_only]
        self.assertGreater(len(files), 10)
        allowed = set(sys.stdlib_module_names) | {"mininet", "docker"}
        for path in files:
            with self.subTest(path.name):
                tree = ast.parse(path.read_text(), feature_version=(3, 6))
                for node in ast.walk(tree):
                    names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                             else [node.module] if isinstance(node, ast.ImportFrom) else [])
                    for name in names:
                        if name.startswith("experiments."):
                            self.assertNotIn(name.rsplit(".", 1)[1] + ".py", host_only)
                            self.assertIn(name.split(".")[1], ("testbed", "instrumentation"))
                        else:
                            self.assertIn(name.split(".")[0], allowed)


if __name__ == "__main__":
    unittest.main()
