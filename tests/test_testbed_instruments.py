"""Captures, capture clocks, queue counters, TCP counters and the two samplers."""

import json
from pathlib import Path
import struct
import tempfile
import time
import types
import unittest
from unittest.mock import Mock, patch

from experiments.instrumentation import capture, evidence, queues, stalls

NS, MS = 10**9, 10**6
TC = Path(__file__).with_name("fixtures") / "tc"
OFFLOADS = dict.fromkeys(("tx-checksumming", "tcp-segmentation-offload", "generic-segmentation-offload",
                          "generic-receive-offload", "large-receive-offload"), "off")
EMPTY_PCAP = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 74, 1)
TAPS = {"h1": ("window", 74, 38000), "h8": ("window", 74, 75000)}


class CaptureTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def finished(self, captured=(0, 0), start_clock=(3 * NS,) * 3):
        record = evidence.Evidence("quic-go", self.tmp, Mock(), 0, lambda: 6 * NS)
        with patch.object(capture.Capture, "start"):
            record.start_capture(5 * NS, TAPS, 35 * NS)
        record.capture.threads = []
        for host, count in zip(("h1", "h8"), captured):
            record.capture.procs[host] = Mock()
            stats = dict(ready_ns=3 * NS + 10 * MS, start_clock=list(start_clock), end_clock=[8 * NS] * 3,
                         offloads=OFFLOADS, exit_code=0, child_cpu_seconds=0.01)
            Path(record.path, host + "-switch.log").write_text(
                "%d packets captured\n0 packets dropped by kernel\n%s" % (count, json.dumps(stats)))
            Path(record.path, host + "-switch.pcap").write_bytes(EMPTY_PCAP)
        return record

    def test_complete_captures_are_written_once_with_their_schedule(self):
        record = self.finished()
        record.record_install({})
        record.stop(5 * NS)
        row = json.loads(Path(record.path, "packet_checks.json").read_text())
        self.assertEqual(row["status"], "coverage_only")
        self.assertEqual(row["captures"]["h1"]["scheduled_offsets_ns"], [2_700_000_000, 7_300_000_000])
        self.assertEqual(row["pseudo_event_offset_ns"], 5 * NS)

    def test_wide_clock_bracket_does_not_hide_a_length_mismatch(self):
        record = self.finished((1, 0), (3 * NS, 3 * NS + 1100000, 3 * NS + 2200000))
        rows = record.capture.finish({}, 5 * NS)["captures"]
        self.assertEqual(rows["h1"]["error"], "pcap length disagrees with capture statistics")
        self.assertEqual(rows["h8"]["error"], capture.CLOCK_BRACKET_ERROR)

    def test_coverage_drift_and_bracket_are_separate_errors(self):
        check, start, end = capture.capture_clock_failure, (100, 5_000, 200), (10_000, 14_900, 10_100)
        wide, shifted = (10_000, 14_900 + 1_098_000, 2_207_000), (10_000, 14_900 + 3_000_000, 10_100)
        window = (1, 8_000)
        self.assertIsNone(check(0, 9_000, window, start, end))
        self.assertEqual(check(0, 9_000, window, start, wide), capture.CLOCK_BRACKET_ERROR)
        self.assertEqual(check(0, 9_000, window, start, shifted), capture.CLOCK_SHIFT_ERROR)
        for args in ((0, 7_000, window, start, end), (2, 9_000, window, start, end), (None, 9_000, window, start, end),
                     (0, 7_000, window, start, wide)):
            self.assertEqual(check(*args), "capture does not cover its window")

    def test_endpoints_are_captured_in_their_namespace_and_leaves_on_the_host(self):
        endpoints = types.SimpleNamespace(pid=lambda host: {"h1": 3131, "h8": 4242}[host])
        record = types.SimpleNamespace(origin=0, mono_ns=lambda: 10**18, tcp=False, endpoints=endpoints, path=self.tmp)
        taps = {"h1": ("window", 74, 38000), "l1-eth2": ("tail", 74, 75000)}
        item = capture.Capture(record, 6 * NS, taps, 36 * NS, alias="10.0.1.1")
        with patch.object(capture.subprocess, "Popen") as popen:
            for tap in taps:
                item._launch(tap)
        client, leaf = (call[0][0] for call in popen.call_args_list)
        self.assertEqual(client[:6], ["nsenter", "-t", "3131", "-n", "python3", "-c"])
        self.assertEqual(client[client.index("tcpdump") - 5:client.index("tcpdump")],
                         ["nsenter", "-t", "3131", "-m", "-n"])
        self.assertEqual((leaf[:2], leaf[3], leaf[5:9]),
                         (["python3", "-c"], str(36 * NS), ["nsenter", "-t", "4242", "-m"]))
        self.assertEqual(leaf[leaf.index("-i") + 1], "l1-eth2")
        self.assertIn("host 10.0.1.1", leaf[-1])
        self.assertNotIn("host 10.0.1.1", client[-1])

    def test_packet_keys(self):
        path = Path(self.tmp, "x.pcap")

        def frame(proto, server, tail, length=None, ident=0):
            ip = bytearray(20)
            ip[0], ip[9] = 0x45, proto
            struct.pack_into("!HH", ip, 2, length or 20 + len(tail), ident)
            ip[12:20] = bytes((10, 0, 0, 8 if server else 1, 10, 0, 0, 1 if server else 8))
            return bytes(12) + b"\x08\x00" + bytes(ip) + tail

        def write(frames):
            path.write_bytes(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 96, 1) + b"".join(
                struct.pack("<IIII", 10, 1, len(raw), 1214) + raw for raw in frames))

        for proto, server, tail in ((6, False, struct.pack("!HHIIBBHHH", 40960, 443, 0, 1, 0x50, 0x10, 0, 2, 0)),
                                    (17, True, struct.pack("!HHHH", 443, 40960, 8, 2))):
            write([frame(proto, server, tail)])
            row, = capture.read_packets(path, 8 * NS, NS, proto)
            self.assertEqual(row[:4], (NS + 1000, 40960, server, not server))
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            list(capture.read_packets(path, 0, 0, 17))
        # Servers send IP ID 0. Equal lengths and checksums must still give different keys.
        udp = struct.pack("!HHHH", 443, 40960, 1180, 7)
        write([frame(17, True, udp + bytes(range(i, i + 32)), 1200) for i in (0, 1)])
        keys = {row[4] for row in capture.read_packets(path, 0, 0, 17)}
        self.assertEqual(len(keys), 2)


class QueueCounterTests(unittest.TestCase):
    def sample(self, name):
        return queues.parse_tc_qdisc_text("l1-eth1", (TC / (name + ".txt")).read_text())

    def test_nested_queues_are_not_added_up(self):
        for name, expected in (("stacked", (60 * 1024, 60, 11)), ("iproute2_htb_netem_ingress", (87 * 1024, 60, 4))):
            stats = self.sample(name)
            self.assertEqual((stats["status"], stats["summary_scope"]), ("ok", "egress_root_qdisc"))
            self.assertEqual((stats["backlog_bytes"], stats["backlog_pkts"], stats["dropped"]), expected)
        stats = self.sample("units_and_leaves")
        self.assertEqual([q["backlog_bytes"] for q in stats["qdiscs"]], [int(2.5 * 1024**2), 1536, 2 * 1024**3, 0])

    def test_missing_partial_and_malformed_are_not_zero(self):
        for name, status in (("empty", "missing"), ("malformed", "malformed"), ("partial", "partial")):
            stats = self.sample(name)
            self.assertEqual((stats["status"], stats["backlog_pkts"]), (status, None))
        text = (TC / "stacked.txt").read_text()
        self.assertEqual(queues.parse_tc_qdisc_text("x", text * 2)["status"], "malformed")
        with patch.object(queues, "_run", side_effect=OSError("tc failed")):
            stats = queues.parse_tc_qdisc_dev("l1-eth1")
        self.assertEqual((stats["status"], stats["issues"]), ("missing", ["tc command failed"]))


class TcpCounterTests(unittest.TestCase):
    def test_sockets_keep_both_ends_apart_and_tolerate_missing_fields(self):
        sockets, issues = evidence.parse_ss_at_switch(
            "ESTAB 0 1 10.0.0.1:40000 10.0.0.8:443\n"
            "\t cubic wscale:7,7 rto:204 backoff:0 retrans:0/1 cwnd:10 ssthresh:22 rtt:21.5/3\n"
            "ESTAB 0 1 10.0.0.1:40001 10.0.0.8:443\n\t cubic rto:200 rtt:22/1 cwnd:7\n"
            "ESTAB 0 1 10.0.0.1:40002 10.0.0.8:443\n\t cubic wscale:7,7 rto:200\n")
        first = sockets["10.0.0.1:40000 10.0.0.8:443"]
        self.assertEqual((first["cwnd"], first["ssthresh"], first["rtt_ms"], first["retrans"]), (10.0, 22.0, 21.5, 1.0))
        self.assertIsNone(sockets["10.0.0.1:40001 10.0.0.8:443"]["ssthresh"])
        self.assertEqual(issues, ["unparsed TCP info for 10.0.0.1:40002 10.0.0.8:443"])

    def test_counter_differences_refuse_a_reset(self):
        before, after = {"TCPTimeouts": 2, "TCPLossProbes": 7}, {"TCPTimeouts": 3, "TCPLossProbes": 9}
        deltas = evidence.tcpext_deltas(before, after)
        self.assertEqual((deltas["TCPTimeouts"], deltas["TCPLossProbes"], deltas["TCPSackRecovery"]), (1, 2, None))
        with self.assertRaisesRegex(ValueError, "regressed"):
            evidence.tcpext_deltas(after, before)
        with self.assertRaisesRegex(ValueError, "bad TcpExt"):
            evidence.parse_tcpext_snapshot(["TcpExt: a b", "TcpExt: 1"])

    def test_install_record_has_both_leaves_and_the_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = evidence.Evidence("quic-go", tmp, None, NS, None)
            record.record_install(dict(
                cookie="0x4", out_port=2, mono_install_data_start=2, mono_install_data_end=2.003,
                mono_install_ack_start=2.0001, mono_install_ack_end=2.004, mono_paired_bundle_confirmed=2.004,
                cutover_variant="paired_purge", mono_purge_start=2.0041, mono_purge_end=2.005))
            doc = json.loads(Path(record.path, "of_install.json").read_text())
        self.assertEqual(doc["datapath_purge"], dict(start_offset_ns=1_004_100_000, end_offset_ns=1_005_000_000))
        self.assertEqual(doc["paired_bundle_confirmed_offset_ns"], doc["ack"]["end_offset_ns"])


class SamplerTests(unittest.TestCase):
    def test_receive_samples_must_cover_the_download_without_gaps_or_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            def issues(rows, end):
                Path(tmp, evidence.RX_SAMPLE_NAME).write_text(
                    "".join(json.dumps(dict(offset_ns=o, rx_bytes=b)) + "\n" for o, b in rows) + '{"offset_ns": 9')
                return evidence.interface_rx_check(tmp, 500 * MS, end)["issues"]
            self.assertEqual(issues([(o, o // 1000) for o in range(-100 * MS, NS + 1, 100 * MS)], NS), [])
            self.assertEqual(len(issues([(600 * MS, 5), (900 * MS, 4), (NS, 6)], 1100 * MS)), 4)
        self.assertFalse(evidence.interface_rx_check("/nonexistent", 0, 1)["complete"])

    def test_stall_sampler_writes_its_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "stall_detector.json")
            sampler = stalls.StallSampler(str(path), origin_ns=time.monotonic_ns(), threshold_ms=50.0)
            sampler.start()
            time.sleep(0.03)
            sampler.halt()
            doc = json.loads(path.read_text())
        self.assertGreater(doc["samples"], 0)
        self.assertIsNotNone(doc["max_oversleep_ms"])
        self.assertLessEqual(len(doc["top_stalls"]), 10)


if __name__ == "__main__":
    unittest.main()
