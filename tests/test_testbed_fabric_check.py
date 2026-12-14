"""Reading captures back: when each edge switch changed, leftover old traffic, and client addresses."""

import json
from pathlib import Path
import struct
import tempfile
import unittest

from experiments.instrumentation import capture, fabric_check, taps

NS, MS = 10**9, 10**6
ORIGIN, EPOCH = 100 * NS, 1_700_000_000 * NS
EVENT, HORIZON = 7 * NS, 37 * NS
CLIENT, SERVER, OUTSIDE = "10.0.0.1", "10.0.0.8", "10.0.1.1"
PORT, NEW_PORT = 41234, 20000
OFFLOADS = dict.fromkeys(("tx-checksumming", "tcp-segmentation-offload", "generic-segmentation-offload",
                          "generic-receive-offload", "large-receive-offload"), "off")
INSTALL = dict(out_port=2, ack=dict(end_offset_ns=EVENT + 6 * MS))
RULES = "".join(" cookie=0x5, n_packets=%d, udp,%s\n" % row for row in (
    (12, "in_port=3,nw_src=10.0.0.1,tp_src=41234,actions=set_field:20000->udp_src,output:2"),
    (3, "in_port=1,nw_src=10.0.0.8,tp_src=443,nw_dst=10.0.0.1,tp_dst=41234,actions=drop"),
    (4, "in_port=2,nw_src=10.0.0.8,tp_src=443,nw_dst=10.0.0.1,tp_dst=41234,actions=drop")))
FLOWS = {phase: dict(l1=RULES) for phase in ("final", "binding_after_1s", "end")}
# One way delay of spine 1 and spine 2 in milliseconds, for the two routes used here.
HOLDS = {"20-36": (5, 9), "20-20": (5, 5)}


def udp(src, dst, sport, dport, mark):
    body = b"\x40" + bytes([mark]) * 40
    addresses = b"".join(bytes(int(x) for x in ip.split(".")) for ip in (src, dst))
    return (bytes(12) + b"\x08\x00" + struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(body), 0, 0, 64, 17, 0) + addresses
            + struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body)


def up(mark, src=CLIENT, port=PORT):
    return udp(src, SERVER, port, 443, mark)


def down(mark):
    return udp(SERVER, CLIENT, 443, PORT, mark)


def write_tap(inst, name, settings, frames=(), drops=0, bracket=200_000, origin=ORIGIN, event=EVENT, horizon=HORIZON):
    """Write the files one capture leaves behind. Returns its entry in packet_checks.json."""
    scope, snap, _ = settings
    begin = origin - MS if scope == "whole" else origin + event - 1200 * MS
    end = origin + (event + 2200 * MS if scope == "window" else horizon + 100 * MS)
    pcap = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, snap, 1)
    for offset, frame in frames:
        sec, ns = divmod(EPOCH + origin + offset, NS)
        pcap += struct.pack("<IIII", sec, ns // 1000, len(frame[:snap]), len(frame)) + frame[:snap]
    (inst / (name + "-switch.pcap")).write_bytes(pcap)
    stats = dict(start_clock=[begin, EPOCH + begin, begin + bracket], end_clock=[end, EPOCH + end, end + 200_000],
                 ready_ns=begin, offloads=OFFLOADS, exit_code=0)
    (inst / (name + "-switch.log")).write_text(
        "%d packets captured\n%d packets dropped by kernel\n%s\n" % (len(frames), drops, json.dumps(stats)))
    return dict(captured=len(frames), kernel_drops=drops, covered_until_offset_ns=end - origin, snaplen_bytes=snap,
                scheduled_offsets_ns=[begin - origin, end - origin])


class FabricCheckTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inst = Path(tmp.name)
        self.checks = {}

    def tap(self, name, frames, drops=0):
        self.checks[name] = write_tap(self.inst, name, self.taps[name], frames, drops)

    def load(self):
        (self.inst / "packet_checks.json").write_text(json.dumps(dict(captures=self.checks)))
        return fabric_check.load_taps(self.inst, ORIGIN, False, self.taps, EVENT, HORIZON)

    def fabric(self, route, frames, external=CLIENT, drops=()):
        self.taps = taps.capture_taps("quic-go", route, "ip-port" if external == OUTSIDE else "port")
        for name in self.taps:
            self.tap(name, frames.get(name, []), drops=int(name in drops))
        records, traces, offsets = self.load()
        a, b = HOLDS[route]
        holds = fabric_check.spine_holds(dict(a=dict(hop_delay_ms=a), b=dict(hop_delay_ms=b)))
        address = dict(client_port=PORT, external_ip=external, external_port=NEW_PORT)
        return records, fabric_check.fabric_evidence(traces, offsets, records, holds, FLOWS, INSTALL, address, False)

    def switch(self, spine2_up=12 * MS, **changes):
        """Both leaves change near EVENT. The holds are 5 ms on spine 1 and 9 ms on spine 2."""
        frames = {
            "l1-eth3": [(EVENT - 2 * MS, up(0x11)), (EVENT + 2 * MS, up(0x12))],
            "l1-eth1": [(EVENT + 3500_000, up(0x11))],
            "l1-eth2": [(EVENT + spine2_up, up(0x12, OUTSIDE, NEW_PORT))],
            "l4-eth4": [(EVENT - MS, down(0x13)), (EVENT + 3 * MS, down(0x14))],
            "l4-eth1": [(EVENT + 4500_000, down(0x13))],
            "l4-eth2": [(EVENT + 12500_000, down(0x14))]}
        frames.update({name.replace("_", "-"): rows for name, rows in changes.items()})
        return frames

    def skew(self, frames, drops=()):
        return self.fabric("20-36", frames, OUTSIDE, drops)[1]["skew"]

    def test_both_edge_switches_are_bounded(self):
        records, found = self.fabric("20-36", self.switch(), OUTSIDE)
        self.assertFalse([row for row in records.values() if "error" in row])
        self.assertEqual((found["skew"]["status"], found["skew"]["hold_reasons"]), ("measured", []))
        self.assertLess(found["skew"]["worst_absolute_ns"], 10 * MS)
        self.assertEqual([rule["packets"] for rule in found["rule_counters"]["end"]], [12, 3, 4])

    def test_a_slow_switch_is_reported_but_not_a_fault(self):
        skew = self.skew(self.switch(spine2_up=37 * MS))
        self.assertEqual((skew["status"], skew["hold"]), ("skew_exceeded", False))
        self.assertGreater(skew["worst_absolute_ns"], fabric_check.MAX_SKEW_NS)

    def test_a_packet_that_beats_the_link_delay_is_a_fault(self):
        skew = self.skew(self.switch(l4_eth2=[(EVENT + 4 * MS, down(0x14))]))
        self.assertTrue(skew["hold"])
        self.assertIn("netem hold", skew["hold_reasons"][0])

    def test_old_and_new_packets_that_interleave_are_a_fault(self):
        skew = self.skew(self.switch(l1_eth3=[(EVENT + 5 * MS, up(0x11)), (EVENT + 2 * MS, up(0x12))],
                                     l1_eth1=[(EVENT + 11 * MS, up(0x11))]))
        self.assertTrue(skew["hold"])
        self.assertIn("interleave", skew["hold_reasons"][0])

    def test_repeated_packets_are_no_witness(self):
        skew = self.skew(self.switch(l1_eth3=[(EVENT - 2 * MS, up(0x66)), (EVENT + 2 * MS, up(0x66))],
                                     l1_eth1=[(EVENT - MS, up(0x66))],
                                     l1_eth2=[(EVENT + 3 * MS, up(0x66, OUTSIDE, NEW_PORT))]))
        self.assertEqual((skew["l1"]["old_matches"], skew["l1"]["new_matches"]), (0, 0))
        self.assertEqual((skew["status"], skew["hold"]), ("skew_unavailable", False))

    def test_a_capture_that_dropped_packets_is_not_used(self):
        records, found = self.fabric("20-36", self.switch(), OUTSIDE, drops=("l4-eth2",))
        self.assertIn("error", records["l4-eth2"])
        self.assertEqual(found["skew"]["hold_reasons"], ["l4: leaf tap coverage unavailable"])

    def test_old_traffic_after_the_switch(self):
        # The rules were in place at EVENT + 6 ms. Each case lists (milliseconds, reached the client).
        for name, packets, expected in (
                ("never dropped", [(20, True)], ("bypass_witnessed", 1, 0)),
                ("cached rule before the first drop", [(7, True), (8, False), (30, False)], ("none_witnessed", 0, 1)),
                ("passes after the first drop", [(7, True), (8, False), (30, True)], ("bypass_witnessed", 1, 1)),
                ("drop too close to the end", [(7, True), (1500, False)], ("bypass_witnessed", 1, 0))):
            with self.subTest(name):
                rows = [(ms, left, down(0x50 + n)) for n, (ms, left) in enumerate(packets)]
                _, found = self.fabric("20-20", {
                    "l1-eth2": [(EVENT + ms * MS, frame) for ms, _, frame in rows],
                    "l1-eth3": [(EVENT + (ms + 15) * MS, frame) for ms, left, frame in rows if left]})
                bypass = found["retired_bypass"]
                self.assertEqual((bypass["status"], bypass["witnessed"], bypass["stale_cache_passes"]), expected)

    def test_the_client_must_keep_one_socket(self):
        self.taps = taps.capture_taps("neqo", "20-20", "port")
        change = dict(client_port=PORT, external_ip=CLIENT, external_port=NEW_PORT)
        server = [(110 * MS, up(0x21)), (EVENT + 60 * MS, up(0x22, port=NEW_PORT))]
        for extra, expected in (([], ("single", True)), ([(EVENT + 70 * MS, up(0x23, port=49999))], ("multiple", False))):
            for name in self.taps:
                self.tap(name, {"h1": [(100 * MS, up(0x21)), (EVENT + 50 * MS, up(0x22))] + extra,
                                "h8": server}.get(name, []))
            found = fabric_check.client_addresses(self.load()[1], change)
            self.assertEqual((found["status"], found["h8_reconciled"]), expected)
        del self.checks["h8"]
        self.assertEqual(fabric_check.client_addresses(self.load()[1], change)["status"], "unavailable")

    def test_a_wide_clock_bracket_is_named(self):
        self.taps = {"h1": ("window", 74, 38000)}
        self.checks["h1"] = write_tap(self.inst, "h1", self.taps["h1"], bracket=4_400_000)
        records, traces, _ = self.load()
        self.assertEqual(records["h1"]["error"], capture.CLOCK_BRACKET_ERROR)
        self.assertEqual(traces, {})


if __name__ == "__main__":
    unittest.main()
