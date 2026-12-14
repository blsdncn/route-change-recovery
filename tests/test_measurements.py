"""Offline tests for the extraction, with small made-up recordings."""

import csv
from io import BytesIO, StringIO
import contextlib
import json
from pathlib import Path
import random
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

from analysis.measurements import __main__ as cli
from analysis.measurements import build, decode, downloads, events, fetch, manifest, originals, windows
from analysis.measurements.__main__ import same_files, same_rows
from analysis.measurements.decode import CLIENT, MS, NS, SERVER
from analysis.measurements.downloads import Attempt, Run, seconds

OLD, NEW = [CLIENT, 4000], [0x0a000101, 20000]
SWITCH = 2000 * MS


def pcap(rows, snap, start_s=0):
    """Ethernet capture. A row is (ns, source, destination, transport header and body, protocol)."""
    out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, snap, 1)
    for i, (t, (src, sport), (dst, dport), body, protocol) in enumerate(rows):
        ip = struct.pack("!BBHHHBBHII", 0x45, 0, 24 + len(body), i, 0x4000, 64, protocol, 0, src, dst)
        raw = (b"\0" * 12 + b"\x08\x00" + ip + struct.pack("!HH", sport, dport) + body)[:snap]
        out += struct.pack("<IIII", start_s + t // NS, t % NS // 1000, len(raw), 38 + len(body)) + raw
    return out


def tcp_body(seq, ack, flags, length=0):
    return struct.pack("!IIBBHHH", seq, ack, 5 << 4, flags, 100, 0, 0) + b"x" * length


def server_log(rows, lost=(), sizes=(), failures=None):
    log = dict(windows=rows, lost=list(lost), packet_sizes=list(sizes), end=10**12,
               clock=dict(origin_ns=0, basis="wall clock", uncertainty_ns=1000))
    return log if failures is None else dict(log, send_failures=failures)


def attempt_record(implementation="quic_go", change="port", finish=9000 * MS, controller="cubic"):
    record = dict(implementation=implementation, change=change, switch_ns=SWITCH, finish_ns=finish,
                  controller=controller, capture_uncertainty_ns=2000)
    if change != "none":
        record.update(old_address=OLD, new_address=NEW)
    return record


class Ranges(unittest.TestCase):
    def test_matches_a_plain_set(self):
        rng = random.Random(1)
        for _ in range(200):
            ranges, seen = decode.Ranges(), set()
            for _ in range(30):
                low = rng.randrange(60)
                high = low + rng.randrange(8)
                new = {x for a, b in ranges.add(low, high) for x in range(a, b)}
                self.assertEqual(new, set(range(low, high)) - seen)
                seen |= new
                self.assertEqual({x for a, b in ranges.spans for x in range(a, b)}, seen)
                self.assertTrue(all(b < c for (_, b), (c, _) in zip(ranges.spans, ranges.spans[1:])))


class Captures(unittest.TestCase):
    def packet(self, t, peer, number, server=False):
        body = b"\0\0\0\0" + b"%032d" % number
        return (t, server, tuple(peer), 60, 0, body, None)

    def test_switch_is_between_the_last_old_and_first_new_packet(self):
        sent = [self.packet(10 * MS * i, OLD, i) for i in range(6)]
        hold = {"l1-eth1": 5 * MS, "l1-eth2": 75 * MS}
        old = [self.packet(p[0] + 5 * MS, OLD, i) for i, p in enumerate(sent[:3])]
        new = [self.packet(p[0] + 75 * MS, NEW, i) for i, p in enumerate(sent) if i >= 3]
        captures = {"l1-eth3": (sent, 0, 10, 0), "l1-eth1": (old, 0, 10, 0), "l1-eth2": (new, 0, 10, 0)}
        self.assertEqual(decode.switch_bracket(captures, hold, tuple(OLD), tuple(NEW), 2, False),
                         [20 * MS - 10, 30 * MS + 10])
        early = [self.packet(sent[3][0] + 70 * MS, NEW, 3)]
        with self.assertRaisesRegex(ValueError, "configured delay"):
            decode.switch_bracket(dict(captures, **{"l1-eth2": (early, 0, 10, 0)}), hold, tuple(OLD), tuple(NEW), 2, False)
        with self.assertRaisesRegex(ValueError, "both sides"):
            decode.switch_bracket(dict(captures, **{"l1-eth2": ([], 0, 10, 0)}), hold, tuple(OLD), tuple(NEW), 2, False)

    def test_reads_only_whole_unfragmented_packets(self):
        rows = [(5 * MS, (CLIENT, 4000), (SERVER, 443), b"\0" * 40, 17), (7 * MS, (SERVER, 443), (CLIENT, 4000), b"\1" * 40, 17)]
        with TemporaryDirectory() as folder:
            path = Path(folder) / "x.pcap"
            path.write_bytes(pcap(rows, 1514))
            got = list(decode.read_packets(path, 0, MS, 17, 1514))
            self.assertEqual([(p[0], p[1], p[2], p[3]) for p in got],
                             [(4 * MS, False, (CLIENT, 4000), 64), (6 * MS, True, (CLIENT, 4000), 64)])
            with self.assertRaises(ValueError):
                list(decode.read_packets(path, 0, 0, 6, 1514))
            path.write_bytes(pcap(rows, 1514)[:-3])
            with self.assertRaises(ValueError):
                list(decode.read_packets(path, 0, 0, 17, 1514))


    def test_sorts_a_capture_stored_out_of_order(self):
        rows = [(t * MS, (CLIENT, 4000), (SERVER, 443), b"\0" * 40, 17) for t in (5, 9, 6, 9, 7)]
        with TemporaryDirectory() as folder:
            path, copy = Path(folder) / "x.pcap", Path(folder) / "sorted.pcap"
            path.write_bytes(pcap(rows, 1514))
            packets = list(decode.read_packets(path, 0, 0, 17, 1514))
            self.assertEqual(decode.check_server_clock(packets), 3 * MS)
            packets = decode.sort_capture(path, packets, copy)
            self.assertEqual([p[4] for p in packets], [0, 2, 4, 1, 3])  # equal times keep their order
            self.assertEqual(list(decode.read_packets(copy, 0, 0, 17, 1514)), packets)
        with self.assertRaisesRegex(ValueError, "out of order by 10.5 ms"):
            decode.check_server_clock([(20 * MS,), (19 * MS // 2,)])


class QuicLogs(unittest.TestCase):
    def test_reads_the_three_log_formats(self):
        rows = [{"time": 1.5, "name": "recovery:metrics_updated", "data": {"congestion_window": 10}},
                {"time": 2.5, "name": "recovery:packet_lost", "data": {}}]
        clock = {"reference_time": {"wall_clock_time": "2026-01-01T00:00:01Z"}}
        lines = "".join("\x1e" + json.dumps(r) + "\n" for r in [{"trace": {"common_fields": clock}}, *rows])
        expected = [(1500000, "metrics_updated", {"congestion_window": 10}), (2500000, "packet_lost", {})]
        (got, _, torn, meta), = decode.parse_qlog(lines)
        self.assertEqual((got, torn, meta), (expected, False, clock))
        (got, _, torn, _), = decode.parse_qlog(lines + '\x1e{"time": 3')
        self.assertEqual((got, torn), (expected, True))
        contained = {"file_schema": "urn:ietf:params:qlog:file:contained", "traces": [{"common_fields": clock, "events": rows}]}
        self.assertEqual(next(decode.parse_qlog(json.dumps(contained)))[0], expected)
        draft = {"traces": [{"common_fields": {"reference_time": "77"}, "configuration": {"time_units": "us"},
                             "event_fields": ["relative_time", "category", "event", "data"],
                             "events": [[1500, "recovery", "metrics_updated", {"cwnd": 3}]]}]}
        got, unit, _, meta = next(decode.parse_qlog(json.dumps(draft)))
        self.assertEqual((got, unit, meta["reference_time"]), ([(1500000, "metrics_updated", {"cwnd": 3})], 1000, "77"))

    def test_places_each_log_on_the_run_clock(self):
        wall = decode.parse_wall_ns("2026-01-01T00:00:01.000000250Z")
        self.assertEqual(wall % NS, 250)
        self.assertEqual(decode.parse_wall_ns("2026-01-01T02:00:01+02:00"), wall - 250)
        ref = {"reference_time": {"wall_clock_time": "2026-01-01T00:00:01.000000250Z"}}
        self.assertEqual(decode.log_clock(ref, 100, wall - 1100, 7)["origin_ns"], 1000)
        boot = {"reference_time": {"epoch": "1970-01-01T00:00:05Z"}}
        self.assertEqual(decode.log_clock(boot, 100, 0, 7)["origin_ns"], 5 * NS - 100)
        self.assertEqual(decode.log_clock({"reference_time": "5000000", "time_units": "us"}, 100, 0, 7)["origin_ns"], 5 * NS - 100)
        self.assertIn("reason", decode.log_clock({"reference_time": {"epoch": "unknown"}}, 100, 0, 7))
        self.assertIn("reason", decode.log_clock({}, 100, 0, 7))

    def test_keeps_losses_and_finds_picoquic_packet_sizes(self):
        def sent(n, size):
            return (n * MS, "packet_sent", {"header": {"packet_type": "1RTT", "packet_number": n}, "raw": {"length": size},
                                            "frames": [{"frame_type": "stream"}]})
        rows = [sent(n, 1424) for n in range(10)] + [sent(10, 1236)] + [sent(n, 1424) for n in range(11, 13)]
        rows += [sent(n, 1236) for n in range(13, 23)]
        rows += [(30 * MS, "packet_lost", {"header": {"packet_type": "1RTT", "packet_number": 4}}),
                 (30 * MS, "packet_lost", {"header": {"packet_type": "initial", "packet_number": 5}})]
        log = decode.reduce_server_log(rows, MS, "picoquic")
        self.assertEqual(log["packet_sizes"], [[13 * MS, 1424, 1236]])
        self.assertEqual(log["lost"], [[30 * MS, 4, 1424]])

    def test_finds_neqo_batches_the_socket_refused(self):
        line = (b"2026-01-01T00:00:01.5Z DEBUG neqo_udp: Failed to send datagram of size 2904 bytes, in 2 segments, each 1999 "
                b"bytes, from [::]:443 to [::ffff:10.0.1.1]:20000. PMTUD probe? Ignoring error: Message too long (os error 90)\n")
        wall = decode.parse_wall_ns("2026-01-01T00:00:01Z")
        self.assertEqual(decode.send_failures(b"noise\n" + line, wall, 0),
                         [dict(t=500 * MS, batch_bytes=2904, batch_packets=2, probe_bytes=1999, peer=NEW)])


class DecryptedPackets(unittest.TestCase):
    def field(self, name, show, children="", **more):
        extra = "".join(' %s="%s"' % item for item in more.items())
        return '<field name="%s" show="%s"%s>%s</field>' % (name, show, extra, children)

    def test_keeps_frames_of_packets_in_one_datagram_apart(self):
        f = self.field
        ack = f("quic.frame", "", f("quic.frame_type", "0x2") + f("quic.ack.largest_acknowledged", 9) + f("quic.ack.ack_range_count", 1)
                + f("quic.ack.first_ack_range", 2) + f("quic.ack.gap", 1) + f("quic.ack.ack_range", 0))
        stream = f("quic.frame", "", f("quic.frame_type", "0xc") + f("quic.stream.stream_id", 0) + f("quic.stream.offset", 50)
                   + '<field name="quic.stream_data" size="30"/>')
        check = f("quic.frame", "", f("quic.frame_type", "0x1a") + f("quic.path_challenge.data", "", value="00112233445566ff"))

        def layer(number, *frames):
            return '<proto name="quic">%s</proto>' % (f("quic.connection.number", 0) + f("quic.header_form", 0)
                                                      + f("quic.packet_number", number) + "".join(frames))
        xml = "<pdml><packet>%s%s%s</packet></pdml>" % (f("frame.number", 1), layer(3, ack, check), layer(4, stream))
        wire = (7, True, tuple(OLD), 200, 0, b"\0" * 36, (SERVER, 443, *OLD))
        base = dict(t=7, server=True, peer=OLD, size=200)
        self.assertEqual(decode.quic_packets(BytesIO(xml.encode()), [wire]), [
            dict(base, number=3, acks=[[7, 10], [4, 5]], challenge=["00112233445566ff"]), dict(base, number=4, body=[[50, 80]])])
        with self.assertRaisesRegex(ValueError, "decryptable"):
            decode.quic_packets(BytesIO(xml.encode()), [wire, wire])
        broken = xml.replace('<field name="quic.frame"', '<field name="quic.decryption_failed" show=""/><field name="quic.frame"', 1)
        with self.assertRaisesRegex(ValueError, "decryptable"):
            decode.quic_packets(BytesIO(broken.encode()), [wire])

    def test_recovers_only_wrapped_one_byte_client_packet_number(self):
        f = self.field
        ack = f("quic.frame", "", f("quic.frame_type", "0x2") + f("quic.ack.largest_acknowledged", 1) +
                f("quic.ack.ack_range_count", 0) + f("quic.ack.first_ack_range", 0))
        ok = '<proto name="quic">%s</proto>' % (f("quic.connection.number", 0) + f("quic.header_form", 0) +
                                                f("quic.packet_number_length", 0) + f("quic.packet_number", 1028) + ack)
        wrapped = '<proto name="quic">%s</proto>' % (f("quic.connection.number", 0) + f("quic.header_form", 0) +
                                                     f("quic.packet_number_length", 0) + f("quic.packet_number", 1278) +
                                                     f("quic.decryption_failed", 1))
        bad = '<proto name="quic">%s</proto>' % (f("quic.connection.number", 0) + f("quic.header_form", 0) +
                                                 f("quic.packet_number_length", 0) + f("quic.packet_number", 1029) +
                                                 f("quic.decryption_failed", 1))
        cwire = (7, False, tuple(OLD), 81, 0, b"\0" * 36, (*OLD, SERVER, 443))
        xml = "<pdml><packet>%s%s</packet><packet>%s%s</packet></pdml>" % (
            f("frame.number", 1), ok, f("frame.number", 2), wrapped)
        got = decode.quic_packets(BytesIO(xml.encode()), [cwire, cwire])
        self.assertEqual([p["number"] for p in got], [1028, 1022])
        xml_bad = "<pdml><packet>%s%s</packet><packet>%s%s</packet></pdml>" % (
            f("frame.number", 1), ok, f("frame.number", 2), bad)
        with self.assertRaisesRegex(ValueError, "decryptable"):
            decode.quic_packets(BytesIO(xml_bad.encode()), [cwire, cwire])


class Windows(unittest.TestCase):
    def test_keeps_changes_and_both_ends(self):
        log = server_log([[500 * MS, 100, None], [901 * MS, None, 20.0], [1501 * MS, 100, 20.0], [1505 * MS, 150, 21.0],
                          [1600 * MS, 150, 21.0], [2100 * MS, 90, None], [9500 * MS, 1, 1.0]])
        rows, _ = windows.trace(attempt_record(), log)
        self.assertEqual(rows, [[-1500.0, 100, None], [-1099.0, 100, 20.0], [-495.0, 150, 21.0], [100.0, 90, 21.0], [7000.0, 90, 21.0]])
        rows, _ = windows.trace(attempt_record(), log, 1000)
        self.assertEqual(rows, [[-1000.0, 100, 20.0], [-495.0, 150, 21.0], [100.0, 90, 21.0], [7000.0, 90, 21.0]])

    def test_says_why_there_is_no_window(self):
        log = dict(server_log([[1, 1, 1]]), clock=dict(reason="the log names no start time"))
        self.assertEqual(windows.trace(attempt_record(), log), (None, "the log names no start time"))
        self.assertEqual(windows.trace(attempt_record(), dict(server_log([[1, 1, 1]]), end=5))[0], None)

    def test_follows_tcp_to_its_new_connection(self):
        log = dict(connections=[[[1900 * MS, 80, 20.0], [2100 * MS, 80, 20.0], [2600 * MS, 1, 20.0]], [[2500 * MS, 14, 150.0]]])
        rows, _ = windows.trace(attempt_record("tcp_tls"), log)
        self.assertEqual([r[1] for r in rows], [80, 14, 14])


class SenderEvents(unittest.TestCase):
    def found(self, attempt, log, packets=None, confirmed=None, name=None):
        rows, _ = events.sender_events(attempt, log, packets, confirmed)
        return [r for r in rows if name in (None, r["event"])]

    def test_groups_losses_and_names_their_destination(self):
        packets = [dict(server=True, number=1, peer=OLD), dict(server=True, number=2, peer=NEW), dict(server=False, number=3, peer=NEW)]
        lost = [[2500 * MS, 1, 1200], [2504 * MS, 2, 1200], [2508 * MS, 3, 1999], [2600 * MS, 1, 1200]]
        log = server_log([[1000 * MS, 100000, 20.0], [2508 * MS, 70000, 20.0]], lost)
        one, two = self.found(attempt_record(), log, packets, name="packets_lost")
        self.assertEqual((one["packets"], one["until"], one["sent_to"]),
                         (3, 2508 * MS, {"never_left_the_server": 1, "new_address": 1, "old_address": 1}))
        self.assertEqual(two["packets"], 1)
        cut, = self.found(attempt_record(), log, packets, name="window_cut")
        self.assertEqual((cut["before_bytes"], cut["after_bytes"], cut["lost_packets"], cut["sent_to"]),
                         (100000, 70000, 2, {"never_left_the_server": 1, "new_address": 1}))

    def test_tells_a_reset_from_a_cut(self):
        rows = [[1000 * MS, 40960, 20.0], [1900 * MS, 66000, 20.0], [2250 * MS, 46200, 20.0], [2251 * MS, 38400, 20.0]]
        got = {e["event"]: e["after_bytes"] for e in self.found(attempt_record("quic_go"), server_log(rows))}
        self.assertEqual(got, {"window_cut": 46200, "window_reset": 38400})
        self.assertEqual(len(self.found(attempt_record("quic_go", "none"), server_log(rows), name="window_reset")), 0)
        kept = rows[:3] + [[2251 * MS, 40000, 20.0]]
        self.assertEqual(self.found(attempt_record("quic_go"), server_log(kept), name="window_reset"), [])
        neqo = [[1000 * MS, 13888, 20.0], [1900 * MS, 78000, 20.0], [2400 * MS, 13652, 150.0], [2500 * MS, 9000, 150.0]]
        reset, = self.found(attempt_record("neqo"), server_log(neqo), confirmed=2250 * MS, name="window_reset")
        self.assertEqual((reset["after_bytes"], reset["uncertainty"]), (13652, 150 * MS))

    def test_does_not_call_c4_movement_a_cut(self):
        log = server_log([[1000 * MS, 100000, 20.0], [2500 * MS, 50000, 20.0]])
        rows, problems = events.sender_events(attempt_record("picoquic", controller="c4"), log, None, None)
        self.assertEqual((rows, list(problems)), ([], ["window_cut"]))


class ServerCapture(unittest.TestCase):
    def test_reads_tcp_milestones_from_headers(self):
        def row(t, server, seq, ack, flags, length=0, blocks=()):
            return [t * MS, server, NEW, seq, ack, flags, length, list(blocks)]
        rows = [row(0, False, 99, 0, 0x02), row(1, True, 499, 100, 0x12), row(151, False, 100, 500, 0x10),
                row(152, False, 100, 500, 0x18, 300), row(153, True, 500, 400, 0x18, 900), row(303, False, 400, 1400, 0x18, 80),
                row(304, False, 480, 1400, 0x18, 60), row(305, True, 1400, 540, 0x18, 200), row(306, True, 1600, 540, 0x10, 1448),
                row(307, True, 3048, 540, 0x10, 1448), row(456, False, 540, 1600, 0x10, 0, [[3048, 4496]]), row(460, False, 540, 4496, 0x10)]
        done, server, client, trip = events.handshake(rows)
        self.assertEqual((done, server, client, trip), (151 * MS, 500, 100, 150 * MS))
        self.assertEqual(events.resume_milestones(rows, server, client, trip), dict(
            tls_ready=303 * MS, resume_request_received=304 * MS, first_data_to_new_address=306 * MS))
        with self.assertRaises(events.NotMeasured):
            events.resume_milestones(rows[:7], server, client, trip)
        self.assertEqual(events.tcp_acknowledged(rows, server), {300 * MS: 900, 450 * MS: 200 + 1448, 460 * MS: 1448})

    def test_reads_quic_path_events(self):
        def packet(t, server, peer, number, size=1200, **more):
            return dict(t=t * MS, server=server, peer=peer, size=size, number=number, **more)
        packets = [packet(1, True, OLD, 1, body=[[0, 100]]), packet(5, False, OLD, 1, acks=[[1, 2]]),
                   packet(6, True, OLD, 2, body=[[100, 200]]), packet(8, False, NEW, 2), packet(9, True, NEW, 3, challenge=["aa"]),
                   packet(12, False, NEW, 3, response=["bb"]), packet(13, False, NEW, 4, response=["aa"]),
                   packet(14, True, NEW, 4, body=[[100, 200]]), packet(30, False, NEW, 5, acks=[[3, 5], [1, 2]]),
                   packet(40, False, NEW, 6, acks=[[2, 3]])]
        times, bins, span = events.quic_capture_events(attempt_record(), packets)
        self.assertEqual({k: v // MS for k, v in times.items()}, dict(
            last_packet_from_old_address=5, last_data_to_old_address=6, first_packet_from_new_address=8, path_challenge_sent=9,
            path_confirmed=13, first_data_to_new_address=14))
        self.assertEqual((bins, span), ({0: 100, 30 * MS: 100}, (MS, 40 * MS)))  # the second copy adds nothing
        with self.assertRaises(events.NotMeasured):
            events.quic_acknowledged(packets[1:])


class Speed(unittest.TestCase):
    def test_server_speed_uses_the_download_before_the_switch(self):
        step, width = events.RATE_BIN, 100 * MS
        bins = {t: 10 for t in range(0, 1000 * MS, step)}
        bins.update({t: 8 for t in range(1000 * MS, 1500 * MS, step)})
        bins.update({t: 10 for t in range(1500 * MS, 2000 * MS, step)})
        t = events.server_recovery(bins, (0, 2000 * MS), 1000 * MS, (1000 * MS, 1005 * MS), 1010 * MS, width)
        self.assertEqual(t, 1550 * MS)  # five slow and five full bins make 90%
        with self.assertRaisesRegex(events.NotMeasured, "did not recover"):
            events.server_recovery(bins, (0, 1400 * MS), 1000 * MS, (1000 * MS, 1005 * MS), 1010 * MS, width)
        with self.assertRaisesRegex(events.NotMeasured, "was not measured"):
            events.server_recovery(bins, (0, 2000 * MS), 1000 * MS, (None, None), 1010 * MS, width)

    def test_client_speed_uses_the_download_that_never_switched(self):
        width = 100 * MS
        steady = [(t * MS, 10) for t in range(0, 4000, 10)]
        self.assertEqual(events.steady_rate(steady, width), 100)
        points = [(t * MS, 5) for t in range(0, 1000, 10)] + [(t * MS, 10) for t in range(1000, 3000, 10)]
        t = events.client_recovery(points, 0, 3000 * MS, width, 90)
        self.assertLess(abs(t - 980 * MS), 10 * MS)
        with self.assertRaises(events.NotMeasured):
            events.client_recovery(points, 0, 900 * MS, width, 90)


def write_tcp_attempt(folder, attempt_id="a" * 32, sha="good", stack="tcp_tls", run_id=None, tcp_cc="cubic"):
    """A complete raw attempt by TCP on a route that never switches. It needs no TShark."""
    inst = folder / "instruments"
    inst.mkdir(parents=True)
    (folder / "events").mkdir()
    origin, finish, horizon = 5 * NS, 3000 * MS, 4000 * MS

    def put(name, value):
        (folder / name).write_text(json.dumps(value))
    identity = dict(attempt_id=attempt_id)
    if run_id is not None:
        identity["run_id"] = run_id
    put("pilot_request.json", dict(
        stack=stack, path_case="s20" if stack == "tcp_tls" else "20", transition=dict(binding="none"),
        endpoint_image="sha256:abc" if stack == "tcp_tls" else "tcp", switch_offset_ns=SWITCH,
        identity=identity, workload_plan=dict(
            monotonic_origin_ns=origin, observation_end_offset_ns=horizon, progress_interval_ns=25 * MS,
            objects=dict(bulk=dict(bytes=1000, sha256="good")))))
    extensions = {} if tcp_cc is None else dict(tcp_sender_cc=tcp_cc)
    put("summary.json", dict(attempt_id=attempt_id, state="completed_valid", extensions=extensions))
    (inst / "h8-switch.pcap").write_bytes(pcap([(6 * NS, (CLIENT, 4000), (SERVER, 443), tcp_body(1, 0, 2), 6)], 96))
    put("instruments/packet_checks.json", dict(captures=dict(h8=dict(
        captured=1, kernel_drops=0, covered_until_offset_ns=horizon, snaplen_bytes=96))))
    stats = dict(exit_code=0, offloads=dict.fromkeys("abcde", "off"), ready_ns=origin - 1, start_clock=[0, 5, 10],
                 end_clock=[origin + horizon + 1] * 3)
    (inst / "h8-switch.log").write_text("0 packets dropped by kernel\n" + json.dumps(stats))
    leg = dict(local_addr="10.0.0.1:4000", first_byte_offset_ns=100 * MS, bytes_delivered=1000, tls_version="TLSv1.3")
    rows = [dict(kind="progress", event_offset_ns=t * MS, data=dict(cumulative_bytes=t // 3)) for t in range(300, 3001, 300)]
    rows.append(dict(kind="request", data=dict(status="ok", app_delivered_bytes=1000, end_offset_ns=finish),
                     extensions=dict(body_sha256=sha, legs=[leg])))
    (folder / "events/s0.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    line = "ESTAB 0 0 10.0.0.8:443 10.0.0.1:4000 cubic rtt:%s/1 rcvmss:9 mss:1448 cwnd:%d"
    samples = [dict(before_ns=origin + t * MS, after_ns=origin + t * MS + 2, sockets=line % (20 + i, w))
               for i, (t, w) in enumerate([(1500, 10), (1550, 20), (2500, 14)])]
    (inst / "h8-migration-sender.jsonl").write_text("".join(json.dumps(s) + "\n" for s in samples))


class Build(unittest.TestCase):
    def run_for(self, folder, **more):
        values = dict(run_id="r1-tcp-20-none", order=1, round=1, sender="tcp", controller="cubic", route="20", change="none",
                      attempts=[Attempt("b" * 32, False, folder / "missing", "x/b", "timing_stall", "too slow"),
                                Attempt("a" * 32, True, folder / "raw", "x/a")])
        return Run(**dict(values, **more))

    def test_a_new_run_folder_needs_only_names_and_attempt_folders(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            write_tcp_attempt(folder / "raw")
            before = {p: p.read_bytes() for p in (folder / "raw").rglob("*") if p.is_file()}
            out, quiet = folder / "out", lambda *_: None
            out.mkdir()
            first = build.build([self.run_for(folder)], out, 1, log=quiet)
            files = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
            stamp = (out / "decoded/r1-tcp-20-none/attempt.json").stat().st_mtime_ns
            second = build.build([self.run_for(folder)], out, 1, log=quiet)
            self.assertEqual(((first["decoded"], first["reused"]), (second["decoded"], second["reused"])), ((1, 0), (0, 1)))
            self.assertEqual({p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}, files)
            self.assertEqual((out / "decoded/r1-tcp-20-none/attempt.json").stat().st_mtime_ns, stamp)
            self.assertEqual({p: p.read_bytes() for p in (folder / "raw").rglob("*") if p.is_file()}, before)

            with open(out / "downloads.csv", newline="") as f:
                row, = csv.DictReader(f)
            self.assertEqual((row["switch_s"], row["finish_s"], row["build"], row["in_paper"]),
                             ("2.000000000", "3.000000000", "sha256:abc", "yes"))
            with open(out / "attempts.csv", newline="") as f:
                self.assertEqual([(r["attempt"], r["accepted"], r["failure"]) for r in csv.DictReader(f)],
                                 [("1", "no", "timing_stall"), ("2", "yes", "")])
            self.assertEqual((out / "windows/r1-tcp-20-none.csv").read_text().splitlines(), [
                "ms_since_switch,cwnd_bytes,srtt_ms", "-500.0,14480,20.0", "-450.0,28960,21.0", "500.0,20272,22.0", "1000.0,20272,22.0"])
            record = json.loads((out / "events/r1-tcp-20-none.json").read_text())
            self.assertEqual([(e["event"], e["ms_since_switch"]) for e in record["events"]], [("window_cut", 500.0), ("finish", 1000.0)])
            self.assertEqual(same_rows(out / "downloads.csv", out / "downloads.csv"), (1, 1, []))
            self.assertEqual(same_files(out / "events", out / "windows", "*.json")[2], ["r1-tcp-20-none.json"])

    def test_rejects_a_wrong_controller_or_file(self):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            write_tcp_attempt(folder / "raw")
            with self.assertRaisesRegex(ValueError, "controller"):
                build.build([self.run_for(folder, controller="bbr")], folder / "out", 1, log=lambda *_: None)
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            write_tcp_attempt(folder / "raw", sha="other")
            with self.assertRaisesRegex(ValueError, "no verified finish"):
                build.build([self.run_for(folder)], folder / "out", 1, log=lambda *_: None)

    def test_uses_the_same_sender_and_round_as_reference(self):
        runs = [self.run_for(Path("."), run_id=str(i), round=r, sender=s, route=route, change=change) for i, (r, s, route, change) in
                enumerate([(1, "tcp", "20-150", "port"), (1, "tcp", "150", "none"), (2, "tcp", "150", "none"), (1, "neqo", "150", "none")])]
        self.assertIs(build.reference_for(runs[0], runs), runs[1])
        self.assertIsNone(build.reference_for(runs[1], runs))
        self.assertIsNone(build.reference_for(runs[0], runs[2:]))

    def test_cli_extracts_a_new_run_folder(self):
        with TemporaryDirectory() as temporary:
            run_dir = Path(temporary) / "demo-20261214T000000Z"
            raw = run_dir / "raw"
            (raw / "r1-tcp-20-none/attempt-1").mkdir(parents=True)
            (raw / "r1-tcp-20-none/attempt-1/summary.json").write_text(json.dumps(dict(
                run_id="r1-tcp-20-none", attempt_id="0" * 32, attempt=1, state="invalid_infrastructure",
                infrastructure_failure_class="timing_stall", state_reason="max oversleep 8 ms")))
            write_tcp_attempt(raw / "r1-tcp-20-none/attempt-2", stack="tcp", run_id="r1-tcp-20-none", tcp_cc=None)
            (raw / "r1-tcp-150-none/attempt-1").mkdir(parents=True)
            (raw / "r1-tcp-150-none/attempt-1/summary.json").write_text(json.dumps(dict(
                run_id="r1-tcp-150-none", attempt_id="1" * 32, attempt=1, state="completed_with_outcomes",
                infrastructure_failure_class=None, state_reason=None)))
            plan = dict(study="demo", downloads=[
                dict(run_id="r1-tcp-20-none", order=1, round=1, sender="tcp", controller="cubic", route="20", change="none"),
                dict(run_id="r1-tcp-150-none", order=2, round=1, sender="tcp", controller="cubic", route="150", change="none"),
                dict(run_id="r1-neqo-150-none", order=3, round=1, sender="neqo", controller="cubic", route="150", change="none"),
            ])
            (run_dir / "plan.json").write_text(json.dumps(plan))
            (run_dir / "config.yaml").write_text("study: demo\n")

            argv = ["--study", "", "--input", str(run_dir), "--runs", temporary, "--jobs", "1"]
            with mock.patch("shutil.which", return_value="/usr/bin/tshark"):
                out1, out2 = StringIO(), StringIO()
                with contextlib.redirect_stdout(out1):
                    code1 = cli.main(argv)
                snap = {p.relative_to(run_dir / "measurements"): p.read_bytes()
                        for p in (run_dir / "measurements").rglob("*") if p.is_file()}
                stamp = (run_dir / "decoded/r1-tcp-20-none/attempt.json").stat().st_mtime_ns
                with contextlib.redirect_stdout(out2):
                    code2 = cli.main(argv)
            self.assertEqual((code1, code2), (0, 0))
            self.assertIn("0 new, 1 reused", out2.getvalue())
            self.assertEqual((run_dir / "decoded/r1-tcp-20-none/attempt.json").stat().st_mtime_ns, stamp)
            self.assertEqual({p.relative_to(run_dir / "measurements"): p.read_bytes()
                              for p in (run_dir / "measurements").rglob("*") if p.is_file()}, snap)
            with open(run_dir / "measurements/downloads.csv", newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["run_id"], rows[0]["in_paper"], rows[0]["build"]), ("r1-tcp-20-none", "no", "tcp"))
            with open(run_dir / "measurements/attempts.csv", newline="") as f:
                atts = [(r["run_id"], r["attempt"], r["accepted"], r["failure"], r["recording"]) for r in csv.DictReader(f)]
            self.assertEqual(atts, [
                ("r1-tcp-20-none", "1", "no", "timing_stall", "raw/r1-tcp-20-none/attempt-1"),
                ("r1-tcp-20-none", "2", "yes", "", "raw/r1-tcp-20-none/attempt-2"),
                ("r1-tcp-150-none", "1", "no", "did_not_finish", "raw/r1-tcp-150-none/attempt-1"),
            ])


class FetchAndManifest(unittest.TestCase):
    def test_rejects_unsafe_archive_paths_and_unpublished_entries(self):
        root = Path("/tmp/rcr-safe-check")
        self.assertEqual(fetch.safe_path(root, "a/b.txt"), root / "a/b.txt")
        for bad in ("../escape", "/etc/passwd", "a\\b", "a\0b"):
            with self.assertRaises(ValueError):
                fetch.safe_path(root, bad)
        with TemporaryDirectory() as temporary:
            rec = Path(temporary) / "recordings.json"
            rec.write_text(json.dumps({"demo": {"url": None, "bytes": None, "sha256": None}}))
            with self.assertRaisesRegex(ValueError, "not published yet"):
                fetch.entry_for("demo", rec)

    def test_a_web_page_is_not_saved_as_an_archive(self):
        page = mock.MagicMock()
        page.__enter__.return_value.headers.get_content_type.return_value = "text/html"
        with TemporaryDirectory() as temporary, mock.patch.object(fetch.urllib.request, "urlopen", return_value=page):
            partial = Path(temporary) / "demo.tar.zst.part"
            with self.assertRaisesRegex(ValueError, "web page instead"):
                fetch.download("https://example.org/demo", 10, partial)
            self.assertFalse(partial.exists())

    def test_manifest_covers_preliminary_and_published_files(self):
        with TemporaryDirectory() as temporary:
            data = Path(temporary)
            for _, (rel, _) in originals.STUDIES.items():
                (data / rel).mkdir(parents=True)
                (data / rel / "downloads.csv").write_text("run_id\nr1\n")
                (data / rel / "attempts.csv").write_text("run_id\nr1\n")
            (data / "preliminary/route-switching").mkdir(parents=True)
            (data / "preliminary/route-switching/runs.csv").write_text("id\n1\n2\n")
            doc = manifest.manifest(data)
            self.assertIn("preliminary/route-switching/runs.csv", doc["files"])
            prelim = [s for s in doc["studies"] if s["path"] == "preliminary/route-switching"]
            self.assertEqual(prelim, [{"study": "route-switching", "path": "preliminary/route-switching", "runs": 2}])


class Names(unittest.TestCase):
    def test_finds_studies_by_public_name_and_folder(self):
        self.assertEqual(originals.label_of("quicgo-reset"), "E1")
        self.assertEqual(originals.label_of("migration"), "main")
        with self.assertRaisesRegex(ValueError, "picoquic-c4"):
            originals.label_of("E1")
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            raw = folder / originals.STUDIES["E1"][1]
            (raw / "results/study").mkdir(parents=True)
            self.assertEqual((originals.label_from_folder(folder), originals.label_from_folder(raw)), ("E1", "E1"))
            for start in (folder, raw, raw / "results"):
                self.assertEqual(originals.find_results(start, "E1"), raw / "results")

    def test_writes_exact_seconds(self):
        self.assertEqual([seconds(n) for n in (7692516605, 0, 5)], ["7.692516605", "0.000000000", "0.000000005"])


if __name__ == "__main__":
    unittest.main()
