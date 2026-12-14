"""Step 1: read one raw attempt and write small intermediate files.

`decode_attempt(attempt, target)` reads the packet captures, transport logs and control
files of one attempt. It writes to `target`:

    attempt.json       what ran, the switch, the verified finish, clocks and TCP connections
    server_log.json.gz congestion window, RTT, losses and packet sizes from the sender's log
    client.json.gz     when the client received each new part of the file
    packets.json.gz    packet headers at the server (decrypted for QUIC), when they are needed

Every time is in nanoseconds from the start of the run. Nothing here uses a study, sender
or route name from this repository. See originals.py for that.
"""

from bisect import bisect_left
import calendar
from collections import Counter, defaultdict
from decimal import Decimal
import gzip
from ipaddress import IPv4Address
from itertools import accumulate
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
from tempfile import NamedTemporaryFile
import xml.etree.ElementTree as ET

VERSION = 1
NS = 10**9
MS = 10**6
CLIENT, SERVER = 0x0a000001, 0x0a000008  # 10.0.0.1 and 10.0.0.8
TCP_SNAPLEN, QUIC_HEADER_SNAPLEN, FULL_SNAPLEN = 96, 74, 1514
LEAF_LIMIT, SERVER_LIMIT = 16000, 75000  # packets per capture
LEAF_PORTS = ("l1-eth1", "l1-eth2", "l1-eth3")  # both spines, then the client
LOG_MEMBER_LIMIT = 96 * 1024**2
# A capture can store packets out of order: the two directions are stamped at different kernel points,
# and a busy machine can pause one CPU between stamping a packet and storing it. The decoder adds the
# largest step to the uncertainty. load_capture checks the clock itself.
MAX_REORDER_NS = 10 * MS
SORT_NS = MS  # TShark cannot follow QUIC packet numbers across larger steps, so sort the capture first
# picoquic does not log packet size changes. This many full data packets in a row show one.
SIZE_RUN = 8
MIN_FULL_PACKET = 1200
CONTROLLER_LOGS = {"neqo": ("endpoint.log", rb"OPTIONS=\([^\n]*--cc (\w+)"),
                   "picoquic": ("endpoint.log", rb" -G (\w+)"),
                   "ngtcp2": ("log.txt", rb" cca (\w+) ")}
SEND_FAILURE = re.compile(rb"^(\S+Z) .*Failed to send datagram of size (\d+) bytes, in (\d+) segments, "
                          rb"each (\d+) bytes, from \S+ to \[(?:::ffff:)?([\d.]+)\]:(\d+)\..*Message too long", re.M)


def read_json(path):
    return json.loads(Path(path).read_text())


def read_lines(path):
    """JSON lines. A last line without a newline was cut off and is ignored."""
    with Path(path).open() as stream:
        return [json.loads(line) for line in stream if line.endswith("\n")]


def write_json(path, value):
    """Replace a file in one step. A name ending in .gz is compressed, with no time stamp inside."""
    path = Path(path)
    data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
    if path.suffix == ".gz":
        data = gzip.compress(data, 6, mtime=0)
    partial = path.with_name(path.name + ".partial")
    partial.write_bytes(data)
    os.replace(partial, path)


def read_decoded(folder, name):
    path = Path(folder) / name
    return json.loads(gzip.decompress(path.read_bytes())) if path.suffix == ".gz" else read_json(path)


# Packet captures


def read_packets(path, wall_minus_mono, origin, protocol, snaplen):
    """Yield (time, from server, peer, IP length, IP ID, transport bytes) from an Ethernet capture."""
    layouts = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
               b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
    with open(path, "rb") as stream:
        header = stream.read(24)
        if len(header) != 24 or header[:4] not in layouts:
            raise ValueError("not a classic pcap")
        order, tick = layouts[header[:4]]
        snap, link = struct.unpack(order + "II", header[16:])
        if link & 0xffff != 1 or snap > snaplen:
            raise ValueError("unexpected capture link type or packet size")
        while record := stream.read(16):
            sec, frac, captured, wire = struct.unpack(order + "IIII", record)
            if captured > snap or captured > wire:
                raise ValueError("invalid capture record length")
            raw = stream.read(captured)
            if len(raw) != captured or len(raw) < 42 or raw[12:15] != b"\x08\x00\x45":
                raise ValueError("incomplete or unexpected IPv4 header")
            length, ip_id, fragment = struct.unpack("!HHH", raw[16:22])
            if fragment & 0x3fff or raw[23] != protocol:
                raise ValueError("fragment or unexpected protocol")
            src, dst, sport, dport = struct.unpack("!IIHH", raw[26:38])
            if protocol == 6:
                if len(raw) < 54:
                    raise ValueError("incomplete TCP header")
                # Sequence, acknowledgment, flags and checksum. The window can change in flight.
                body = raw[38:48] + raw[50:52]
            else:
                body = raw[38:QUIC_HEADER_SNAPLEN]
            server = src == SERVER
            yield (sec * NS + frac * tick - wall_minus_mono - origin, server,
                   (dst, dport) if server else (src, sport), length, ip_id, body, (src, sport, dst, dport))


def load_capture(instruments, tap, origin, switch, horizon, tcp):
    """Return (packets, clock offset, clock uncertainty) or raise if any capture check fails."""
    row = read_json(instruments / "packet_checks.json")["captures"][tap]
    whole = tap not in LEAF_PORTS
    snap = TCP_SNAPLEN if tcp else FULL_SNAPLEN if whole else QUIC_HEADER_SNAPLEN
    scope = row.get("scope", "whole" if whole else "window")
    if scope not in ("whole", "tail", "window") or (whole and scope != "whole"):
        raise ValueError("unexpected capture scope")
    limit = SERVER_LIMIT if scope in ("whole", "tail") else LEAF_LIMIT
    if "limit_packets" in row and row["limit_packets"] != limit:
        raise ValueError("unexpected packet limit")
    if row.get("error") or row.get("kernel_drops") != 0 or not 0 <= row["captured"] < limit:
        raise ValueError(row.get("error") or "missing counters, drops, or packet limit reached")
    log = (instruments / (tap + "-switch.log")).read_text()
    stats = json.loads(log.splitlines()[-1])
    if stats["exit_code"] != 0 or len(stats["offloads"]) != 5 or set(stats["offloads"].values()) != {"off"}:
        raise ValueError("capture exit or offload check failed")
    dropped = re.search(r"(?m)^(\d+) packets? dropped by kernel", log)
    if not dropped or int(dropped[1]) != 0:
        raise ValueError("kernel drops missing or nonzero")
    a, wall, b = stats["start_clock"]
    c, wall2, d = stats["end_clock"]
    if not a <= b <= c <= d:
        raise ValueError("invalid clock readings")
    low, high = min(wall - b, wall2 - d), max(wall - a, wall2 - c)
    middle = (low + high) // 2
    error = max(middle - low, high - middle)
    begin = 0 if scope == "whole" else switch - NS
    end = switch + 2 * NS if scope == "window" else horizon
    if (error > 2 * MS or stats["ready_ns"] - origin > begin or row["covered_until_offset_ns"] < end or
            c - origin < end or row["snaplen_bytes"] != snap):
        raise ValueError("required clock or time coverage unavailable")
    pcap = instruments / (tap + "-switch.pcap")
    if pcap.stat().st_size > 24 + limit * (16 + snap):
        raise ValueError("capture exceeds its size limit")
    packets = list(read_packets(pcap, middle, origin, 6 if tcp else 17, snap))
    if len(packets) != row["captured"]:
        raise ValueError("packet count disagrees with the capture")
    return packets, middle, error


def check_server_clock(packets):
    """Return the largest backward timestamp step in file order, in nanoseconds."""
    times = [p[0] for p in packets]
    back = max((top - t for top, t in zip(accumulate(times, max), times)), default=0)
    if back > MAX_REORDER_NS:
        raise ValueError(f"the server capture is out of order by {back / MS:g} ms (limit {MAX_REORDER_NS / MS:g} ms)")
    return back


def sort_capture(pcap, packets, copy):
    """Write `copy`, the capture in time order, and return its packets in that order."""
    data, records, start = pcap.read_bytes(), [], 24
    order = "<" if data[0] in (0xd4, 0x4d) else ">"
    while start < len(data):
        end = start + 16 + struct.unpack_from(order + "I", data, start + 8)[0]
        records.append(data[start:end])
        start = end
    ranked = sorted(range(len(records)), key=lambda i: packets[i][0])
    copy.write_bytes(data[:24] + b"".join(records[i] for i in ranked))
    return [packets[i] for i in ranked]


def unique_matches(left, right, tcp):
    """Pair the same packet at two points. Skip packets that cannot be told apart."""
    def key(p):
        return (p[3], p[4], p[5][:10]) if tcp else (p[3], p[5][4:])

    seen, found = Counter(map(key, left)), defaultdict(list)
    for row in right:
        found[key(row[1])].append(row)
    for p in left:
        rows = found[key(p)]
        if seen[key(p)] == len(rows) == 1:
            yield (p, *rows[0])


def switch_bracket(captures, hold, old, new, new_spine, tcp):
    """Bound the moment the client's leaf switch started using the new rules.

    Match each client packet entering the leaf with its copy leaving toward a spine. The switch
    is after the last packet that left by the old route and before the first that left by the new one.
    """
    if any(tap not in captures for tap in LEAF_PORTS):
        raise ValueError("leaf capture unavailable")
    error = {tap: captures[tap][2] for tap in LEAF_PORTS}
    sent = [p for p in captures["l1-eth3"][0] if not p[1] and p[2] == old]
    wire = [(tap, p) for tap in LEAF_PORTS[:2] for p in captures[tap][0] if not p[1] and p[2] in (old, new)]
    before, after = [], []
    for p, tap, q in unique_matches(sent, wire, tcp):
        # The delay line on a spine port never releases a packet early.
        if q[0] - p[0] + error[tap] + error["l1-eth3"] - hold[tap] < 0:
            raise ValueError("packet left the leaf before its configured delay")
        if (tap, q[2]) == ("l1-eth1", old):
            before.append(p[0])
        elif (tap, q[2]) == ("l1-eth%d" % new_spine, new):
            after.append((p[0], q[0] + error[tap] - hold[tap]))
        else:
            raise ValueError("packet took an unexpected route or address")
    if not before or not after:
        raise ValueError("need matched packets on both sides of the switch")
    if max(before) >= min(after)[0]:
        raise ValueError("old and new routes overlap in arrival order")
    return [max(before) - error["l1-eth3"], min(after)[1]]


# QUIC logs


def parse_wall_ns(text):
    """RFC 3339 time to whole nanoseconds since 1970."""
    match = re.match(r"^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|z|[+-]\d\d:\d\d)$", text.strip())
    if not match:
        raise ValueError("unsupported time: %r" % text)
    seconds = calendar.timegm(tuple(map(int, match.groups()[:6])) + (0, 0, 0))
    zone = match[8]
    if zone not in "Zz":
        seconds -= (1 if zone[0] == "+" else -1) * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return seconds * NS + (int((match[7] + "000000000")[:9]) if match[7] else 0)


def log_clock(meta, origin, wall_minus_mono, uncertainty):
    """Place a QUIC log on the run's clock. Returns {origin_ns, basis, uncertainty_ns} or {reason}."""
    ref = meta.get("reference_time")
    if isinstance(ref, dict):
        if ref.get("wall_clock_time"):
            return dict(origin_ns=parse_wall_ns(ref["wall_clock_time"]) - wall_minus_mono - origin,
                        basis="wall clock", uncertainty_ns=uncertainty)
        try:
            epoch = parse_wall_ns(str(ref.get("epoch")))
        except ValueError:
            epoch = None
        if epoch is not None and 0 < epoch < 10**18:  # picoquic writes time since boot as a date in 1970
            return dict(origin_ns=epoch - origin, basis="monotonic clock", uncertainty_ns=1000)
        return dict(reason="the log names no start time")
    try:
        value = int(str(ref).strip())
    except ValueError:
        return dict(reason="the log names no start time")
    unit = {"us": 1000, "ms": MS}[meta["time_units"]]
    if not 0 < value * unit < 10**18:
        return dict(reason="unsupported start time in the log")
    return dict(origin_ns=value * unit - origin, basis="monotonic clock", uncertainty_ns=unit)


def parse_qlog(raw):
    """Yield (rows, time unit, cut off, clock fields) per connection. A row is (ns, event, data)."""
    if raw.lstrip(" \t\r\n").startswith("\x1e"):
        header, *records = [s for s in (s.strip() for s in raw.split("\x1e")) if s]
        common = (json.loads(header).get("trace") or {}).get("common_fields") or {}
        rows, torn = [], False
        for i, text in enumerate(records):
            try:
                row = json.loads(text)
            except ValueError:
                if i != len(records) - 1:
                    raise
                torn = True
                break
            rows.append((round(row["time"] * MS), row["name"].split(":")[-1], row["data"]))
        yield rows, MS, torn, dict(reference_time=common.get("reference_time"))
        return
    doc = json.loads(raw)
    for trace in doc["traces"]:
        common = trace.get("common_fields") or {}
        if "event_fields" in trace:
            if trace["event_fields"] != ["relative_time", "category", "event", "data"]:
                raise ValueError("unsupported qlog event fields")
            units = trace["configuration"]["time_units"]
            unit = {"us": 1000, "ms": MS}[units]
            yield ([(round(t * unit), event, data) for t, _, event, data in trace["events"]], unit, False,
                   dict(reference_time=common.get("reference_time"), time_units=units))
        elif doc.get("file_schema") == "urn:ietf:params:qlog:file:contained":
            yield ([(round(row["time"] * MS), row["name"].split(":")[-1], row["data"]) for row in trace["events"]],
                   MS, False, dict(reference_time=common.get("reference_time")))
        else:
            raise ValueError("unsupported qlog trace schema")


def read_logs(path, keep=()):
    """Return (the one QUIC log, TLS session keys, other wanted files) from a log archive."""
    traces, keys, files = [], None, {}
    with tarfile.open(path) as archive:
        for member in archive:
            name = member.name.rsplit("/", 1)[-1]
            if not member.isreg():
                continue
            if name == "keys.log" and 0 < member.size <= 1024**2:
                keys = archive.extractfile(member).read()
            elif name in keep:
                files[name] = archive.extractfile(member).read()
            elif name.endswith((".qlog", ".sqlog")):
                if member.size > LOG_MEMBER_LIMIT:
                    raise ValueError("QUIC log exceeds the read limit")
                traces += parse_qlog(archive.extractfile(member).read().decode())
    if len(traces) != 1:
        raise ValueError("need exactly one readable QUIC log, found %d" % len(traces))
    return traces[0], keys, files


def packet_number(data):
    return int((data.get("header") or {}).get("packet_number", data.get("packet_number", -1)))


def packet_size(data):
    return (data.get("header") or {}).get("packet_size") or (data.get("raw") or {}).get("length")


def is_data_packet(data):
    """True for 1-RTT packets, which carry the file. Handshake packets number separately."""
    kind = (data.get("header") or {}).get("packet_type", data.get("packet_type"))
    return str(kind).lower() == "1rtt"


def reduce_server_log(rows, unit, implementation):
    """Keep windows, RTT, losses and packet sizes from a sender's log, in the log's own time."""
    windows, lost, sizes, sent, current, streak = [], [], [], {}, None, (None, 0, None)
    for t, name, data in rows:
        if name in ("metrics_updated", "recovery_metrics_updated"):
            window = data.get("congestion_window", data.get("cwnd"))
            rtt = data.get("smoothed_rtt")
            if window is not None or rtt is not None:
                windows.append([t, window, None if rtt is None else round(rtt * unit / MS, 3)])
        elif name == "packet_sent" and is_data_packet(data):
            size = packet_size(data)
            sent[packet_number(data)] = size
            if implementation == "picoquic" and size and size >= MIN_FULL_PACKET and any(
                    f.get("frame_type") == "stream" for f in data.get("frames", ())):
                streak = (size, streak[1] + 1, streak[2]) if size == streak[0] else (size, 1, t)
                if streak[1] == SIZE_RUN and size != current:
                    if current is not None:
                        sizes.append([streak[2], current, size])
                    current = size
        elif name == "packet_lost" and is_data_packet(data):
            number = packet_number(data)
            lost.append([t, number, sent.get(number)])
        elif name == "mtu_updated":
            sizes.append([t, data.get("old"), data["new"]])
    return dict(windows=windows, lost=lost, packet_sizes=sizes, end=rows[-1][0] if rows else None)


def received_parts(rows):
    """Return [(time, new file bytes)] and the covered byte ranges from the client's log."""
    points, covered = [], Ranges()
    for t, name, data in rows:
        if name != "packet_received":
            continue
        new = 0
        for frame in data.get("frames", ()):
            # The file is stream 0, with no HTTP/3 framing.
            if frame.get("frame_type") != "stream" or int(frame.get("stream_id", frame.get("id"))) != 0:
                continue
            raw = frame.get("raw") or {}
            low = int(frame.get("offset", 0))
            length = int(frame.get("length", raw.get("payload_length", raw.get("length"))))
            if low < 0 or length < 0:
                raise ValueError("invalid byte range in the client log")
            new += sum(b - a for a, b in covered.add(low, low + length))
        if new:
            points.append((t, new))
    return points, covered.spans


class Ranges:
    """A union of half-open ranges. add() returns only the parts that are new."""

    def __init__(self):
        self.spans = []

    def missing(self, low, high):
        i = bisect_left(self.spans, (low,))
        if i and self.spans[i - 1][1] > low:
            i -= 1
        for a, b in self.spans[i:]:
            if a >= high or low >= high:
                break
            if a > low:
                yield low, a
            low = max(low, b)
        if low < high:
            yield low, high

    def add(self, low, high):
        new = list(self.missing(low, high))
        if new:
            i = bisect_left(self.spans, (low,))
            if i and self.spans[i - 1][1] >= low:
                i -= 1
            j = i
            while j < len(self.spans) and self.spans[j][0] <= high:
                low, high = min(self.spans[j][0], low), max(self.spans[j][1], high)
                j += 1
            self.spans[i:j] = [(low, high)]
        return new


# TShark


def tshark(pcap, arguments):
    with open(pcap, "rb") as stream:
        command = ["tshark", "-n", "-r", "-", *arguments]
        return subprocess.Popen(command, stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def finish_tshark(process, parse):
    """Parse a TShark stream and fail if TShark did."""
    try:
        with process.stdout as stream:
            result = parse(stream)
        if process.wait(timeout=120):
            raise ValueError("TShark failed")
        return result
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def tcp_selective_acks(pcap):
    """Selective acknowledgment blocks by frame number."""
    fields = ("frame.number", "tcp.options.sack_le", "tcp.options.sack_re")
    process = tshark(pcap, ["-o", "tcp.relative_sequence_numbers:FALSE", "-Y", "tcp.options.sack", "-T", "fields"] +
                     [arg for field in fields for arg in ("-e", field)])
    blocks = {}
    for row in finish_tshark(process, lambda stream: stream.read().decode()).splitlines():
        number, low, high = row.split("\t")
        low, high = low.split(","), high.split(",")
        if len(low) != len(high):
            raise ValueError("unpaired selective acknowledgment")
        blocks[int(number)] = [[int(a), int(b)] for a, b in zip(low, high)]
    return blocks


def number(tree, name, default=None, base=10):
    for field in tree.iter("field"):
        if field.get("name") == name:
            return int(field.get("show"), base)
    return default


def index(tree):
    """All fields of a subtree by name, in order."""
    found = defaultdict(list)
    for field in tree.iter("field"):
        found[field.get("name")].append(field)
    return found


def value(found, name, default=None, base=10):
    return int(found[name][0].get("show"), base) if name in found else default


def quic_ack(found):
    """Acknowledged packet number ranges, half open, newest first."""
    largest = value(found, "quic.ack.largest_acknowledged")
    low = largest - value(found, "quic.ack.first_ack_range")
    ranges = [[low, largest + 1]]
    gaps, lengths = found.get("quic.ack.gap", ()), found.get("quic.ack.ack_range", ())
    if not len(gaps) == len(lengths) == value(found, "quic.ack.ack_range_count"):
        raise ValueError("incomplete QUIC acknowledgment ranges")
    for gap, length in zip(gaps, lengths):
        high = low - int(gap.get("show")) - 2
        low = high - int(length.get("show"))
        ranges.append([low, high + 1])
    if low < 0:
        raise ValueError("invalid QUIC acknowledgment range")
    return ranges


def quic_packet(layer, wire, max_client_pn=None):
    """One decrypted packet: time, from server, peer, IP length, number, acks, file bytes, path checks."""
    layer = index(layer)
    pn = value(layer, "quic.packet_number")
    # TShark can mis-reconstruct a 1-byte truncated packet number by +256 when a slower old-path
    # client packet arrives after a newer path packet across a 0xff -> 0x00 boundary, breaking its
    # AEAD tag. Keep the wire metadata with the RFC 9000 packet number; reject every other failure.
    if ("quic.decryption_failed" in layer and not wire[1] and pn is not None and max_client_pn is not None and
            value(layer, "quic.packet_number_length") == 0 and pn > max_client_pn + 128 and
            max_client_pn - 128 < pn - 256 < max_client_pn):
        return dict(t=wire[0], server=False, peer=list(wire[2]), size=wire[3], number=pn - 256)
    packet = dict(t=wire[0], server=wire[1], peer=list(wire[2]), size=wire[3], number=pn)
    if "quic.frame" not in layer or packet["number"] is None or "quic.decryption_failed" in layer:
        raise ValueError("capture not decryptable")
    for part in map(index, layer["quic.frame"]):
        kind = value(part, "quic.frame_type", base=16)
        if kind is None:
            raise ValueError("undecoded QUIC frame")
        if kind in (2, 3):
            packet.setdefault("acks", []).extend(quic_ack(part))
        elif kind in (0x1a, 0x1b):
            name = "challenge" if kind == 0x1a else "response"
            token = part["quic.path_%s.data" % name][0].get("value")
            if len(bytes.fromhex(token)) != 8:
                raise ValueError("invalid QUIC path check")
            packet.setdefault(name, []).append(token)
        elif packet["server"] and 8 <= kind <= 15 and value(part, "quic.stream.stream_id") == 0:
            offset, length = value(part, "quic.stream.offset", 0), value(part, "quic.stream.length")
            if length is None:
                data = part.get("quic.stream_data")
                if not data and not kind & 1:
                    raise ValueError("missing QUIC stream length")
                length = int(data[0].get("size")) if data else 0
            if length:
                packet.setdefault("body", []).append([offset, offset + length])
    return packet


def quic_packets(stream, capture):
    """Read TShark's packet XML. It keeps every frame of every packet in a datagram apart."""
    tree = ET.iterparse(stream, events=("start", "end"))
    _, root = next(tree)
    decoded, seen, connections, max_client_pn = [], set(), set(), None
    for action, element in tree:
        if action != "end" or element.tag != "packet":
            continue
        frame = number(element, "frame.number")
        if frame is None or not 1 <= frame <= len(capture) or frame in seen:
            raise ValueError("capture not decryptable")
        wire = capture[frame - 1]
        if is_download(wire):
            seen.add(frame)
            layers = [p for p in element.iter("proto")
                      if p.get("name") == "quic" and number(p, "quic.header_form") == 0]
            if not layers and wire[5][4] & 0x80 == 0:
                raise ValueError("capture not decryptable")
            if layers:
                connections.add(number(element, "quic.connection.number"))
            for layer in layers:
                packet = quic_packet(layer, wire, max_client_pn)
                if not packet["server"] and (max_client_pn is None or packet["number"] > max_client_pn):
                    max_client_pn = packet["number"]
                decoded.append(packet)
        root.remove(element)
    expected = {i for i, p in enumerate(capture, 1) if is_download(p)}
    if seen != expected or len(connections) != 1:
        raise ValueError("capture not decryptable")
    return sorted(decoded, key=lambda p: p["t"])


def decrypt(pcap, keys, capture):
    if not keys:
        raise ValueError("no TLS session keys")
    with NamedTemporaryFile() as secret:
        secret.write(keys)
        secret.flush()
        process = tshark(pcap, ["-d", "udp.port==443,quic", "-o", "tls.keylog_file:" + secret.name,
                                "-T", "pdml", "-J", "frame quic"])
        return finish_tshark(process, lambda stream: quic_packets(stream, capture))


def is_download(packet):
    src, sport, dst, dport = packet[6]
    return (src, sport) == (SERVER, 443) or (dst, dport) == (SERVER, 443)


# One attempt


def logged_controller(implementation, summary, files):
    """The congestion controller this run's own records name, or None if they name none."""
    if implementation == "tcp_tls":
        return (summary.get("extensions") or {}).get("tcp_sender_cc")
    if implementation not in CONTROLLER_LOGS:
        return None
    name, pattern = CONTROLLER_LOGS[implementation]
    match = re.search(pattern, files.get(name, b""))
    return match[1].decode() if match else None


def tcp_windows(instruments, origin, legs, new_ip):
    """Sampled windows per connection: [time, window in bytes, RTT in ms, sampling interval]."""
    peers = []
    for i, leg in enumerate(legs):
        address = new_ip if i and new_ip else str(IPv4Address(CLIENT))
        peers.append("%s:%s" % (address, leg["local_addr"].rsplit(":", 1)[1]) if leg.get("local_addr") else None)
    samples = [[] for _ in legs]
    for row in read_lines(instruments / "h8-migration-sender.jsonl"):
        before, after = row["before_ns"] - origin, row["after_ns"] - origin
        for line in row.get("sockets", "").splitlines():
            words = line.split()
            if len(words) < 5 or words[4] not in peers:
                continue
            window, size, rtt = (re.search(p, line) for p in (r"\bcwnd:(\d+)", r"(?<!\w)mss:(\d+)", r"(?<!\w)rtt:([\d.]+)/"))
            if window and size and rtt:
                samples[peers.index(words[4])].append(
                    [(before + after) // 2, int(window[1]) * int(size[1]), float(rtt[1])])
    return samples


def send_failures(log, wall_minus_mono, origin):
    """neqo batches the socket refused because one packet was too large for the network."""
    return [dict(t=parse_wall_ns(m[1].decode()) - wall_minus_mono - origin, batch_bytes=int(m[2]),
                 batch_packets=int(m[3]), probe_bytes=int(m[4]), peer=[int(IPv4Address(m[5].decode())), int(m[6])])
            for m in SEND_FAILURE.finditer(log)]


def is_current(target, attempt_id):
    """True if this attempt was already decoded by this version of the code."""
    try:
        done = read_decoded(target, "attempt.json")
    except (OSError, ValueError):
        return False
    return (done.get("version"), done.get("attempt_id")) == (VERSION, attempt_id)


def decode_attempt(attempt, target):
    """Decode one attempt folder into `target` and return what goes into attempt.json."""
    attempt, target = Path(attempt), Path(target)
    instruments = attempt / "instruments"
    request, summary = read_json(attempt / "pilot_request.json"), read_json(attempt / "summary.json")
    implementation = {"tcp": "tcp_tls", "quic-go": "quic_go"}.get(request["stack"], request["stack"])
    change = request["transition"]["binding"]
    tcp = implementation == "tcp_tls"
    plan, switch = request["workload_plan"], request["switch_offset_ns"]
    origin, horizon, file = plan["monotonic_origin_ns"], plan["observation_end_offset_ns"], plan["objects"]["bulk"]
    if request["identity"]["attempt_id"] != summary["attempt_id"]:
        raise ValueError("request and summary name different attempts")
    target.mkdir(parents=True, exist_ok=True)
    (target / "attempt.json").unlink(missing_ok=True)
    out = dict(version=VERSION, attempt_id=summary["attempt_id"], implementation=implementation,
               path_case=request["path_case"], change=change, image=request["endpoint_image"], switch_ns=switch)

    moved = None
    if change != "none":
        moved = read_json(attempt / "control.json")["binding_tuple"]
        out["old_address"] = old = [CLIENT, moved["client_port"]]
        out["new_address"] = new = [int(IPv4Address(moved["external_ip"])), moved["external_port"]]

    # Clocks and captures. The capture at the server also gives every log its clock.
    captures, problems = {}, {}
    for tap in ("h8",) + (LEAF_PORTS if moved else ()):
        try:
            captures[tap] = load_capture(instruments, tap, origin, switch, horizon, tcp)
        except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error) as exc:
            problems[tap] = str(exc)
    if "h8" not in captures:
        raise ValueError("server capture unusable: " + problems["h8"])
    packets, wall_minus_mono, clock_error = captures["h8"]
    back = check_server_clock(packets)
    out["capture_uncertainty_ns"] = clock_error + 1000 + back  # the capture stamps whole microseconds
    pcap, in_order = instruments / "h8-switch.pcap", target / "server-in-order.pcap"
    if moved and back > SORT_NS:
        packets = sort_capture(pcap, packets, in_order)
        pcap = in_order
    if moved:
        delays = {tap: int(Decimal(str(request["paths"][path]["hop_delay_ms"])) * MS)
                  for tap, path in (("l1-eth1", "a"), ("l1-eth2", "b"))}
        spine = read_json(instruments / "of_install.json")["out_port"]
        if spine != 2:
            raise ValueError("unexpected destination spine")
        try:
            out["switch_bracket_ns"] = switch_bracket(captures, delays, tuple(old), tuple(new), spine, tcp)
        except ValueError as exc:
            out["switch_bracket_problem"] = str(exc)

    # The verified end of the download, seen by the client.
    files = {}
    if tcp:
        rows = read_lines(attempt / "events/s0.jsonl")
        end = next(r for r in reversed(rows) if r["kind"] == "request")
        done, extra = end["data"], end["extensions"]
        out["verified"] = (done["status"] == "ok" and done["app_delivered_bytes"] == file["bytes"] and
                           extra.get("body_sha256") == file["sha256"])
        out["finish_ns"] = done["end_offset_ns"] if out["verified"] else None
        recovery, legs = extra.get("recovery") or {}, extra.get("legs", [])
        new_ip = moved["external_ip"] if moved else None
        samples = tcp_windows(instruments, origin, legs, new_ip)
        out.update(progress_interval_ns=plan.get("progress_interval_ns"), break_ns=recovery.get("detection_offset_ns"),
                   break_cause=recovery.get("detection_cause"),
                   connections=[dict(first_byte_ns=leg.get("first_byte_offset_ns"), bytes=leg.get("bytes_delivered"),
                                     tls=leg.get("tls_version"), local=leg.get("local_addr")) for leg in legs])
        if len(legs) > 1 and legs[1].get("local_addr") != legs[0].get("local_addr"):
            out["new_address"] = [new[0], int(legs[1]["local_addr"].rsplit(":", 1)[1])]
        write_json(target / "server_log.json.gz", dict(connections=samples))
        progress = [[r["event_offset_ns"], r["data"].get("cumulative_bytes", r["data"].get("app_delivered_bytes"))]
                    for r in rows if r["kind"] == "progress" and
                    r["data"].get("basis", "application_delivered") == "application_delivered"]
        write_json(target / "client.json.gz", dict(total_bytes=progress))
        if moved:
            blocks = tcp_selective_acks(pcap)
            rows = []
            # Frame numbers index the file. Everything after this runs in capture time order.
            for i, p in sorted(enumerate(packets, 1), key=lambda item: item[1][0]):
                if is_download(p):
                    sequence, ack, offset, flags = struct.unpack("!IIBB", p[5][:10])
                    rows.append([p[0], p[1], list(p[2]), sequence, ack, flags,
                                 p[3] - 20 - (offset >> 4) * 4, blocks.get(i, [])])
            write_json(target / "packets.json.gz", rows)
    else:
        window = read_json(instruments / "interop-window-s0.json")
        out["verified"] = (window.get("rc") == 0 and window.get("body_bytes") == file["bytes"] and
                           window.get("body_sha256") == file["sha256"])
        out["finish_ns"] = (int(Decimal(str(window["end_uptime_s"])) * NS) - origin
                            if out["verified"] and window.get("end_uptime_s") is not None else None)
        wanted = CONTROLLER_LOGS.get(implementation, ("",))[0]
        (rows, unit, torn, meta), keys, files = read_logs(instruments / "interop-server-logs.tgz", (wanted,))
        log = reduce_server_log(rows, unit, implementation)
        clock = log_clock(meta, origin, wall_minus_mono, clock_error)
        if torn:
            clock = dict(reason="the log is cut off")
        log.update(clock=clock)
        if implementation == "neqo":
            log["send_failures"] = send_failures(files.get(wanted, b""), wall_minus_mono, origin)
        write_json(target / "server_log.json.gz", log)
        (rows, unit, torn, meta), client_keys, _ = read_logs(instruments / "interop-s0-logs.tgz")
        points, covered = received_parts(rows)
        write_json(target / "client.json.gz",
                   dict(clock=log_clock(meta, origin, wall_minus_mono, clock_error), unit_ns=unit, torn=torn,
                        new_bytes=points, whole_file=covered == [(0, file["bytes"])]))
        if moved:
            write_json(target / "packets.json.gz",
                       decrypt(pcap, keys or client_keys, packets))
    in_order.unlink(missing_ok=True)
    out["controller"] = logged_controller(implementation, summary, files)
    write_json(target / "attempt.json", out)  # written last, so it marks a complete decode
    return out
