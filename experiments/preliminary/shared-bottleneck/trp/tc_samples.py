"""Versioned tc_samples.jsonl reader shared by the pilot analysis and plots."""

import argparse
from pathlib import Path

from .storage import decode, encode
from .validation import require

FORMAT_KEY = "tc_samples_format_version"
LEGACY_FLAT = 1
EGRESS_ROOT = 2
_NEW_DEVICE_KEYS = {"qdiscs", "status", "summary_scope"}
_STATUSES = {"ok", "partial", "missing", "malformed"}
_COUNTERS = ("sent_bytes", "sent_pkts", "dropped", "overlimits", "requeues")


def same_version(previous, current, source):
    require(previous is None or current is None or previous == current, source,
            "mixed tc sample formats (flat v1 and egress-root v2)")
    return previous if current is None else current


def _row_version(row, source):
    require(type(row) is dict and type(row.get("devs")) is dict, source, "expected a tc sample with a devs object")
    version = row.get(FORMAT_KEY)
    if FORMAT_KEY in row:
        require(type(version) is int and version in (LEGACY_FLAT, EGRESS_ROOT), source,
                "unsupported tc sample format version: {!r}".format(version))
    for observation in row["devs"].values():
        require(type(observation) is dict, source, "expected a device observation object")
        layout = EGRESS_ROOT if _NEW_DEVICE_KEYS.intersection(observation) else LEGACY_FLAT
        version = same_version(version, layout, source)
        if layout == EGRESS_ROOT:
            status = observation.get("status")
            require(type(status) is str and status in _STATUSES, source, "invalid or absent tc device status")
            if "qdiscs" in observation:
                qdiscs = observation["qdiscs"]
                require(type(qdiscs) is list and all(type(qdisc) is dict for qdisc in qdiscs), source,
                        "expected a qdiscs array of objects")
    return version


def make_tc_sample(t_epoch, devs):
    """Construct an explicitly tagged record for a producer of egress-root samples."""
    row = {FORMAT_KEY: EGRESS_ROOT, "t_epoch": t_epoch, "devs": devs}
    _row_version(row, "tc sample")
    return row


def load_tc_samples(path):
    """Load a homogeneous file, normalizing untagged records from either pilot writer."""
    if not path or not Path(path).exists():
        return None, []
    version, rows = None, []
    with open(path, encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            source = "{}:{}".format(path, line_number)
            row = decode(line, source)
            version = same_version(version, _row_version(row, source), source)
            rows.append(row)
    for row in rows:
        row[FORMAT_KEY] = version
    return version, rows


def counter_value(observation, field):
    if (observation.get("status") in ("missing", "malformed") or
            ("summary_scope" in observation and observation["summary_scope"] != "egress_root_qdisc")):
        return None
    value = observation.get(field)
    return value if type(value) is int and value >= 0 else None


def _root_identity(observation):
    return tuple((q.get("kind"), q.get("handle"), q.get("parent"))
                 for q in observation.get("qdiscs", ())
                 if q.get("root") is True and q.get("kind") not in ("ingress", "clsact"))


def counter_delta(rows, device, field):
    """Full sampled interval only: never bridge a gap or an observed reset."""
    if len(rows) < 2:
        return None
    previous, root, start = {}, None, None
    for row in rows:
        observation = row["devs"].get(device, {})
        value = counter_value(observation, field)
        if value is None:
            return None
        identity = _root_identity(observation)
        if start is None:
            start = value
        elif identity != root or any(
                before is not None and after is not None and after < before
                for before, after in ((counter_value(previous, k), counter_value(observation, k)) for k in _COUNTERS)):
            return None
        previous, root = observation, identity
    return value - start


def total_drops_delta(rows):
    devices = {device for row in rows for device in row["devs"]}
    deltas = [counter_delta(rows, device, "dropped") for device in devices]
    return sum(deltas) if deltas and all(delta is not None for delta in deltas) else None


def main():
    parser = argparse.ArgumentParser(description="Emit a tagged copy of a homogeneous tc sample log to stdout.")
    parser.add_argument("samples")
    args = parser.parse_args()
    try:
        version, rows = load_tc_samples(args.samples)
        require(version is not None, args.samples, "no versioned device observations")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    for row in rows:
        print(encode(row))


if __name__ == "__main__":
    main()
