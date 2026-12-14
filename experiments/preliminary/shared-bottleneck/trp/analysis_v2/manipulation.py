"""Reader for the bounded design-v2 packet manipulation evidence."""

import json
from pathlib import Path


def load_packet_checks(attempt_dir):
    path = Path(attempt_dir) / "instruments" / "packet_checks.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return dict(status="missing", reason="no packet-check sidecar")
