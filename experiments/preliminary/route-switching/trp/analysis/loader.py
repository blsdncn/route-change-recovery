"""Discover and strictly load v1 attempt evidence without modifying it.

Supported inputs:
- a ledger campaign root (``campaign.json``, ``claims/``, ``attempts/<attempt_id>/``);
- a single attempt directory containing ``summary.json`` and worker event files;
- a bare directory of worker event files (e.g. loopback conformance output), grouped by
  attempt identity. Such attempts have no summary and are never eligible for estimates.
"""

from pathlib import Path

from ..schema import iter_events, read_summary, record_identity
from ..storage import decode, file_sha256, read_json
from ..tc_samples import load_tc_samples
from ..validation import ValidationError


class Attempt:
    """Everything the analysis needs about one attempt; read-only inputs plus load errors."""

    def __init__(self, attempt_id, source_dir):
        self.attempt_id = attempt_id
        self.source_dir = Path(source_dir)
        self.run_id = None
        self.identity = None
        self.summary = None
        self.claim = None
        self.events = []
        self.plans = []
        self.tc_rows = []
        self.inputs = []          # (relative path, sha256, role)
        self.errors = []
        self.notes = []

    @property
    def workload(self):
        if self.summary is not None:
            return self.summary["cell"]["workload"]
        for plan in self.plans:
            if plan.get("workload") in ("bulk", "sparse"):
                return plan["workload"]
        flows = any(e["kind"] == "flow" for e in self.events)
        return "bulk" if flows else ("sparse" if self.events else None)

    @property
    def observation_end_offset_ns(self):
        ends = [p["observation_end_offset_ns"] for p in self.plans
                if type(p.get("observation_end_offset_ns")) is int]
        return min(ends) if ends else None

    @property
    def planned_sessions(self):
        counts = [p["session_count"] for p in self.plans if type(p.get("session_count")) is int]
        return max(counts) if counts else None


def _first_record(path):
    with open(str(path), "rb") as stream:
        line = stream.readline()
    if not line.strip():
        return None
    try:
        return decode(line.decode("utf-8"), str(path))
    except (ValueError, UnicodeDecodeError):
        return None


def _relative(path, root):
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return str(path)


def _classify(path):
    name = path.name
    if name.startswith("tc_samples") and name.endswith(".jsonl"):
        return "tc"
    if name.endswith(".plan.json") or name == "plan.json":
        return "plan"
    if name.endswith(".jsonl"):
        first = _first_record(path)
        if type(first) is dict and first.get("record_type") == "event":
            return "events"
        return "other_jsonl"
    return None


def _load_events(attempt, path, root, tolerate_tail):
    try:
        events = list(iter_events(str(path)))
    except (OSError, ValueError) as error:
        if tolerate_tail:
            try:
                events = list(iter_events(str(path), allow_partial_tail=True))
                attempt.notes.append("{}: discarded a torn final line ({})".format(_relative(path, root), error))
            except (OSError, ValueError) as again:
                attempt.errors.append("{}: {}".format(_relative(path, root), again))
                return
        else:
            attempt.errors.append("{}: {}".format(_relative(path, root), error))
            return
    attempt.inputs.append((_relative(path, root), file_sha256(str(path)), "events"))
    if not events:
        attempt.notes.append("{}: empty event stream".format(_relative(path, root)))
        return
    identity = record_identity(events[0])
    if attempt.identity is None:
        attempt.identity = identity
        attempt.run_id = identity["run_id"]
    elif identity != attempt.identity:
        attempt.errors.append("{}: event identity differs from the attempt".format(_relative(path, root)))
        return
    index = len({e[1] for e in attempt.events})
    attempt.events.extend((event, index, event["seq"]) for event in events)


def _finish(attempt):
    attempt.events.sort(key=lambda item: (item[0]["event_offset_ns"], item[1], item[2]))
    attempt.events = [item[0] for item in attempt.events]
    if attempt.summary is not None:
        summary_identity = record_identity(attempt.summary)
        if attempt.identity is not None and attempt.identity != summary_identity:
            attempt.errors.append("summary identity differs from event identity")
        attempt.identity = summary_identity
        attempt.run_id = summary_identity["run_id"]
    for plan in attempt.plans:
        ident = plan.get("identity")
        if attempt.identity is not None and type(ident) is dict and ident != attempt.identity:
            attempt.errors.append("plan identity differs from the attempt")
    return attempt


def load_attempt_dir(directory, root=None, claim=None):
    directory = Path(directory)
    root = directory if root is None else root
    attempt = Attempt(directory.name, directory)
    attempt.claim = claim
    summary_path = directory / "summary.json"
    if summary_path.is_file():
        try:
            attempt.summary = read_summary(summary_path)
            attempt.attempt_id = attempt.summary["attempt_id"]
            attempt.inputs.append((_relative(summary_path, root), file_sha256(str(summary_path)), "summary"))
        except (OSError, ValueError) as error:
            attempt.errors.append("summary.json: {}".format(error))
    tolerate = attempt.summary is not None and attempt.summary["state"] in ("interrupted", "failed",
                                                                             "invalid_infrastructure")
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        kind = _classify(path)
        if kind == "events":
            _load_events(attempt, path, root, tolerate)
        elif kind == "plan":
            try:
                attempt.plans.append(read_json(path))
                attempt.inputs.append((_relative(path, root), file_sha256(str(path)), "plan"))
            except (OSError, ValueError) as error:
                attempt.errors.append("{}: {}".format(_relative(path, root), error))
        elif kind == "tc":
            try:
                _, rows = load_tc_samples(str(path))
                attempt.tc_rows.extend(rows)
                attempt.inputs.append((_relative(path, root), file_sha256(str(path)), "tc_samples"))
            except (OSError, ValueError) as error:
                attempt.errors.append("{}: {}".format(_relative(path, root), error))
    return _finish(attempt)


def load_bare_dir(directory):
    """Group worker files by attempt identity; plans attach by their identity block."""
    directory = Path(directory)
    attempts, plans, skipped = {}, [], []
    for path in sorted(p for p in directory.iterdir() if p.is_file()):
        kind = _classify(path)
        if kind == "events":
            first = _first_record(path)
            key = first.get("attempt_id")
            if type(key) is not str:
                skipped.append((path.name, "event file without attempt identity"))
                continue
            attempt = attempts.setdefault(key, Attempt(key, directory))
            _load_events(attempt, path, directory, False)
        elif kind == "plan":
            try:
                plans.append((path, read_json(path)))
            except (OSError, ValueError) as error:
                skipped.append((path.name, str(error)))
        elif kind is not None:
            skipped.append((path.name, "not a v1 event stream" if kind == "other_jsonl" else kind))
    for path, plan in plans:
        ident = plan.get("identity") if type(plan) is dict else None
        key = ident.get("attempt_id") if type(ident) is dict else None
        if key in attempts:
            attempts[key].plans.append(plan)
            attempts[key].inputs.append((path.name, file_sha256(str(path)), "plan"))
    for attempt in attempts.values():
        attempt.notes.append("no attempt summary: unsummarized evidence is never eligible for estimates")
        _finish(attempt)
    return [attempts[k] for k in sorted(attempts)], skipped


class Campaign:
    """Loaded input set: the bound plan (if any), attempts, and input provenance."""

    def __init__(self, root, kind, plan=None, attempts=(), claims=(), skipped=()):
        self.root = Path(root)
        self.kind = kind
        self.plan = plan
        self.attempts = list(attempts)
        self.claims = list(claims)
        self.skipped = list(skipped)


def load_inputs(path):
    root = Path(path)
    if not root.is_dir():
        raise ValidationError("{}: expected a campaign, attempt or event directory".format(root))
    binding = root / "campaign.json"
    if binding.is_file():
        bound = read_json(binding)
        if type(bound) is not dict or "plan" not in bound:
            raise ValidationError("{}: not a ledger campaign binding".format(binding))
        plan = bound["plan"]
        claims = []
        for claim_path in sorted((root / "claims").glob("*.json")):
            claims.append(read_json(claim_path))
        by_id = {c.get("attempt_id"): c for c in claims}
        attempts = []
        attempts_dir = root / "attempts"
        if attempts_dir.is_dir():
            for directory in sorted(p for p in attempts_dir.iterdir() if p.is_dir()):
                attempt = load_attempt_dir(directory, root, by_id.get(directory.name))
                attempt.inputs.insert(0, ("campaign.json", file_sha256(str(binding)), "campaign"))
                attempts.append(attempt)
        return Campaign(root, "campaign", plan, attempts, claims)
    if (root / "summary.json").is_file():
        return Campaign(root, "attempt", None, [load_attempt_dir(root)])
    attempts, skipped = load_bare_dir(root)
    return Campaign(root, "bare_events", None, attempts, skipped=skipped)
