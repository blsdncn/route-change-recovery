"""A locked, append-only attempt ledger over immutable JSON files."""

from copy import deepcopy
import os
from pathlib import Path
import time
import uuid

from .campaign import build_plan
from .schema import (
    IDENTITY, INCLUDED_STATES, RETRYABLE_STATES, SCHEMA_VERSION, read_summary, record_identity,
    validate_summary, write_summary,
)
from .storage import encode, publish_json, read_json, sync_directory
from .validation import count, enum, ident, nullable, positive_count, shape, text


class LedgerConflict(RuntimeError):
    """Unsafe or contradictory ledger state; do not run or overwrite evidence."""


_claim = shape(
    **IDENTITY, record_type=enum("claim"), index=positive_count, attempt_number=positive_count,
    retry_of_attempt_id=nullable(ident), diagnosis=nullable(text), claimed_epoch_ns=count,
)


class AttemptLedger:
    """Claim serial runs under a live ExperimentLock; reopening does not start runs."""

    def __init__(self, root, config, lock):
        lock.assert_held()
        self.lock = lock
        self.root = Path(root).absolute()
        config = deepcopy(config)
        self._plan = build_plan(config)
        self._runs = {r["run_id"]: r for r in self._plan["order"]}
        self._cells = {c["cell_id"]: c for c in self._plan["cells"]}
        self._claims_dir = self.root / "claims"
        self._attempts_dir = self.root / "attempts"
        binding = self.root / "campaign.json"
        bound = {"ledger_version": 1, "config": config, "plan": self._plan}
        self.root.mkdir(mode=0o700, exist_ok=True)
        sync_directory(self.root.parent)
        if self.root.is_symlink() or binding.is_symlink():
            raise LedgerConflict("campaign root and binding must not be symlinks")
        if os.path.lexists(binding):
            if not binding.is_file() or encode(read_json(binding)) != encode(bound):
                raise LedgerConflict("campaign, config or plan differs from immutable binding: {}".format(binding))
        else:
            # A crash before publishing the initial binding may leave only staging files.
            if any(not (p.name.startswith(".pending-") and p.is_file() and not p.is_symlink())
                   for p in self.root.iterdir()):
                raise LedgerConflict("nonempty unbound campaign directory: {}".format(self.root))
            publish_json(binding, bound)
        for directory in (self._claims_dir, self._attempts_dir):
            if directory.is_symlink():
                raise LedgerConflict("ledger directory must not be a symlink: {}".format(directory))
            directory.mkdir(mode=0o700, exist_ok=True)
        sync_directory(self.root)

    def _identity(self, run_id, attempt_id):
        return dict(schema_version=SCHEMA_VERSION, campaign_id=self._plan["campaign_id"],
                    config_sha256=self._plan["config_sha256"], run_id=run_id, attempt_id=attempt_id)

    def _known_run(self, run_id):
        ident(run_id, "run_id")
        if run_id not in self._runs:
            raise LedgerConflict("unknown planned run: {}".format(run_id))
        return self._runs[run_id]

    def _claim_path(self, attempt_id):
        ident(attempt_id, "attempt_id")
        return self._claims_dir / (attempt_id + ".json")

    def attempt_directory(self, attempt_id):
        ident(attempt_id, "attempt_id")
        return self._attempts_dir / attempt_id

    def _load_claim(self, path):
        if not path.is_file() or path.is_symlink():
            raise LedgerConflict("claim must be a regular file: {}".format(path))
        claim = read_json(path)
        _claim(claim, str(path))
        self._known_run(claim["run_id"])
        if path != self._claim_path(claim["attempt_id"]) or record_identity(claim) != self._identity(
                claim["run_id"], claim["attempt_id"]):
            raise LedgerConflict("misbound attempt claim: {}".format(path))
        return claim

    def _check_summary(self, claim, summary):
        run = self._known_run(claim["run_id"])
        cell = self._cells[run["cell"]["cell_id"]]
        nominal = {p: None if measurement is None else measurement["nominal"]
                   for p, measurement in summary["paths"].items()}
        if (record_identity(summary) != record_identity(claim) or summary["cell"] != run["cell"]
                or summary["design_version"] != self._plan["design_version"]
                or summary["purpose"] != self._plan["purpose"]
                or summary["retry_of_attempt_id"] != claim["retry_of_attempt_id"]
                or nominal != cell["paths"]
                or summary["update"]["requested_interruption_ms"] != cell["requested_interruption_ms"]):
            raise LedgerConflict("summary differs from the claim or frozen plan: {}".format(claim["attempt_id"]))

    @staticmethod
    def _can_retry(summary):
        return (summary is not None and summary["state"] in RETRYABLE_STATES
                and summary["infrastructure_failure_class"] is not None)

    @staticmethod
    def _needs_diagnosis(history):
        last = history[-1][1] if history else None
        if AttemptLedger._can_retry(last) and last["extensions"].get("root_recovery_failed") is True:
            return True
        if len(history) < 2:
            return False
        a, b = history[-2][1], history[-1][1]
        return (AttemptLedger._can_retry(a) and AttemptLedger._can_retry(b)
                and a["infrastructure_failure_class"] == b["infrastructure_failure_class"])

    def _history(self):
        self.lock.assert_held()
        histories = {run_id: [] for run_id in self._runs}
        claims = sorted((self._load_claim(path) for path in self._claims_dir.glob("*.json")),
                        key=lambda claim: claim["index"])
        known_ids = {claim["attempt_id"] for claim in claims}
        for directory in self._attempts_dir.iterdir():
            if directory.name not in known_ids or not directory.is_dir() or directory.is_symlink():
                raise LedgerConflict("unexpected attempt path: {}".format(directory))
        history = []
        planned = iter(histories)
        for index, claim in enumerate(claims, 1):
            run_id = claim["run_id"]
            prior = histories[run_id]
            expected_run = history[-1][0]["run_id"] if prior else next(planned, None)
            if run_id != expected_run:
                raise LedgerConflict("claim departs from plan order at index {}".format(index))
            if (claim["index"] != index or claim["attempt_number"] != len(prior) + 1
                    or len(prior) > self._plan["max_infrastructure_retries"]
                    or (history and history[-1][1] is None)
                    or (self._needs_diagnosis(history) and not claim["diagnosis"])):
                raise LedgerConflict("invalid claim order or retry count at index {}".format(index))
            expected_parent = prior[-1][0]["attempt_id"] if prior else None
            if claim["retry_of_attempt_id"] != expected_parent or (prior and not self._can_retry(prior[-1][1])):
                raise LedgerConflict("invalid retry lineage at index {}".format(index))
            summary = self._load_final(claim)
            entry = (claim, summary)
            prior.append(entry)
            history.append(entry)
        return history, histories

    def _load_final(self, claim):
        path = self.attempt_directory(claim["attempt_id"]) / "summary.json"
        if not os.path.lexists(path):
            return None
        if not path.is_file() or path.is_symlink():
            raise LedgerConflict("summary must be a regular file: {}".format(path))
        summary = read_summary(path)
        self._check_summary(claim, summary)
        return summary

    def diagnosis_required(self):
        """Require diagnosis after failed root recovery or two same-class failures."""
        history, _ = self._history()
        return self._needs_diagnosis(history)

    def snapshot(self):
        """One entry per planned run in plan order; running is not resumable work."""
        history, by_run = self._history()
        needs_diag = self._needs_diagnosis(history)
        rows = []
        for run_id, entries in by_run.items():
            summary = entries[-1][1] if entries else None
            state = summary["state"] if summary is not None else "running" if entries else "planned"
            rows.append(dict(run_id=run_id, state=state, diagnosis_required=needs_diag,
                             attempts=[dict(claim=claim, summary=record) for claim, record in entries]))
        return rows

    def begin(self, run_id, retry_of=None, diagnosis=None):
        """Start the next unclaimed run, or explicitly retry the most recent run."""
        self._known_run(run_id)
        nullable(ident)(retry_of, "retry_of")
        nullable(text)(diagnosis, "diagnosis")
        history, by_run = self._history()
        if history and history[-1][1] is None:
            raise LedgerConflict("a running attempt must be reconciled before starting another")
        if self._needs_diagnosis(history) and diagnosis is None:
            raise LedgerConflict("diagnosis required before claiming another attempt")
        prior = by_run[run_id]
        if not prior:
            if retry_of is not None:
                raise LedgerConflict("cannot retry a never-attempted run")
            next_run = next(run for run, entries in by_run.items() if not entries)
            if run_id != next_run:
                raise LedgerConflict("plan order: next unclaimed run is {}".format(next_run))
        else:
            last_claim, last_summary = prior[-1]
            if last_summary["state"] in INCLUDED_STATES:
                raise LedgerConflict("included outcome cannot be replaced")
            if retry_of != last_claim["attempt_id"] or not self._can_retry(last_summary):
                raise LedgerConflict("retry must name the latest classified infrastructure failure")
            if len(prior) > self._plan["max_infrastructure_retries"]:
                raise LedgerConflict("infrastructure retry limit reached")
            if history[-1][0]["run_id"] != run_id:
                raise LedgerConflict("plan order: can only retry before starting the next run")
        attempt_id = uuid.uuid4().hex
        path = self._claim_path(attempt_id)
        directory = self.attempt_directory(attempt_id)
        if os.path.lexists(path) or os.path.lexists(directory):
            raise LedgerConflict("attempt ID or directory collision: {}".format(attempt_id))
        claim = dict(self._identity(run_id, attempt_id), record_type="claim", index=len(history) + 1,
                     attempt_number=len(prior) + 1, claimed_epoch_ns=time.time_ns(),
                     retry_of_attempt_id=retry_of, diagnosis=diagnosis)
        publish_json(path, claim)
        # A crash between the claim and mkdir still leaves a recoverable running claim.
        directory.mkdir(mode=0o700)
        sync_directory(self._attempts_dir)
        return claim

    def finish(self, summary):
        """Idempotent only for an exact prior summary; never overwrites terminal evidence."""
        self.lock.assert_held()
        validate_summary(summary)
        attempt_id = summary["attempt_id"]
        path = self._claim_path(attempt_id)
        if not path.exists():
            raise LedgerConflict("attempt was never claimed: {}".format(attempt_id))
        claim = self._load_claim(path)
        self._check_summary(claim, summary)
        directory = self.attempt_directory(attempt_id)
        if directory.is_symlink():
            raise LedgerConflict("attempt directory is a symlink: {}".format(directory))
        directory.mkdir(mode=0o700, exist_ok=True)
        sync_directory(self._attempts_dir)
        old = self._load_final(claim)
        if old is not None:
            if encode(old) != encode(summary):
                raise LedgerConflict("attempt already has different terminal evidence: {}".format(attempt_id))
            return old
        write_summary(directory / "summary.json", summary)
        return summary