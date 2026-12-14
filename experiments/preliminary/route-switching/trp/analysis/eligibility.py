"""Eligibility: immutable collection-time state plus versioned post-hoc analysis exclusions.

Post-hoc exclusions never touch summaries. They live in a separate versioned JSON file:

    {"exclusions_version": 1, "exclusion_set_id": "...",
     "entries": [{"attempt_id": "...", "reason": "...", "decided_at": "YYYY-MM-DD",
                  "decided_before_outcome_review": true}]}
"""

from ..schema import INCLUDED_STATES
from ..storage import file_sha256, read_json
from ..validation import array, boolean, enum, ident, shape, text

EXCLUSIONS_VERSION = 1
_entry = shape(attempt_id=ident, reason=text, decided_at=text, decided_before_outcome_review=boolean)
_document = shape(exclusions_version=enum(EXCLUSIONS_VERSION), exclusion_set_id=ident, entries=array(_entry))

INCLUDED = "included"


class Exclusions:
    def __init__(self, document=None, path=None):
        self.document = document or dict(exclusions_version=EXCLUSIONS_VERSION, exclusion_set_id="none", entries=[])
        self.path = path
        self.sha256 = file_sha256(str(path)) if path is not None else None
        self.by_attempt = {}
        for entry in self.document["entries"]:
            self.by_attempt.setdefault(entry["attempt_id"], []).append(entry)

    @property
    def set_id(self):
        return self.document["exclusion_set_id"]


def load_exclusions(path=None):
    if path is None:
        return Exclusions()
    document = read_json(path)
    _document(document, "exclusions")
    return Exclusions(document, path)


def check_exclusions_known(exclusions, attempts):
    known = {a.attempt_id for a in attempts}
    unknown = sorted(set(exclusions.by_attempt) - known)
    if unknown:
        raise ValueError("exclusions name unknown attempts: {}".format(", ".join(unknown)))


def classify(attempt, config, exclusions):
    """Return (status, reasons). Status 'included' is the only one entering estimates."""
    reasons = []
    summary = attempt.summary
    if attempt.errors:
        reasons.extend("input_error: " + e for e in attempt.errors)
    if summary is None:
        return "unsummarized", reasons + ["no attempt summary"]
    if summary["state"] not in INCLUDED_STATES:
        reasons.append("state: {} ({})".format(summary["state"], summary["state_reason"]))
    review = summary["validation"]
    if review["eligibility"] != "included":
        reasons.append("collection-time eligibility: {}".format(review["eligibility"]))
        reasons.extend("collection-time exclusion: " + r for r in review["exclusion_reasons"])
    if config["require_health_pass"] and (summary["health"] is None or summary["health"]["status"] != "pass"):
        reasons.append("health not 'pass' ({})".format(None if summary["health"] is None
                                                       else summary["health"]["status"]))
    for entry in exclusions.by_attempt.get(attempt.attempt_id, ()):
        reasons.append("post-hoc exclusion [{}]: {}{}".format(
            exclusions.set_id, entry["reason"],
            "" if entry["decided_before_outcome_review"] else " (decided after outcome review)"))
    if reasons:
        return "excluded", reasons
    if summary["purpose"] not in config["estimate_purposes"]:
        return "non_primary_purpose", ["purpose '{}' not in estimate_purposes".format(summary["purpose"])]
    return INCLUDED, []
