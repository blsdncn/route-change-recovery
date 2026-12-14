"""Project resource receipts and fail-closed cleanup selection (no mutation backend)."""

from .ledger import LedgerConflict
from .storage import json_sha256, publish_json, read_json, sync_directory
from .validation import array, enum, nullable, positive_count, shape, text


RESOURCE_KINDS = ("container", "network", "ovs_bridge", "ovs_port", "interface", "qdisc", "flow", "process")
_kind = enum(*RESOURCE_KINDS)
_live = shape(kind=_kind, locator=text, native_id=nullable(text), owner_token=nullable(text))
_owned = shape(kind=_kind, locator=text, native_id=text, owner_token=text)
_receipt = shape(receipt_version=enum(1), index=positive_count, resource=_owned)


def _key(obj):
    return obj["kind"], obj["locator"]


def _index(inventory):
    # None means collection did not succeed, not an inventory of zero objects.
    array(_live)(inventory, "verified inventory")
    by_locator, by_native = {}, {}
    for obj in inventory:
        key = _key(obj)
        native_key = obj["kind"], obj["native_id"]
        if key in by_locator or (native_key[1] is not None and native_key in by_native):
            raise LedgerConflict("ambiguous live resource identity: {!r}".format(key))
        by_locator[key] = obj
        if native_key[1] is not None:
            by_native[native_key] = key
    return by_locator, by_native


def assert_available(kind, locator, before):
    """Fail on *any* current occupant, including pre-existing project objects."""
    _kind(kind, "kind")
    text(locator, "locator")
    live, _ = _index(before)
    if (kind, locator) in live:
        raise LedgerConflict("resource locator already occupied: {!r}".format((kind, locator)))


class OwnershipLedger:
    """One attempt's immutable, verified creation receipts in creation order."""

    def __init__(self, attempts, attempt_id):
        self.attempts = attempts
        self.attempt_id = attempt_id
        self.owner_token = "trp:" + attempt_id
        self.path = attempts.attempt_directory(attempt_id) / "resources"
        self._context()

    def _context(self):
        self.attempts.lock.assert_held()
        claim = self.attempts._load_claim(self.attempts._claim_path(self.attempt_id))
        for path in (self.path.parent, self.path):
            if path.is_symlink():
                raise LedgerConflict("resource ledger path must not be a symlink: {}".format(path))
        return claim

    def _receipt_path(self, obj):
        return self.path / (json_sha256(list(_key(obj))) + ".json")

    def _receipts(self):
        receipts, native_ids = [], set()
        if not self.path.exists():
            return receipts
        if not self.path.is_dir():
            raise LedgerConflict("resource receipt directory is not a directory: {}".format(self.path))
        for path in self.path.glob("*.json"):
            if not path.is_file() or path.is_symlink():
                raise LedgerConflict("receipt must be a regular file: {}".format(path))
            entry = read_json(path)
            _receipt(entry, str(path))
            obj = entry["resource"]
            native_key = obj["kind"], obj["native_id"]
            if obj["owner_token"] != self.owner_token or path != self._receipt_path(obj) or native_key in native_ids:
                raise LedgerConflict("misbound or duplicate resource receipt: {}".format(path))
            native_ids.add(native_key)
            receipts.append(entry)
        receipts.sort(key=lambda entry: entry["index"])
        if any(entry["index"] != index for index, entry in enumerate(receipts, 1)):
            raise LedgerConflict("missing or duplicate resource receipt sequence")
        return receipts

    def record_created(self, resource, before, after):
        """Require pre-create absence and an independently verified post-create identity."""
        claim = self._context()
        if self.attempts._load_final(claim) is not None:
            raise LedgerConflict("cannot record creations for terminal attempts")
        _owned(resource, "created resource")
        kind, locator = _key(resource)
        native_key = kind, resource["native_id"]
        assert_available(kind, locator, before)
        _, previously_live = _index(before)
        live, _ = _index(after)
        if native_key in previously_live or resource["owner_token"] != self.owner_token or live.get((kind, locator)) != resource:
            raise LedgerConflict("creation or ownership could not be verified: {!r}".format((kind, locator)))
        entries = self._receipts()
        for entry in entries:
            obj = entry["resource"]
            if obj == resource:
                return obj
            if _key(obj) == (kind, locator) or (obj["kind"], obj["native_id"]) == native_key:
                raise LedgerConflict("resource generation collides with an existing receipt: {!r}".format((kind, locator)))
        self.path.mkdir(mode=0o700, exist_ok=True)
        sync_directory(self.path.parent)
        publish_json(self._receipt_path(resource), dict(receipt_version=1, index=len(entries) + 1, resource=resource))
        return resource

    def cleanup_candidates(self, inventory):
        """Return exact verified objects in reverse creation order; do not delete anything.

        The executor must subsequently recheck identity at deletion time while
        still holding the host lock. Any ambiguous observed resource halts the
        whole selection rather than returning a misleading partial plan.
        """
        self._context()
        entries = self._receipts()
        live, by_native = _index(inventory)
        recorded = {_key(entry["resource"]) for entry in entries}
        for key, obj in live.items():
            if obj["owner_token"] == self.owner_token and key not in recorded:
                raise LedgerConflict("live project object has no verified creation receipt: {!r}".format(key))
        candidates = []
        for entry in reversed(entries):
            obj = entry["resource"]
            key = _key(obj)
            actual = live.get(key)
            if actual is None:
                if (obj["kind"], obj["native_id"]) in by_native:
                    raise LedgerConflict("resource identity changed locator: {!r}".format(key))
                continue  # Independently verified absent; no action needed.
            if actual != obj:
                raise LedgerConflict("refusing ambiguous or replaced resource at {!r}".format(key))
            candidates.append(obj)
        return candidates
