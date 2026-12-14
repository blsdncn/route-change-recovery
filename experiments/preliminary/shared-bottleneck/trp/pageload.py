"""Deterministic page-load workload: draw algorithm ``trp-pageload-v1``.

Page template from ``docs/workload_pageload_spec.md`` §3.1 (desktop median,
single origin): 71 objects, about 2.03 MB per page. Four instances (seeds 0-3)
are generated once; every stack and block uses the same instances. Within a
run, page slot k uses instance ``(block_seq + k - 3) % 4``, so the target page
P3 always uses instance ``block_seq % 4``. Paths are prefixed by page slot
(``/p/<k>/...``), so loopback may map every slot to one instance without path
collisions.

Within a type, sizes follow the SURGE shape with HTTP Archive magnitudes: the
type total is split by weights ``w_i ~ lognormal(0, sigma=2.0)``, floored at
256 B. Object bytes follow the attempt content rule (bytes 0..255 repeated),
so ``pilot_attempt.write_objects`` materializes the catalog with matching
SHA-256 digests.
"""

import hashlib
import json
import random

KB = 1024

DRAW_ALGORITHM = (
    "trp-pageload-v1: 4 instances seeds 0-3; type totals split by "
    "w_i ~ lognormal(0, sigma=2.0) floored at 256 B; image pool of 18 "
    "totalling 1058 KB shuffled 12 into W1 and 6 into W2; frame "
    "U[1, 20] KB; single origin, one connection"
)

INSTANCE_SEEDS = (0, 1, 2, 3)
# sha256 of json.dumps(generate_all_instances(), sort_keys=True). Python keeps
# random() stable per seed but not lognormvariate/shuffle/uniform across
# versions, so a host whose draw differs must fail instead of changing pages.
INSTANCES_SHA256 = "64251bf39444d8252f9ec489e8417776e9b768c0a0dd906ae51112edc5141a03"
PAGE_IDS = tuple("P{}".format(k) for k in range(7))
PAGE_INTERVAL_NS = 4_000_000_000
TARGET_PAGE_INDEX = 3
TARGET_PAGE_OFFSET_NS = TARGET_PAGE_INDEX * PAGE_INTERVAL_NS
OBJECT_TIMEOUT_NS = 10_000_000_000
READINESS_END_OFFSET_NS = 26_000_000_000
PLAN_OBSERVATION_END_NS = 36_000_000_000
PROGRESS_INTERVAL_NS = 1_000_000

TYPE_TOTALS = {
    "html": 22 * KB,
    "css": 82 * KB,
    "js": 697 * KB,
    "image": 1058 * KB,
    "font": 139 * KB,
    "other": 30 * KB,
}
# (type, count) per wave. The image pool is drawn once (18 files) then split.
WAVE_LAYOUT = {
    "W0": [("html", 1)],
    "W1": [("css", 8), ("js", 24), ("image", 12)],
    "W2": [("font", 4), ("image", 6), ("frame", 1), ("other", 15)],
}
WAVE_ORDER = ("W0", "W1", "W2")
OBJECT_TYPES = ("html", "css", "js", "image", "font", "frame", "other")
W2_BARRIER = {"after_wave": "W1", "types": ["css", "js"]}


def _pattern_digest(size):
    return hashlib.sha256((bytes(range(256)) * (size // 256 + 1))[:size]).hexdigest()


def _split_total(rng, total, count, floor=256):
    """Split ``total`` bytes into ``count`` parts by lognormal(0, 2.0) weights."""
    weights = [rng.lognormvariate(0, 2.0) for _ in range(count)]
    whole = sum(weights)
    return [max(floor, int(round(total * w / whole))) for w in weights]


def generate_instance(seed):
    """Draw one 71-object page instance; returns a list of object dicts.

    Each dict has ``type``, ``wave``, ``name`` (unique within the instance),
    ``bytes`` and ``sha256``. Paths are assigned per page slot by
    :func:`build_page`, so the same instance can back any slot.
    """
    rng = random.Random(seed)
    image_sizes = _split_total(rng, TYPE_TOTALS["image"], 18)
    rng.shuffle(image_sizes)
    w1_images = image_sizes[:12]
    w2_images = image_sizes[12:]
    objects = []
    counters = {}
    for wave in WAVE_ORDER:
        for kind, count in WAVE_LAYOUT[wave]:
            if kind == "image":
                sizes = w1_images if wave == "W1" else w2_images
            elif kind == "frame":
                sizes = [int(round(rng.uniform(1 * KB, 20 * KB)))]
            else:
                sizes = _split_total(rng, TYPE_TOTALS[kind], count)
            assert len(sizes) == count, (wave, kind, len(sizes))
            for size in sizes:
                counters[kind] = counters.get(kind, 0) + 1
                name = "{}{:02d}".format(kind, counters[kind])
                objects.append(dict(type=kind, wave=wave, name=name, bytes=size,
                                    sha256=_pattern_digest(size)))
    assert len(objects) == 71, len(objects)
    return objects


def generate_all_instances():
    """Return the four fixed page instances keyed by seed (0..3), checked against the pin."""
    instances = {seed: generate_instance(seed) for seed in INSTANCE_SEEDS}
    digest = hashlib.sha256(json.dumps(instances, sort_keys=True).encode("ascii")).hexdigest()
    if digest != INSTANCES_SHA256:
        raise RuntimeError("trp-pageload-v1 instances drifted on this Python ({}); refusing to build plans"
                           .format(digest))
    return instances


def build_page(slot, instance, page_interval_ns=PAGE_INTERVAL_NS):
    """Bind an instance to a page slot; returns one plan ``pages`` entry.

    ``slot`` is the page index 0..6 (page_id ``P<slot>``); paths embed the
    slot so slots never collide even when they share an instance.
    """
    waves = []
    for wave in WAVE_ORDER:
        members = [obj for obj in instance if obj["wave"] == wave]
        wave_objects = []
        for obj in members:
            object_id = "p{}-{}{}".format(slot, wave.lower(), obj["name"])
            wave_objects.append(dict(
                object_id=object_id,
                path="/p/{}/{}/{}".format(slot, wave.lower(), obj["name"]),
                bytes=obj["bytes"], sha256=obj["sha256"], type=obj["type"]))
        entry = {"wave": wave, "barrier": dict(W2_BARRIER) if wave == "W2" else None,
                 "objects": wave_objects}
        waves.append(entry)
    return {"page_id": "P{}".format(slot),
            "start_offset_ns": slot * page_interval_ns,
            "waves": waves}


def instance_for_slot(block_seq, slot):
    """Instance index for page slot; P3 always maps to ``block_seq % 4``."""
    return (block_seq + slot - TARGET_PAGE_INDEX) % len(INSTANCE_SEEDS)


def pageload_phi(workload_seed):
    """One switch fraction φ ~ U[0.1, 0.9] for all page-load cells in a block."""
    key = "design-v2:switch:{}:pageload".format(workload_seed).encode("ascii")
    draw = int.from_bytes(hashlib.sha256(key).digest()[:8], "big")
    return 0.1 + 0.8 * (draw / float(1 << 64))


def pageload_switch_delay_ns(workload_seed, median_plt_ns):
    """Readiness-relative switch offset: 12 s + φ * the config-pinned L."""
    return TARGET_PAGE_OFFSET_NS + int(round(pageload_phi(workload_seed) * median_plt_ns))


def build_pageload_plan(identity, workload_seed, block_seq, monotonic_origin_ns,
                        start_offset_ns=500_000_000,
                        observation_end_offset_ns=PLAN_OBSERVATION_END_NS,
                        connect_timeout_ns=1_500_000_000,
                        object_timeout_ns=OBJECT_TIMEOUT_NS,
                        readiness_end_offset_ns=READINESS_END_OFFSET_NS,
                        page_interval_ns=PAGE_INTERVAL_NS,
                        page_slots=range(7),
                        fixed_instance_seed=None):
    """Build a complete adapter-contract v1 ``pageload`` workload plan.

    ``block_seq`` is the zero-based block index (P3 uses instance
    ``block_seq % 4``). ``page_slots`` may be a P0-anchored prefix for
    loopback; campaign plans always carry all 7 slots.
    """
    slots = list(page_slots)
    assert slots == list(range(len(slots))) and 1 <= len(slots) <= 7, slots
    instances = generate_all_instances()
    pages, catalog, dispatch_order = [], {}, []
    for slot in slots:
        seed = fixed_instance_seed if fixed_instance_seed is not None else INSTANCE_SEEDS[instance_for_slot(block_seq, slot)]
        page = build_page(slot, instances[seed], page_interval_ns=page_interval_ns)
        pages.append(page)
        for wave in page["waves"]:
            for obj in wave["objects"]:
                assert obj["object_id"] not in catalog, obj["object_id"]
                catalog[obj["object_id"]] = {key: obj[key] for key in ("path", "bytes", "sha256")}
                dispatch_order.append(obj["object_id"])
    return dict(
        identity=dict(identity),
        workload="pageload",
        session_count=1,
        monotonic_origin_ns=monotonic_origin_ns,
        start_offset_ns=start_offset_ns,
        observation_end_offset_ns=observation_end_offset_ns,
        connect_timeout_ns=connect_timeout_ns,
        request_timeout_ns=object_timeout_ns,
        progress_interval_ns=PROGRESS_INTERVAL_NS,
        seed=workload_seed,
        draw_algorithm=DRAW_ALGORITHM,
        phase_distribution=("single session s0 phase 0; pages open-loop from "
                            "readiness at +k*4 s per adapter_contract pageload"),
        think_distribution="fixed 0 ns (pageload: barrier-driven)",
        objects=catalog,
        sessions=[dict(session_id="s0", phase_ns=0, requests=dispatch_order,
                       think_times_ns=[0] * (len(dispatch_order) - 1))],
        pages=pages,
        object_timeout_ns=object_timeout_ns,
        readiness_end_offset_ns=readiness_end_offset_ns,
    )


def iter_page_objects(plan):
    """Yield ``(page, wave, object)`` triples in plan dispatch order."""
    for page in plan["pages"]:
        for wave in page["waves"]:
            for obj in wave["objects"]:
                yield page, wave, obj


def validate_pageload_plan(plan, path="plan"):
    """Deep-check a pageload plan beyond the base workload shape."""
    from .validation import array, count, enum, ident, nullable, positive_count, require, sha256, shape, text
    _barrier = shape(after_wave=enum(*WAVE_ORDER), types=array(enum(*OBJECT_TYPES), 1))
    _object = shape(object_id=ident, path=text, bytes=positive_count, sha256=sha256, type=enum(*OBJECT_TYPES))
    _wave = shape(wave=enum(*WAVE_ORDER), barrier=nullable(_barrier), objects=array(_object, 1))
    _page = shape(page_id=ident, start_offset_ns=count, waves=array(_wave, 3))
    require(plan["workload"] == "pageload", path + ".workload", "expected pageload")
    require(plan["session_count"] == 1 and len(plan["sessions"]) == 1, path, "pageload uses one session")
    array(_page, 1)(plan["pages"], path + ".pages")
    require(len(plan["pages"]) <= 7, path + ".pages", "at most 7 pages (P0..P6)")
    require([p["page_id"] for p in plan["pages"]] ==
            ["P{}".format(k) for k in range(len(plan["pages"]))], path + ".pages",
            "pages must be the P0-anchored prefix P0..Pk")
    positive_count(plan["object_timeout_ns"], path + ".object_timeout_ns")
    positive_count(plan["readiness_end_offset_ns"], path + ".readiness_end_offset_ns")
    prev_start = None
    seen = {}
    for idx, page in enumerate(plan["pages"]):
        if idx == 0:
            require(page["start_offset_ns"] == 0, path + ".pages[0].start_offset_ns",
                    "P0 must have start_offset_ns == 0")
        else:
            require(page["start_offset_ns"] >= prev_start,
                    path + ".pages[{}].start_offset_ns".format(idx),
                    "page start_offset_ns must be non-decreasing")
        prev_start = page["start_offset_ns"]
        require([w["wave"] for w in page["waves"]] == list(WAVE_ORDER),
                path + ".pages.waves", "waves must be W0, W1, W2 in order")
        by_wave = {w["wave"]: w for w in page["waves"]}
        require(by_wave["W0"]["barrier"] is None and by_wave["W1"]["barrier"] is None,
                path + ".pages.waves", "only W2 carries a barrier")
        require(by_wave["W2"]["barrier"] == W2_BARRIER, path + ".pages.waves", "W2 barrier must be CSS+JS of W1")
        for wave in page["waves"]:
            for obj in wave["objects"]:
                require(obj["object_id"] not in seen, path + ".pages", "duplicate object_id")
                seen[obj["object_id"]] = (page["page_id"], wave["wave"])
                require(plan["objects"].get(obj["object_id"]) == {
                    "path": obj["path"], "bytes": obj["bytes"], "sha256": obj["sha256"]},
                    path + ".objects", "catalog must match pages")
    require(set(plan["objects"]) == set(seen), path + ".objects", "catalog must not contain unreferenced objects")
    session = plan["sessions"][0]
    require(session["requests"] == [obj["object_id"] for _, _, obj in iter_page_objects(plan)],
            path + ".sessions.requests", "session must list every object in dispatch order")
    require(session["think_times_ns"] == [0] * (len(session["requests"]) - 1),
            path + ".sessions.think_times_ns", "pageload gaps are all zero")
    return plan
