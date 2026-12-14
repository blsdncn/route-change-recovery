"""Sweep v3 condition table and timing, shared by the planner and controller."""

MAIN = "sweep-v3"
QUAL = "sweep-v3-qual"
CAMPAIGNS = (MAIN, QUAL)
DELTAS = (1, 4, 16, 60, 130, 250)
STATIC_CASES = ("s20",) + tuple("s%d" % (20 + d) for d in DELTAS)
TRANSITIONS = {"n0": ("s20", "s20")}
for delta in DELTAS:
    long = "s%d" % (20 + delta)
    TRANSITIONS["du%d" % delta] = ("s20", long)
    TRANSITIONS["ud%d" % delta] = (long, "s20")
CASES = STATIC_CASES + tuple(TRANSITIONS)
# Download arm: one verified 40 MB file per run (trp/interop.py), every stack; pages: our three stacks.
DOWNLOAD, PAGELOAD = "bulk_interop", "pageload"
WORKLOADS = (DOWNLOAD, PAGELOAD)
MIGRATION_DEV = "migration-dev"
BINDINGS = ("none", "port", "addr_port")
MIGRATION_CASES = ("s20", "s36", "s150", "n0", "du16", "ud16", "du130", "ud130")
MIGRATION_STACKS = ("tcp_tls", "quic_go", "neqo", "picoquic", "ngtcp2")
# PROVISIONAL (MIG-TCP): tcp_tls no-body-progress deadline for every migration cell, statics included.
# Functional qualification replaces it. The adapter retries only when this flag is passed.
MIGRATION_TCP_NO_PROGRESS_DEADLINE_MS = 3000


def migration_binding(path_case, update_mode, binding):
    if (path_case not in MIGRATION_CASES or (path_case, update_mode) != condition(path_case) or binding not in BINDINGS
            or (path_case in STATIC_CASES and binding != "none")):
        raise ValueError("invalid migration dev condition: %s / %s / %s" % (path_case, update_mode, binding))
    return binding


DOWNLOAD_STACKS = ("tcp_tls", "quic_go", "ngtcp2", "neqo", "picoquic", "quiche_interop", "mvfst_interop")
QUAL_CASES = ("s20", "s150", "du130", "ud130")
QUAL_DOWNLOAD_CASES = ("s20", "du130")  # one block: readiness, lead-in shift, parity (qual plan)
QUAL_WORKLOADS = (DOWNLOAD, DOWNLOAD + "_lead6", "pageload", "pageload_lead6",
                  "pageload_p3", "pageload_p3_lead6")
STANDARD_LEADIN_NS = 20_000_000_000
CAPTURE_BYTES = 8_512_048  # 2 * (24 + 38,000 * (16 + 96))
# Interop images also keep one gzip archive per role (logs, qlog, keylog); qlog carries the loss
# counters. Both archives measured 1.6-11.0 MB per run (VPS smoke: quiche-interop 9.7 MB at its
# image's RUST_LOG=trace; laptop smoke: ngtcp2 S-150 11.0 MB); 16 MB leaves ~46% headroom.
INTEROP_LOG_BYTES = 16_000_000
RUN_STORAGE_BYTES = {DOWNLOAD: 2_500_000 + CAPTURE_BYTES + INTEROP_LOG_BYTES,
                     PAGELOAD: 2_500_000 + CAPTURE_BYTES}
TRANSIENT_BYTES = 512 * 1024 ** 2  # Controller scratch, fixtures and copy headroom.
GUEST_RESERVE_BYTES = 3 * 1024 ** 3


def check_space(plan, destination):
    import shutil
    while not destination.exists():
        destination = destination.parent
    need = plan["estimates"]["planned"]["storage_bytes"] + TRANSIENT_BYTES + GUEST_RESERVE_BYTES
    free = shutil.disk_usage(str(destination)).free
    if free < need:
        runs = {}
        for run in plan["order"]:
            runs[run["cell"]["workload"]] = runs.get(run["cell"]["workload"], 0) + 1
        by_workload = ", ".join("{} {} x {}".format(w, n, RUN_STORAGE_BYTES[base_workload(w)])
                                for w, n in sorted(runs.items()))
        raise ValueError("Sweep v3 needs {} free bytes for {} planned runs ({}); {} available at {}".format(
            need, len(plan["order"]), by_workload, free, destination))
    return need


def check_images(config, resolve_image_id):
    """Every pinned interop endpoint image must be on the guest before a long campaign starts."""
    from .fairness import load_spec
    from .interop import SPEC
    spec = load_spec(SPEC)["stacks"]
    for stack in config["sweep"]["stacks_by_workload"][DOWNLOAD]:
        if stack in spec:
            for pinned in {spec[stack][role]["image"]: spec[stack][role] for role in ("client", "server")}.values():
                actual = resolve_image_id(pinned["image"])
                if actual != pinned["image_id"]:
                    raise ValueError("{} image {} has ID {}, spec pins {}".format(
                        stack, pinned["image"], actual, pinned["image_id"]))


def condition(case):
    return case, "static_b" if case in STATIC_CASES else "update_no_interruption"


def base_workload(workload):
    return workload.replace("_p3", "").replace("_lead6", "")


def stacks(config, case, workload):
    work = base_workload(workload)
    if config["campaign_id"] == QUAL and work == DOWNLOAD and case not in QUAL_DOWNLOAD_CASES:
        return []
    return config["sweep"]["stacks_by_workload"][work]


def options(campaign, workload, settings):
    from .leadin import SHORT_LEADIN_NS
    if settings is None:
        raise ValueError("Sweep v3 requires bound settings from the guest dev launcher")
    if campaign == QUAL:
        return (SHORT_LEADIN_NS if workload.endswith("_lead6") else STANDARD_LEADIN_NS,
                "_p3" in workload)
    return settings["lead_in_ns"], settings["reactive_p3"] and workload == PAGELOAD


def paths(template, case):
    source, dest = TRANSITIONS.get(case, (case, None))
    # Labels are RTT ms, as in design v2 (s20 = 5 ms, s150 = 37.5 ms per hop): four hop traversals.
    path = lambda static: dict(template, hop_delay_ms=int(static[1:]) / 4)
    return dict(a=path(source), b=path(dest) if dest else None)


def cost(campaign, workload, settings):
    lead, reactive = options(campaign, workload, settings)
    # Download: latest switch 9 s + 30 s horizon, plus 2 s to archive role logs after teardown.
    # Page absolute horizon 36 s (32 s for P0–P3).
    # Two seconds drain grace, plus two seconds for the bounded capture tail.
    work = base_workload(workload)
    horizon = 39 + 2 if work == DOWNLOAD else 32 if reactive else 36
    return dict(runtime_s=lead // 10**9 + horizon + 4, storage_bytes=RUN_STORAGE_BYTES[work])
