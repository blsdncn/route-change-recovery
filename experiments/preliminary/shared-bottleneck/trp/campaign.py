"""Explicit campaign input and a pure, deterministic plan builder (spec §§6.7–6.8)."""

import hashlib
from itertools import product

from .schema import (
    ALL_PATH_CASES, CALIBRATION_PATH_CASES, CORE_WORKLOADS, DESIGN_V2_PATH_CASES, DESTINATIONS, MODES, PATH_CASES, STACKS,
    V2_STATIC_CASES, V2_UPDATE_CASES, WORKLOADS,
    cell_id, condition_id, validate_condition, validate_path_params,
)
from .storage import encode, json_sha256, read_json
from .validation import (
    array, boolean, count, enum, ident, mapping, nullable, positive, positive_count, relative_path, require,
    sha256, shape, text,
)

CONFIG_VERSION = 1
PLAN_VERSION = 1
UPDATE_MODES = MODES[2:]
ORDER_ALGORITHM = "sha256-cell-rank-v1"
MAX_ADDITIONAL_ATTEMPTS = 2
MECH_CAMPAIGN = "mech-followup-v1"
CALIBRATION_CAMPAIGN = "calibration-v1"
DESIGN_V2_CAMPAIGN = "design-v2"
VM_FINGERPRINT_CAMPAIGN = "vm-fingerprint-v1"
# Design v2 (docs/design_v2.md §§3-4, symmetric pairs): each pair uses the same
# two path settings in both directions and shares its static controls.
# Shared-bottleneck (S) cells change delay only; per-path (D) cells change
# capacity or congestion. N0 re-installs the same route (A == B).
V2_STATIC_S_MODE = ("s20", "s150")
V2_UPDATE_S_MODE = ("n0", "du", "dd")
V2_TRANSITIONS = {
    # update_case: (A_static_case, B_static_case).
    "n0": ("s20", "s20"),
    "du": ("s20", "s150"),
    "dd": ("s150", "s20"),
    "cu": ("d20", "d40"),
    "cd": ("d40", "d20"),
    "c3": ("d20_cbr", "d20"),
}
# Statics that carry the pinned 10 Mbit/s competitor on path A (C3's source).
V2_CBR_CASES = ("d20_cbr", "c3")
# Delay-only cells (N0, DU, DD, S-20, S-150): pageload replaces sparse here (O37).
V2_SPARSE_CONDITIONS = {("n0", "update_no_interruption"), ("du", "update_no_interruption"),
                        ("dd", "update_no_interruption"), ("s20", "static_b"), ("s150", "static_b")}
V2_PAGELOAD_CONDITIONS = V2_SPARSE_CONDITIONS
V2_WORKLOADS = ("bulk", "pageload")
V2_CONDITIONS = (tuple(sorted((case, "update_no_interruption") for case in V2_UPDATE_CASES
                              if case not in ("cu", "c3")))
                 + tuple(sorted((case, "static_b") for case in V2_STATIC_CASES if case != "d20_cbr")))
_QUIC_STACKS = ("quiche", "mvfst")
_MECH_CONDITION = ("higher_rtt", "update_with_interruption")
_FULL_CONDITIONS = {("source", "static_a")} | set(product(DESTINATIONS, MODES[1:]))
_condition = shape(path_case=enum(*ALL_PATH_CASES), update_mode=enum(*MODES))
_cost = shape(runtime_s=positive_count, storage_bytes=count)
_stall_detector = shape(enabled=boolean, max_oversleep_ms=positive)


def _design_path(value, path):
    # The runner hashes these local inputs relative to the config; allow sibling source trees.
    text(value, path)
    while value.startswith("../"):
        value = value[3:]
    relative_path(value, path)


_design_input = nullable(shape(path=_design_path, sha256=sha256))
_CONFIG_FIELDS = dict(
    config_version=enum(CONFIG_VERSION), campaign_id=ident, design_version=ident,
    purpose=enum("qualification", "collection", "dev", "preregistered_dev"), stacks=array(enum(*STACKS), 1),
    workloads=array(enum(*WORKLOADS), 1), conditions=array(_condition, 1),
    paths=shape(a=validate_path_params, b=shape(**dict.fromkeys(DESTINATIONS, validate_path_params))),
    intentional_interruption_ms=positive,
    equivalent_static_b_reuse=nullable(shape(rationale=text, calibration_evidence=array(relative_path, 1))),
    order_seed=count, repetitions=positive_count, workload_seeds=array(count, 1),
    costs=mapping(_cost), campaign_overhead=shape(runtime_s=count, storage_bytes=count),
    max_infrastructure_retries=enum(*range(MAX_ADDITIONAL_ATTEMPTS + 1)),
    # The runner verifies these contents before mutation; the planner only checks their declarations.
    design_inputs=shape(workload_spec=_design_input, analysis_spec=_design_input, environment_lock=_design_input),
)
# Design v2 keeps the schema-required legacy `paths` trio (Gate B compatible
# values) and carries the real per-static parameters in `v2_paths`, the same
# pattern calibration uses with `calibration_paths`.


def v2_topology_mode(path_case):
    """Shared (S) versus per-path (D) bottleneck for a design-v2 path case."""
    if path_case in V2_STATIC_S_MODE + V2_UPDATE_S_MODE:
        return "S"
    if path_case in DESIGN_V2_PATH_CASES:
        return "D"
    raise ValueError("not a design-v2 path case: %r" % (path_case,))


# Time-bounded bulk (design v2 §5): the switch is uniform in [6, 9) s per run,
# seeded per block; the horizon is switch + 12 s (bulk) or switch + 6 s (sparse).
V2_SWITCH_MIN_NS = 6000000000
V2_SWITCH_SPAN_NS = 3000000000
V2_BULK_POST_SWITCH_NS = 12000000000
V2_SPARSE_POST_SWITCH_NS = 6000000000
# Backlogged to the horizon by construction: one flow alone at the fastest
# shaped rate (40 Mbit/s) for the latest horizon (9 + 12 s) moves 105 MB, so a
# 25 % margin keeps every flow unfinished at the stop. The served object is
# deleted after each attempt (peak disk ~131 MB, not retained).
V2_MAX_RATE_MBPS = 40
V2_BULK_BYTES = int(V2_MAX_RATE_MBPS * 125000
                    * (V2_SWITCH_MIN_NS + V2_SWITCH_SPAN_NS + V2_BULK_POST_SWITCH_NS) // 1000000000 * 1.25)


def v2_switch_offset_ns(workload_seed, workload, path_case):
    """Seeded switch time, uniform in [6, 9) s (design v2 §5).

    Keyed by block seed, workload and condition but not by stack, so the three
    stacks of one block switch at the same phase (paired comparison).
    """
    key = "design-v2:switch:{}:{}:{}".format(workload_seed, workload, path_case).encode()
    draw = int.from_bytes(hashlib.sha256(key).digest()[:8], "big")
    return V2_SWITCH_MIN_NS + (draw * V2_SWITCH_SPAN_NS >> 64)


def _unique(values, path):
    require(len(values) == len(set(values)), path, "duplicate values")


def _validate_path_cases(config):
    paths = config["paths"]
    a, destinations = paths["a"], paths["b"]
    require(destinations["equivalent"] == a, "config.paths.b.equivalent",
            "nominal settings, including queues, must match A; measure equivalence separately")
    for case in ("lower_capacity", "higher_rtt"):
        b = destinations[case]
        path = "config.paths.b." + case
        require(all(a[key] == b[key] for key in ("queue_policy", "qdisc_hierarchy")), path,
                "queue policy/hierarchy must match A (limits may depend on the policy)")
        if case == "lower_capacity":
            require(b["forward_mbps"] < a["forward_mbps"] and b["reverse_mbps"] <= a["reverse_mbps"]
                    and b["hop_delay_ms"] == a["hop_delay_ms"], path,
                    "forward capacity must be lower, reverse capacity no higher, nominal delay unchanged")
        else:
            require(all(b[k] == a[k] for k in ("forward_mbps", "reverse_mbps"))
                    and b["hop_delay_ms"] > a["hop_delay_ms"], path,
                    "nominal delay must be higher with both capacities unchanged")


def _cell_stacks(config, path_case, workload):
    if config["campaign_id"] == VM_FINGERPRINT_CAMPAIGN and (path_case == "source") != (workload == "bulk"):
        return []
    if config["campaign_id"] == CALIBRATION_CAMPAIGN and path_case.endswith("_qlog"):
        return [s for s in config["stacks"] if s in _QUIC_STACKS]
    return config["stacks"]


def _validate_v2_paths(config):
    """Per-static parameters for design v2: byte queues sized as 20 ms of drain."""
    paths = config["v2_paths"]
    require(set(paths) == set(V2_STATIC_CASES), "config.v2_paths",
            "v2_paths must hold exactly the v2 static cases")
    for case, params in paths.items():
        path = "config.v2_paths." + case
        require(list(params["qdisc_hierarchy"]) == ["htb", "netem", "bfifo"], path,
                "v2 uses htb (rate) plus netem (delay, never drops) plus a byte-limited bfifo")
        require(params["forward_mbps"] == params["reverse_mbps"] <= V2_MAX_RATE_MBPS, path,
                "v2 paths shape both directions at one rate (one 20 ms byte limit), at most 40 Mbit/s")
        require(params["queue_limit_packets"] is None and params["queue_limit_bytes"] is not None, path,
                "v2 queues are byte-limited (20 ms of drain at the shaped rate)")
        expect_bytes = int(round(params["forward_mbps"] * 1000000 / 8 * 0.02))
        require(params["queue_limit_bytes"] == expect_bytes, path,
                "byte limit must be 20 ms of drain at the shaped forward rate")
        require(params["queue_policy"] == ("shared_bytes_20ms" if v2_topology_mode(case) == "S"
                                            else "per_path_bytes_20ms"), path,
                "queue policy must name the shared versus per-path bottleneck")
    for case in V2_STATIC_S_MODE:
        # Mode S has one shared queue: every S path must agree on rate and queue.
        require((paths[case]["forward_mbps"], paths[case]["queue_limit_bytes"])
                == (paths["s20"]["forward_mbps"], paths["s20"]["queue_limit_bytes"]),
                "config.v2_paths." + case, "mode S paths differ only in delay")


def validate_config(config):
    is_cal = isinstance(config, dict) and config.get("campaign_id") == CALIBRATION_CAMPAIGN
    is_v2 = isinstance(config, dict) and config.get("campaign_id") == DESIGN_V2_CAMPAIGN
    has_v2_paths = isinstance(config, dict) and "v2_paths" in config
    fields = dict(_CONFIG_FIELDS)
    if is_cal:
        fields["calibration_paths"] = mapping(validate_path_params)
    if is_v2 or has_v2_paths:
        fields["v2_paths"] = mapping(validate_path_params)
        fields["setup_allowance_ns"] = positive_count
        if "pageload" in config.get("workloads", []):
            fields["pageload_s20_median_plt_ns"] = shape(**dict.fromkeys(STACKS, positive_count))
    if isinstance(config, dict) and "stall_detector" in config:
        fields["stall_detector"] = _stall_detector
    shape(**fields)(config, "config")
    for key in ("stacks", "workloads", "workload_seeds"):
        _unique(config[key], "config." + key)
    require(len(config["workload_seeds"]) == config["repetitions"], "config.workload_seeds",
            "supply one distinct matched workload seed per repetition/block")
    if is_v2 or has_v2_paths:
        _validate_v2_paths(config)
    else:
        _validate_path_cases(config)
    conditions = []
    for index, item in enumerate(config["conditions"]):
        case, mode = item["path_case"], item["update_mode"]
        validate_condition(case, mode, "config.conditions[{}]".format(index))
        conditions.append((case, mode))
    _unique(conditions, "config.conditions")
    conditions = set(conditions)
    reuse = config["equivalent_static_b_reuse"] is not None
    if config["purpose"] in ("dev", "preregistered_dev"):
        require(all(case in PATH_CASES or case in DESIGN_V2_PATH_CASES for case, _ in conditions),
                "config.conditions", "dev campaigns use standard or design-v2 path cases")
    elif config["campaign_id"] == MECH_CAMPAIGN:
        require(config["purpose"] == "qualification" and conditions == {_MECH_CONDITION} and not reuse,
                "config.conditions", "mechanism follow-up is qualification-only with one interrupted condition")
    elif config["campaign_id"] == VM_FINGERPRINT_CAMPAIGN:
        require(config["purpose"] == "qualification" and not reuse and
                set(config["stacks"]) == set(STACKS) and set(config["workloads"]) == set(CORE_WORKLOADS) and
                conditions == {("source", "static_a"), ("higher_rtt", "static_b"), _MECH_CONDITION},
                "config.conditions", "VM fingerprint requires all stacks, bulk A and sparse higher-RTT B/update")
    elif config["campaign_id"] == CALIBRATION_CAMPAIGN:
        require(config["purpose"] == "qualification" and not reuse and config["workloads"] == ["bulk"],
                "config", "calibration is qualification-only, bulk-only, without static-B reuse")
        require(all(case in CALIBRATION_PATH_CASES and mode == "static_a" for case, mode in conditions),
                "config.conditions", "calibration uses static_a calibration path cases only")
        cal_cases = {case for case, _ in conditions}
        require(set(config["calibration_paths"]) == cal_cases, "config.calibration_paths",
                "calibration_paths must match configured calibration path cases")
    elif is_v2:
        require(config["purpose"] == "collection" and not reuse
                and set(config["stacks"]) == set(STACKS)
                and set(config["workloads"]) in (set(V2_WORKLOADS), set(CORE_WORKLOADS)), "config",
                "design v2 runs all three stacks and bulk + pageload as a collection")
        require(conditions == set(V2_CONDITIONS), "config.conditions",
                "design v2 needs the four O46 updates and four static controls")
        for case, mode in conditions:
            if mode in UPDATE_MODES:
                a_static, b_static = V2_TRANSITIONS[case]
                for static in (a_static, b_static):
                    require((static, "static_b") in conditions, "config.conditions",
                            "missing static control " + static + " for " + case)
    else:
        require(all(case in PATH_CASES for case, _ in conditions), "config.conditions",
                "calibration path cases are restricted to " + CALIBRATION_CAMPAIGN)
        require(("source", "static_a") in conditions, "config.conditions", "a single source static-A control is required")
        if reuse:
            require(("equivalent", "static_b") not in conditions and
                    any(("equivalent", mode) in conditions for mode in UPDATE_MODES),
                    "config.equivalent_static_b_reuse", "reuse replaces static equivalent-B for equivalent updates only")
        for case, mode in conditions:
            if mode in UPDATE_MODES and not (case == "equivalent" and reuse):
                require((case, "static_b") in conditions, "config.conditions", "missing static B control for " + case)
    if config["purpose"] == "collection" and not is_v2:
        expected = _FULL_CONDITIONS - ({("equivalent", "static_b")} if reuse else set())
        require(conditions == expected and set(config["stacks"]) == set(STACKS)
                and set(config["workloads"]) == set(CORE_WORKLOADS), "config.conditions",
                "core collection needs all three stacks, both workloads and the full §6.7 matrix")
        require(all(ref is not None for ref in config["design_inputs"].values()), "config.design_inputs",
                "declare hashed workload, analysis and environment inputs for collection")
    if is_v2:
        # No frozen analysis config exists yet (a later task): the workload and
        # environment pins are required, while the analysis binding must be the
        # clearly marked placeholder the config names.
        require(config["design_inputs"]["workload_spec"] is not None
                and config["design_inputs"]["environment_lock"] is not None, "config.design_inputs",
                "declare hashed workload and environment inputs for collection")
        analysis = config["design_inputs"]["analysis_spec"]
        require(analysis is not None and "placeholder" in analysis["path"], "config.design_inputs",
                "design v2 has no frozen analysis config yet; bind the marked placeholder")
    expected_costs = {cell_id(stack, work, case, mode)
                      for work, (case, mode) in product(config["workloads"], conditions)
                      if not is_v2 or work == "bulk" or (case, mode) in V2_PAGELOAD_CONDITIONS
                      for stack in _cell_stacks(config, case, work)}
    actual_costs = config["costs"].keys()
    require(expected_costs == actual_costs, "config.costs", "missing {}; unknown {}".format(
        sorted(expected_costs - actual_costs), sorted(actual_costs - expected_costs)))
    return config


def load_config(path):
    return validate_config(read_json(path))


def _mutations(mode):
    common = [
        "Use only preflight-cleared, independently verified project-owned containers, bridges and veth links",
        "Apply traffic shaping and experiment settings only within the owned fabric",
    ]
    if mode in ("static_a", "static_b"):
        action = "Install Path {} forwarding; record a pseudo-event without rerouting".format(mode[-1].upper())
    elif mode == "update_no_interruption":
        action = "Start on A; update forwarding to B after readiness with no intentional gap"
    else:
        action = "Start on A; introduce the configured interruption after readiness, then forward on B"
    return common + [action, "Stop owned instrumentation/endpoints and verify scoped teardown"]


def _v2_mutations(case, mode):
    common = [
        "Use only preflight-cleared, independently verified project-owned containers, bridges and veth links",
        "Apply traffic shaping and experiment settings only within the owned fabric",
    ]
    if mode in ("static_a", "static_b"):
        action = ("Install Path {} forwarding (mode {} bottleneck); record a pseudo-event "
                  "without rerouting").format(case.upper(), v2_topology_mode(case))
    elif case == "n0":
        action = ("Re-install the same A route with a new rule cookie at the seeded switch time "
                  "(mode S null control)")
    else:
        a_static, b_static = V2_TRANSITIONS[case]
        action = ("Start on A ({}); switch forwarding to B ({}) at the seeded origin-relative "
                  "switch time with no intentional gap").format(a_static.upper(), b_static.upper())
    return common + [action, "Stop owned instrumentation/endpoints and verify scoped teardown"]


def _enumerate_cells(config):
    cells = []
    cal_paths = config.get("calibration_paths") or {}
    is_v2 = config.get("campaign_id") == DESIGN_V2_CAMPAIGN
    v2_paths = config.get("v2_paths") or {}
    present = {(c["path_case"], c["update_mode"]) for c in config["conditions"]}
    for stack, workload, condition in product(config["stacks"], config["workloads"], config["conditions"]):
        case, mode = condition["path_case"], condition["update_mode"]
        if stack not in _cell_stacks(config, case, workload):
            continue
        if is_v2 and workload in ("sparse", "pageload") and (case, mode) not in V2_PAGELOAD_CONDITIONS:
            # Delay-only cells (design §4, O37).
            continue
        cid = cell_id(stack, workload, case, mode)
        controls = {}
        if mode in UPDATE_MODES and config["campaign_id"] != MECH_CAMPAIGN:
            if is_v2:
                a_static, b_static = V2_TRANSITIONS[case]
                controls["source"] = cell_id(stack, workload, a_static, "static_b")
                controls["destination"] = cell_id(stack, workload, b_static, "static_b")
            else:
                if ("source", "static_a") in present and stack in _cell_stacks(config, "source", workload):
                    controls["source"] = cell_id(stack, workload, "source", "static_a")
                reuse = case == "equivalent" and config["equivalent_static_b_reuse"] is not None
                if reuse and "source" in controls:
                    controls["destination"] = controls["source"]
                elif (case, "static_b") in present and stack in _cell_stacks(config, case, workload):
                    controls["destination"] = cell_id(stack, workload, case, "static_b")
        if is_v2 or (case in DESIGN_V2_PATH_CASES and v2_paths):
            if mode in UPDATE_MODES:
                a_static, b_static = V2_TRANSITIONS[case]
                paths = dict(a=v2_paths[a_static], b=v2_paths[b_static])
            else:
                paths = dict(a=v2_paths[case], b=None)
            mutations = _v2_mutations(case, mode)
        else:
            path_a = cal_paths[case] if case in cal_paths else config["paths"]["a"]
            paths = dict(a=path_a, b=config["paths"]["b"].get(case))
            mutations = _mutations(mode)
        cells.append(dict(
            cell_id=cid, condition_id=condition_id(case, mode), stack=stack, workload=workload, **condition,
            paths=paths,
            requested_interruption_ms=(config["intentional_interruption_ms"] if mode == "update_with_interruption"
                                       else 0 if mode == "update_no_interruption" else None),
            controls=controls, cost=config["costs"][cid], planned_mutations=mutations,
        ))
    return sorted(cells, key=lambda cell: cell["cell_id"])


def _rank(seed, repetition, cell):
    name = cell["cell_id"]
    return hashlib.sha256(encode([ORDER_ALGORITHM, seed, repetition, name]).encode("ascii")).digest(), name


def estimate_cost(cells, repetitions, overhead, additional_attempts):
    """No retention discount; reserve every configured infrastructure retry slot."""
    def totals(attempts_per_run):
        return {key: overhead[key] + repetitions * attempts_per_run * sum(cell["cost"][key] for cell in cells)
                for key in ("runtime_s", "storage_bytes")}
    return dict(planned=totals(1), with_all_retry_slots=totals(1 + additional_attempts))


def build_plan(config):
    """No filesystem/subprocess/network operations. Each block contains one run per cell."""
    validate_config(config)
    cells = _enumerate_cells(config)
    order = []
    seed = config["order_seed"]
    for repetition, work_seed in enumerate(config["workload_seeds"], 1):
        block = "b{:04d}".format(repetition)
        for cell in sorted(cells, key=lambda cell: _rank(seed, repetition, cell)):
            coordinates = {key: cell[key] for key in
                           ("cell_id", "condition_id", "stack", "workload", "path_case", "update_mode")}
            coordinates.update(block_id=block, repetition=repetition, workload_seed=work_seed, order_seed=seed)
            order.append(dict(run_id=block + "--" + cell["cell_id"], cell=coordinates))
    return dict(
        plan_version=PLAN_VERSION, campaign_id=config["campaign_id"], design_version=config["design_version"],
        purpose=config["purpose"], config_sha256=json_sha256(config), order_algorithm=ORDER_ALGORITHM,
        max_infrastructure_retries=config["max_infrastructure_retries"],
        equivalent_static_b_reuse=config["equivalent_static_b_reuse"], design_inputs=config["design_inputs"],
        cells=cells, order=order, estimates=estimate_cost(cells, config["repetitions"], config["campaign_overhead"],
                                                         config["max_infrastructure_retries"]),
    )
