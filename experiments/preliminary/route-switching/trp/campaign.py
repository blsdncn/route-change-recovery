"""Explicit campaign input and a pure, deterministic plan builder (spec §§6.7–6.8)."""

import hashlib
from itertools import product

from .schema import (
    DESTINATIONS, MODES, PATH_CASES, STACKS, WORKLOADS, cell_id, condition_id,
    validate_condition, validate_path_params,
)
from .storage import encode, json_sha256, read_json
from .validation import (
    array, count, enum, ident, mapping, nullable, positive, positive_count, relative_path, require,
    sha256, shape, text,
)

CONFIG_VERSION = 1
PLAN_VERSION = 1
UPDATE_MODES = MODES[2:]
ORDER_ALGORITHM = "sha256-cell-rank-v1"
MAX_ADDITIONAL_ATTEMPTS = 2
_FULL_CONDITIONS = {("source", "static_a")} | set(product(DESTINATIONS, MODES[1:]))
_condition = shape(path_case=enum(*PATH_CASES), update_mode=enum(*MODES))
_cost = shape(runtime_s=positive_count, storage_bytes=count)


def _design_path(value, path):
    # The runner hashes these local inputs relative to the config; allow sibling source trees.
    text(value, path)
    while value.startswith("../"):
        value = value[3:]
    relative_path(value, path)


_design_input = nullable(shape(path=_design_path, sha256=sha256))
_config = shape(
    config_version=enum(CONFIG_VERSION), campaign_id=ident, design_version=ident,
    purpose=enum("qualification", "collection"), stacks=array(enum(*STACKS), 1),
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


def validate_config(config):
    _config(config, "config")
    for key in ("stacks", "workloads", "workload_seeds"):
        _unique(config[key], "config." + key)
    require(len(config["workload_seeds"]) == config["repetitions"], "config.workload_seeds",
            "supply one distinct matched workload seed per repetition/block")
    _validate_path_cases(config)
    conditions = []
    for index, item in enumerate(config["conditions"]):
        case, mode = item["path_case"], item["update_mode"]
        validate_condition(case, mode, "config.conditions[{}]".format(index))
        conditions.append((case, mode))
    _unique(conditions, "config.conditions")
    conditions = set(conditions)
    reuse = config["equivalent_static_b_reuse"] is not None
    require(("source", "static_a") in conditions, "config.conditions", "a single source static-A control is required")
    if reuse:
        require(("equivalent", "static_b") not in conditions and
                any(("equivalent", mode) in conditions for mode in UPDATE_MODES),
                "config.equivalent_static_b_reuse", "reuse replaces static equivalent-B for equivalent updates only")
    for case, mode in conditions:
        if mode in UPDATE_MODES and not (case == "equivalent" and reuse):
            require((case, "static_b") in conditions, "config.conditions", "missing static B control for " + case)
    if config["purpose"] == "collection":
        expected = _FULL_CONDITIONS - ({("equivalent", "static_b")} if reuse else set())
        require(conditions == expected and set(config["stacks"]) == set(STACKS)
                and set(config["workloads"]) == set(WORKLOADS), "config.conditions",
                "core collection needs all three stacks, both workloads and the full §6.7 matrix")
        require(all(ref is not None for ref in config["design_inputs"].values()), "config.design_inputs",
                "declare hashed workload, analysis and environment inputs for collection")
    expected_costs = {cell_id(stack, work, case, mode)
                      for stack, work, (case, mode) in product(config["stacks"], config["workloads"], conditions)}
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


def _enumerate_cells(config):
    cells = []
    for stack, workload, condition in product(config["stacks"], config["workloads"], config["conditions"]):
        case, mode = condition["path_case"], condition["update_mode"]
        cid = cell_id(stack, workload, case, mode)
        controls = {}
        if mode in UPDATE_MODES:
            controls["source"] = cell_id(stack, workload, "source", "static_a")
            reuse = case == "equivalent" and config["equivalent_static_b_reuse"] is not None
            controls["destination"] = controls["source"] if reuse else cell_id(stack, workload, case, "static_b")
        cells.append(dict(
            cell_id=cid, condition_id=condition_id(case, mode), stack=stack, workload=workload, **condition,
            paths=dict(a=config["paths"]["a"], b=config["paths"]["b"].get(case)),
            requested_interruption_ms=(config["intentional_interruption_ms"] if mode == "update_with_interruption"
                                       else 0 if mode == "update_no_interruption" else None),
            controls=controls, cost=config["costs"][cid], planned_mutations=_mutations(mode),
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
