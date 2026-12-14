"""Turn loaded attempts into run-level outcomes, control-mapped contrasts and completeness."""

from itertools import combinations

from .bulk import bulk_base, bulk_transition
from .eligibility import INCLUDED, check_exclusions_known, classify
from .sparse import sparse_outcomes
from .stats import censored_summary, paired_contrast, run_unit, summarize
from .telemetry import tc_window
from .timeline import STATIC_MODES, alignment, build_timeline, horizon
from ..schema import cell_id

BULK_METRICS = ("cohort_makespan_s", "mean_fct_s", "median_fct_s", "completion_after_epoch_s",
                "pre_level_mbps", "transition_min_mbps", "transition_mean_mbps", "dip_fraction_vs_reference",
                "stall_s", "max_delivery_gap_s", "shortfall_mbit", "operating_level_mbps")
SPARSE_METRICS = ("transition_window_mean_latency_ms", "whole_run_mean_latency_ms", "whole_run_median_latency_ms",
                  "post_window_mean_latency_ms", "timeout_or_error_rate", "exposed_requests",
                  "session_mean_sd_ms", "mean_scheduling_delay_ms")
CONTRAST_METRICS = dict(
    bulk=("cohort_makespan_s", "mean_fct_s", "transition_min_mbps", "stall_s", "max_delivery_gap_s"),
    sparse=("transition_window_mean_latency_ms", "whole_run_mean_latency_ms", "timeout_or_error_rate"),
)
_COORDS = ("cell_id", "condition_id", "stack", "workload", "path_case", "update_mode", "block_id", "repetition")


def control_mapping(plan):
    """update cell -> {'source': static-A cell, 'destination': static-B (or declared reuse) cell}."""
    if plan is None:
        return {}
    return {c["cell_id"]: dict(c["controls"]) for c in plan["cells"] if c["controls"]}


def derived_controls(cell):
    """Fallback without a bound plan (single attempt): the planner's default, no reuse."""
    if cell["update_mode"] in STATIC_MODES:
        return {}
    return dict(source=cell_id(cell["stack"], cell["workload"], "source", "static_a"),
                destination=cell_id(cell["stack"], cell["workload"], cell["path_case"], "static_b"))


class Results:
    def __init__(self):
        self.rows = []         # one per attempt (scalar outcomes)
        self.details = {}      # attempt_id -> heavy per-run detail for figures
        self.cells = []
        self.contrasts = []
        self.completeness = []
        self.controls = {}
        self.warnings = []


def _coordinates(attempt, plan_runs):
    if attempt.summary is not None:
        cell = attempt.summary["cell"]
        return {k: cell[k] for k in _COORDS}, attempt.summary["purpose"], attempt.summary["state"]
    run = plan_runs.get(attempt.run_id)
    coords = {k: (run["cell"][k] if run else None) for k in _COORDS}
    if coords["workload"] is None:
        coords["workload"] = attempt.workload
    return coords, None, ("running" if attempt.claim is not None else None)


def _scalar(value):
    return value if value is None or type(value) in (int, float, str, bool) else None


def analyze(campaign, config, exclusions):
    check_exclusions_known(exclusions, campaign.attempts)
    res = Results()
    plan = campaign.plan
    plan_runs = {r["run_id"]: r for r in plan["order"]} if plan else {}
    res.controls = control_mapping(plan)
    for attempt in campaign.attempts:
        tl = build_timeline(attempt)
        horizon_ns, horizon_basis = horizon(attempt, tl)
        align = alignment(attempt, tl, config, horizon_ns)
        coords, purpose, state = _coordinates(attempt, plan_runs)
        status, reasons = classify(attempt, config, exclusions)
        if plan is not None and attempt.summary is not None:
            run = plan_runs.get(attempt.run_id)
            if run is None or run["cell"] != attempt.summary["cell"] or \
                    attempt.summary["campaign_id"] != plan["campaign_id"] or \
                    attempt.summary["config_sha256"] != plan["config_sha256"]:
                status, reasons = "excluded", reasons + ["summary does not match the bound plan"]
        if status == INCLUDED and align["transition_status"] != "complete":
            status, reasons = "excluded", ["transition: " + align["transition_status"]]
        row = dict(attempt_id=attempt.attempt_id, run_id=attempt.run_id, purpose=purpose, state=state,
                   eligibility=status, eligibility_reasons="; ".join(reasons), **coords,
                   epoch_ns=align["epoch_ns"], epoch_basis=align["epoch_basis"],
                   transition_status=align["transition_status"], readiness_ns=align["readiness_ns"],
                   horizon_ns=horizon_ns, horizon_basis=horizon_basis,
                   health=(attempt.summary["health"]["status"] if attempt.summary and attempt.summary["health"]
                           else None))
        detail = dict(attempt=attempt, timeline=tl, align=align, horizon_ns=horizon_ns)
        workload = coords["workload"]
        if workload == "bulk":
            detail["bulk"] = bulk_base(attempt, tl, align, horizon_ns, config)
            for key in ("cohort_planned", "flows_ok", "flows_failed", "flows_censored", "makespan_status",
                        "goodput_status", "operating_level_mbps", "operating_level_status", "fct_support",
                        "drain_ns", "cohort_intact_at_epoch") + BULK_METRICS[:4]:
                row[key] = _scalar(detail["bulk"].get(key))
            row["goodput_label"] = detail["bulk"]["goodput_label"]
        elif workload == "sparse":
            sp = sparse_outcomes(attempt, tl, align, horizon_ns, config)
            detail["sparse"] = sp
            for key, value in sp.items():
                if key not in ("requests", "per_session", "exposure_counts"):
                    row[key] = _scalar(value)
            for category, n in sp["exposure_counts"].items():
                row["exposure_" + category] = n
        detail["tc"] = tc_window(attempt, align, config)
        row["tc_status"] = detail["tc"]["status"]
        res.rows.append(row)
        res.details[attempt.attempt_id] = detail
    table = _included_by_cell_block(res)
    _bulk_references(res, config, table)
    _estimates(res, config, plan, table)
    res.completeness = _completeness(res, campaign)
    return res


def _included_by_cell_block(res):
    table = {}
    for row in res.rows:
        if row["eligibility"] == INCLUDED:
            key = (row["cell_id"], row["block_id"])
            if key in table:
                res.warnings.append("multiple included attempts for {} {}".format(*key))
            table.setdefault(key, []).append(row)
    return table


def _controls_for(res, row):
    if row["cell_id"] in res.controls:
        return res.controls[row["cell_id"]]
    if row["update_mode"] is None:
        return {}
    return derived_controls(row)


def _bulk_references(res, config, table):
    for row in res.rows:
        detail = res.details[row["attempt_id"]]
        if row["workload"] != "bulk":
            continue
        base = detail["bulk"]
        if row["update_mode"] in STATIC_MODES:
            reference = (None, "not_applicable_control", None)
        elif row["update_mode"] is None:
            reference = (None, "no_cell_coordinates", None)
        else:
            dest = _controls_for(res, row).get("destination")
            matches = table.get((dest, row["block_id"]), [])
            row["destination_control_cell"] = dest
            if len(matches) != 1:
                reference = (None, "destination_control_{}_in_block".format("missing" if not matches
                                                                             else "ambiguous"), None)
            else:
                ref_row = matches[0]
                level = ref_row.get("operating_level_mbps")
                reference = (level, "ok" if level is not None else
                             "destination_level_" + str(ref_row.get("operating_level_status")), ref_row["attempt_id"])
        tr = bulk_transition(base, detail["align"], detail["horizon_ns"], reference, config)
        detail["bulk_transition"] = tr
        for key, value in tr.items():
            row[key] = _scalar(value)


def _units(rows, metric):
    return [run_unit(r, r.get(metric)) for r in rows]


def _settling_units(rows):
    units = []
    for r in rows:
        status = r.get("settling_status")
        if status == "settled":
            value = (r["settling_s"], True)
        elif status in ("censored_horizon", "censored_drain"):
            value = (r["settling_censor_s"], False)
        else:
            value = None
        units.append(run_unit(r, value))
    return units


def _estimates(res, config, plan, table):
    by_cell = {}
    for row in res.rows:
        if row["eligibility"] == INCLUDED and row["cell_id"] is not None:
            by_cell.setdefault(row["cell_id"], []).append(row)
    primary = dict(bulk=config["bulk_primary_outcome"], sparse=config["sparse_primary_outcome"])
    for cid in sorted(by_cell):
        rows = by_cell[cid]
        workload = rows[0]["workload"]
        metrics = BULK_METRICS if workload == "bulk" else SPARSE_METRICS
        for metric in metrics:
            est = summarize(_units(rows, metric), config)
            est.update(estimate_id="cell:{}:{}".format(cid, metric), cell_id=cid, metric=metric,
                       primary=metric == primary[workload], workload=workload,
                       null_reasons=_null_reasons(rows, metric))
            res.cells.append(est)
        if workload == "bulk" and rows[0]["update_mode"] not in STATIC_MODES:
            est = censored_summary(_settling_units(rows), config)
            est.update(estimate_id="cell:{}:settling_s".format(cid), cell_id=cid, metric="settling_s",
                       primary=False, workload=workload, null_reasons=_null_reasons(rows, "settling_status"))
            res.cells.append(est)
        controls = _controls_for(res, rows[0])
        for role in ("source", "destination"):
            control_cell = controls.get(role)
            if control_cell is None:
                continue
            control_rows = by_cell.get(control_cell, [])
            for metric in CONTRAST_METRICS[workload]:
                c = paired_contrast(_units(rows, metric), _units(control_rows, metric), config)
                c.update(estimate_id="contrast:{}:vs:{}:{}".format(cid, role, metric), cell_id=cid,
                         control_role=role, control_cell_id=control_cell, metric=metric,
                         primary=metric == primary[workload], workload=workload,
                         n_update_runs=len(rows), n_control_runs=len(control_rows),
                         interpretation=("static-A source control: matched relative penalty" if role == "source"
                                         else "static-B destination context, not an exact counterfactual"))
                res.contrasts.append(c)
    _stack_contrasts(res, config, plan, by_cell, table)


def _penalty_units(rows, source, table, metric):
    units = []
    for r in rows:
        block = r["block_id"]
        controls = table.get((source, block), [])
        value = None
        if len(table[r["cell_id"], block]) == len(controls) == 1:
            update, control = r.get(metric), controls[0].get(metric)
            if update is not None and control is not None:
                value = update - control
        units.append(run_unit(r, value))
    return units


def _stack_contrasts(res, config, plan, by_cell, table):
    """RQ5: compare same-condition stacks on their block-paired penalties against static A."""
    did_config = {k: config[k] for k in ("ci_level", "min_blocks_for_interval", "bootstrap_seed",
                                        "bootstrap_resamples")}
    did_config["contrast_estimands"] = ["mean_paired_difference"]
    groups = {}
    cells = plan["cells"] if plan else [rows[0] for rows in by_cell.values()]
    expected_blocks = {r["cell"]["block_id"] for r in plan["order"]} if plan else ()
    for cell in cells:
        source = _controls_for(res, cell).get("source")
        if cell["update_mode"] not in STATIC_MODES and source is not None:
            key = (cell["workload"], cell["path_case"], cell["update_mode"])
            groups.setdefault(key, []).append((cell["cell_id"], source))
    for (workload, _path, _mode), matches in sorted(groups.items()):
        for (cid, source), (other, other_source) in combinations(sorted(matches), 2):
            rows, other_rows = by_cell.get(cid, []), by_cell.get(other, [])
            for metric in CONTRAST_METRICS[workload]:
                c = paired_contrast(_penalty_units(rows, source, table, metric),
                                    _penalty_units(other_rows, other_source, table, metric),
                                    did_config, expected_blocks=expected_blocks)
                c.update(estimate_id="stack:{}:vs:{}:{}".format(cid, other, metric), cell_id=cid,
                         control_role="other_stack", control_cell_id=other, metric=metric,
                         primary=metric == config[workload + "_primary_outcome"], workload=workload,
                         n_update_runs=len(rows), n_control_runs=len(other_rows),
                         interpretation="difference of static-A-relative penalties between stacks "
                                        "(this stack minus the other), block-paired")
                res.contrasts.append(c)


def _null_reasons(rows, metric):
    reasons = {}
    status_key = {"cohort_makespan_s": "makespan_status", "mean_fct_s": "makespan_status",
                  "median_fct_s": "makespan_status", "completion_after_epoch_s": "makespan_status",
                  "transition_min_mbps": "window_status", "transition_mean_mbps": "window_status",
                  "stall_s": "window_status", "max_delivery_gap_s": "window_status",
                  "dip_fraction_vs_reference": "reference_status",
                  "shortfall_mbit": "shortfall_status", "operating_level_mbps": "operating_level_status",
                  "transition_window_mean_latency_ms": "window_status",
                  "post_window_mean_latency_ms": "post_window_status",
                  "whole_run_mean_latency_ms": "whole_run_latency_support"}.get(metric)
    for row in rows:
        if metric == "settling_status":
            key = row.get("settling_status")
            if key in ("settled", "censored_horizon", "censored_drain"):
                continue
        elif row.get(metric) is not None:
            continue
        else:
            key = str(row.get(status_key)) if status_key else "null"
        reasons[key] = reasons.get(key, 0) + 1
    return reasons


def _completeness(res, campaign):
    plan = campaign.plan
    cells = {}

    def cell(cid):
        return cells.setdefault(cid, dict(cell_id=cid, planned_runs=0, attempted_runs=0, attempts=0,
                                          running=0, included=0, excluded=0, post_hoc_excluded=0,
                                          non_primary=0, unsummarized=0, states={}, censored_or_truncated=0,
                                          zero_exposure=0, planned_not_attempted=0))
    attempted = set()
    if plan is not None:
        for run in plan["order"]:
            cell(run["cell"]["cell_id"])["planned_runs"] += 1
        claimed = {c.get("run_id") for c in campaign.claims}
        with_summary = {r["attempt_id"] for r in res.rows if r["state"] not in (None, "running")}
        for claim in campaign.claims:
            run = next((r for r in plan["order"] if r["run_id"] == claim.get("run_id")), None)
            if run is None:
                continue
            entry = cell(run["cell"]["cell_id"])
            entry["attempts"] += 1
            if claim.get("attempt_id") not in with_summary:
                entry["running"] += 1
        for run in plan["order"]:
            if run["run_id"] in claimed:
                attempted.add(run["run_id"])
                cell(run["cell"]["cell_id"])["attempted_runs"] += 1
            else:
                cell(run["cell"]["cell_id"])["planned_not_attempted"] += 1
    for row in res.rows:
        entry = cell(row["cell_id"] or "unidentified:" + str(row["run_id"]))
        if plan is None:
            entry["attempts"] += 1
        if row["state"] is not None:
            entry["states"][row["state"]] = entry["states"].get(row["state"], 0) + 1
        key = {"included": "included", "excluded": "excluded", "non_primary_purpose": "non_primary",
               "unsummarized": "unsummarized"}[row["eligibility"]]
        entry[key] += 1
        if "post-hoc exclusion" in (row["eligibility_reasons"] or ""):
            entry["post_hoc_excluded"] += 1
        if row["eligibility"] == INCLUDED:
            if row.get("settling_status") in ("censored_horizon", "censored_drain", "insufficient_post_observation") \
                    or row.get("window_status") == "window_not_fully_observed":
                entry["censored_or_truncated"] += 1
            if row.get("zero_exposure") is True:
                entry["zero_exposure"] += 1
    return [cells[k] for k in sorted(cells)]
