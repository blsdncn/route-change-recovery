"""Run/block-level uncertainty (spec 7.6). Requests and flows never enter these functions.

Every input unit must be one *run* (``unit == "run"``) with a unique attempt ID and a block ID.
Resampling is over blocks with replacement (seeded percentile bootstrap). Null values are
reported as missing support, never imputed or encoded as zero.
"""

import math
import random
import statistics


class PseudoreplicationError(ValueError):
    """Raised when sub-run observations (requests, flows, bins) are passed as replicates."""


def run_unit(row, value):
    return dict(unit="run", attempt_id=row["attempt_id"], block_id=row["block_id"], value=value)


def check_units(units):
    seen = set()
    for unit in units:
        if type(unit) is not dict or unit.get("unit") != "run":
            raise PseudoreplicationError("statistics accept only run-level units (got {!r})".format(
                unit.get("unit") if type(unit) is dict else type(unit).__name__))
        if unit["attempt_id"] in seen:
            raise PseudoreplicationError("attempt {} contributes more than one unit".format(unit["attempt_id"]))
        if unit.get("block_id") is None:
            raise PseudoreplicationError("run unit without a block ID")
        seen.add(unit["attempt_id"])
    return units


def _blocks(units):
    blocks = {}
    for unit in units:
        if unit["value"] is not None:
            blocks.setdefault(unit["block_id"], []).append(unit["value"])
    return blocks


def _percentile_interval(samples, level):
    ordered = sorted(samples)
    n = len(ordered)
    alpha = (1.0 - level) / 2.0
    lo = ordered[max(0, int(math.floor(alpha * n)))]
    hi = ordered[min(n - 1, int(math.ceil((1.0 - alpha) * n)) - 1)]
    return lo, hi


def _interval(config, blocks, statistic):
    keys = sorted(blocks)
    if len(keys) < config["min_blocks_for_interval"]:
        return None, None, "insufficient_blocks ({} < {})".format(len(keys), config["min_blocks_for_interval"])
    rng = random.Random(config["bootstrap_seed"])
    samples = []
    for _ in range(config["bootstrap_resamples"]):
        draw = [keys[rng.randrange(len(keys))] for _ in keys]
        value = statistic(draw)
        if value is None:
            return None, None, "statistic_undefined_in_resample"
        samples.append(value)
    lo, hi = _percentile_interval(samples, config["ci_level"])
    return lo, hi, "percentile_block_bootstrap"


def summarize(units, config):
    """Mean over runs with a value, block-bootstrap interval."""
    check_units(units)
    blocks = _blocks(units)
    values = [v for vs in blocks.values() for v in vs]
    out = dict(n_runs=len(units), n_runs_with_value=len(values), n_runs_null=len(units) - len(values),
               n_blocks=len(blocks), estimate=statistics.mean(values) if values else None,
               run_sd=statistics.stdev(values) if len(values) >= 2 else None,
               ci_low=None, ci_high=None, ci_method=None, ci_level=config["ci_level"])
    if values:
        def mean_of(draw):
            return statistics.mean([v for b in draw for v in blocks[b]])
        out["ci_low"], out["ci_high"], out["ci_method"] = _interval(config, blocks, mean_of)
    else:
        out["ci_method"] = "no_values"
    return out


def paired_contrast(update_units, control_units, config, *, expected_blocks=()):
    """Block-paired contrast: mean paired difference and ratio of block-paired means."""
    check_units(update_units)
    check_units(control_units)
    upd, ctl = _blocks(update_units), _blocks(control_units)
    paired = sorted(set(upd) & set(ctl))
    per_block = {b: (statistics.mean(upd[b]), statistics.mean(ctl[b])) for b in paired}
    all_blocks = set(expected_blocks) | {u["block_id"] for u in update_units} | {u["block_id"] for u in control_units}
    out = dict(n_paired_blocks=len(paired), n_unpaired_blocks=len(all_blocks) - len(paired),
               unpaired_blocks=sorted(all_blocks - set(paired)),
               mean_paired_difference=None, diff_ci_low=None, diff_ci_high=None, diff_ci_method=None,
               ratio_of_means=None, ratio_ci_low=None, ratio_ci_high=None, ratio_ci_method=None,
               ci_level=config["ci_level"])
    if not paired:
        out["diff_ci_method"] = out["ratio_ci_method"] = "no_paired_blocks"
        return out

    def diff(draw):
        return statistics.mean([per_block[b][0] - per_block[b][1] for b in draw])

    def ratio(draw):
        denominator = statistics.mean([per_block[b][1] for b in draw])
        return None if denominator == 0 else statistics.mean([per_block[b][0] for b in draw]) / denominator

    estimands = config["contrast_estimands"]
    if "mean_paired_difference" in estimands:
        out["mean_paired_difference"] = diff(paired)
        out["diff_ci_low"], out["diff_ci_high"], out["diff_ci_method"] = _interval(config, per_block, diff)
    if "ratio_of_means" in estimands:
        out["ratio_of_means"] = ratio(paired)
        if out["ratio_of_means"] is None:
            out["ratio_ci_method"] = "control_mean_zero"
        else:
            out["ratio_ci_low"], out["ratio_ci_high"], out["ratio_ci_method"] = _interval(config, per_block, ratio)
    return out


def km_median(observations):
    """Kaplan-Meier median of right-censored times: [(time, observed_event_bool)] -> time or None."""
    if not observations:
        return None
    survival = 1.0
    at_risk = len(observations)
    for t in sorted({t for t, _ in observations}):
        events = sum(1 for u, e in observations if u == t and e)
        removed = sum(1 for u, _ in observations if u == t)
        if events:
            survival *= 1.0 - events / at_risk
            if survival <= 0.5 + 1e-12:
                return t
        at_risk -= removed
    return None


def censored_summary(units, config):
    """Units carry value=(time_s, settled_bool) or None (not assessable)."""
    check_units(units)
    assessable = [u for u in units if u["value"] is not None]
    blocks = {}
    for u in assessable:
        blocks.setdefault(u["block_id"], []).append(u["value"])
    obs = [v for vs in blocks.values() for v in vs]
    out = dict(n_runs=len(units), n_assessable=len(obs), n_settled=sum(1 for _, e in obs if e),
               n_censored=sum(1 for _, e in obs if not e), n_not_assessable=len(units) - len(obs),
               n_blocks=len(blocks), km_median_s=km_median(obs), ci_low=None, ci_high=None,
               ci_method=None, ci_level=config["ci_level"],
               method="Kaplan-Meier median over runs; censored runs count as at risk until censoring")
    if out["km_median_s"] is None:
        out["ci_method"] = "median_not_reached"
    else:
        out["ci_low"], out["ci_high"], out["ci_method"] = _interval(
            config, blocks, lambda draw: km_median([v for b in draw for v in blocks[b]]))
    return out
