"""Versioned analysis configuration: every estimand, window and threshold is named here."""

import copy
from pathlib import Path

from ..storage import json_sha256, read_json
from ..validation import ValidationError, require

ANALYSIS_VERSION = "trp-analysis-2"
CONFIG_VERSION = 1
DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "configs" / "analysis_provisional_v1.json"
_STATUSES = ("PROVISIONAL", "FROZEN")


def _is_int(value):
    return type(value) is int


def _is_number(value):
    return type(value) in (int, float)


def _window(value):
    return (type(value) is list and len(value) == 2 and all(_is_int(v) for v in value) and value[0] < value[1])


def _positive_int(value):
    return _is_int(value) and value > 0


_RULES = {
    "update_epoch_field": lambda v: v in ("requested_offset_ns", "control_start_offset_ns",
                                          "observed_transition_start_offset_ns"),
    "control_epoch_field": lambda v: v == "pseudo_event_offset_ns",
    "estimate_purposes": lambda v: type(v) is list and all(p in ("qualification", "collection") for p in v),
    "require_health_pass": lambda v: type(v) is bool,
    "bin_width_ns": _positive_int,
    "smoothing_bins": _positive_int,
    "pre_window_ns": _window,
    "transition_window_ns": lambda v: _window(v) and v[0] >= 0,
    "reference_window_ns": lambda v: _window(v) and v[0] >= 0,
    "reference_source": lambda v: v == "matched_block_static_b",
    "settling_tolerance_fraction": lambda v: _is_number(v) and 0 < v < 1,
    "settling_hold_ns": _positive_int,
    "min_post_observation_ns": _positive_int,
    "drain_min_active_fraction": lambda v: _is_number(v) and 0 < v <= 1,
    "stall_definition": lambda v: v == "consecutive_zero_application_delivery_bins",
    "shortfall_window_ns": lambda v: _window(v) and v[0] >= 0,
    "bulk_primary_outcome": lambda v: v in ("cohort_makespan_s", "mean_fct_s"),
    "sparse_warmup_request_indices": lambda v: type(v) is list and all(_is_int(i) and i >= 0 for i in v),
    "sparse_event_window_ns": lambda v: _window(v) and v[0] >= 0,
    "sparse_post_window_ns": lambda v: _window(v) and v[0] >= 0,
    "sparse_primary_outcome": lambda v: v in ("transition_window_mean_latency_ms", "whole_run_mean_latency_ms"),
    "sparse_min_requests_for_p95": _positive_int,
    "bootstrap_resamples": _positive_int,
    "bootstrap_seed": lambda v: _is_int(v) and v >= 0,
    "ci_level": lambda v: _is_number(v) and 0 < v < 1,
    "min_blocks_for_interval": lambda v: _is_int(v) and v >= 2,
    "resampling_unit": lambda v: v == "block",
    "contrast_estimands": lambda v: type(v) is list and set(v) <= {"mean_paired_difference", "ratio_of_means"},
}


class AnalysisConfig:
    """Validated, immutable-by-convention parameter set with its provenance hash."""

    def __init__(self, document, source):
        self.document = document
        self.source = str(source)
        self.sha256 = json_sha256(document)
        self.config_id = document["analysis_config_id"]
        self.status = document["status"]
        self.values = {name: entry["value"] for name, entry in document["parameters"].items()}

    def __getitem__(self, name):
        return self.values[name]

    def provisional(self):
        return sorted(name for name, entry in self.document["parameters"].items() if entry["status"] != "FROZEN")


def validate_analysis_config(document):
    require(type(document) is dict, "analysis_config", "expected an object")
    require(document.get("analysis_config_version") == CONFIG_VERSION, "analysis_config.analysis_config_version",
            "unsupported version")
    require(type(document.get("analysis_config_id")) is str and document["analysis_config_id"].strip(),
            "analysis_config.analysis_config_id", "required")
    require(document.get("status") in _STATUSES, "analysis_config.status", "expected PROVISIONAL or FROZEN")
    params = document.get("parameters")
    require(type(params) is dict, "analysis_config.parameters", "expected an object")
    missing, extra = set(_RULES) - set(params), set(params) - set(_RULES)
    require(not missing and not extra, "analysis_config.parameters",
            "missing {}; unknown {}".format(sorted(missing), sorted(extra)))
    for name, entry in params.items():
        where = "analysis_config.parameters." + name
        require(type(entry) is dict and "value" in entry, where, "expected an entry with a value")
        require(entry.get("status") in _STATUSES, where + ".status", "expected PROVISIONAL or FROZEN")
        require(type(entry.get("rationale")) is str and entry["rationale"].strip(), where + ".rationale",
                "every parameter needs a one-line rationale")
        require(_RULES[name](entry["value"]), where + ".value", "invalid value {!r}".format(entry["value"]))
    width = params["bin_width_ns"]["value"]
    for name in ("pre_window_ns", "transition_window_ns", "reference_window_ns", "shortfall_window_ns"):
        require(all(t % width == 0 for t in params[name]["value"]), "analysis_config.parameters." + name,
                "window endpoints must align with bin_width_ns")
    for name in ("sparse_event_window_ns",):
        event, post = params[name]["value"], params["sparse_post_window_ns"]["value"]
        require(post[0] >= event[1], "analysis_config.parameters.sparse_post_window_ns",
                "post window must start at or after the event window ends")
    return document


def load_analysis_config(path=None, overrides=None):
    """Load and validate; overrides (tests/sensitivity only) change the hash and the config id."""
    path = DEFAULT_CONFIG if path is None else Path(path)
    document = copy.deepcopy(read_json(path))
    if overrides:
        for name, value in sorted(overrides.items()):
            if name not in document.get("parameters", {}):
                raise ValidationError("unknown analysis parameter override: {}".format(name))
            document["parameters"][name]["value"] = value
        document["analysis_config_id"] = document["analysis_config_id"] + "+overrides"
    return AnalysisConfig(validate_analysis_config(document), path)
