"""Analysis layer: v1 attempt evidence -> run outcomes, block-level uncertainty and diagnostic figures.

Read-only with respect to inputs; never touches the host or the network.
"""

from .config import ANALYSIS_VERSION, load_analysis_config
from .eligibility import load_exclusions
from .loader import load_inputs
from .pipeline import analyze
from .report import write_outputs


def run_analysis(input_dir, out_dir, config_path=None, exclusions_path=None, include_qualification=False,
                 overrides=None):
    config = load_analysis_config(config_path, overrides)
    if include_qualification and "qualification" not in config["estimate_purposes"]:
        config = load_analysis_config(config_path, dict(overrides or {}, estimate_purposes=sorted(
            set(config["estimate_purposes"]) | {"qualification"})))
    exclusions = load_exclusions(exclusions_path)
    campaign = load_inputs(input_dir)
    results = analyze(campaign, config, exclusions)
    write_outputs(out_dir, campaign, config, exclusions, results, include_qualification)
    return results


__all__ = ["ANALYSIS_VERSION", "run_analysis"]
