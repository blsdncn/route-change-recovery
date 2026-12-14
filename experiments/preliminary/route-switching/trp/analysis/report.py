"""Write machine-readable results, the claim-to-data index stub, figures and an HTML index.

Outputs are deterministic functions of the inputs and the analysis config (no wall-clock values),
so a rerun over preserved inputs regenerates byte-identical files.
"""

import csv
import io
import json
import os
from pathlib import Path
from xml.sax.saxutils import escape

from . import figures
from .config import ANALYSIS_VERSION
from .eligibility import INCLUDED
from .svg import fmt

RESULTS_VERSION = 1


def _dump(value):
    return json.dumps(value, sort_keys=True, indent=1, ensure_ascii=True, allow_nan=False) + "\n"


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path), "w", encoding="utf-8", newline="\n") as stream:
        stream.write(text)


def _csv(rows):
    columns = sorted({k for r in rows for k in r})
    lead = [c for c in ("attempt_id", "run_id", "cell_id", "block_id", "workload", "update_mode", "path_case",
                        "eligibility") if c in columns]
    columns = lead + [c for c in columns if c not in lead]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in columns})
    return buffer.getvalue()


def write_outputs(out_dir, campaign, config, exclusions, res, include_qualification=False):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    provenance = dict(
        results_version=RESULTS_VERSION, analysis_version=ANALYSIS_VERSION,
        analysis_config_id=config.config_id, analysis_config_sha256=config.sha256,
        analysis_config_status=config.status, provisional_parameters=config.provisional(),
        exclusion_set_id=exclusions.set_id, exclusions_sha256=exclusions.sha256,
        input_kind=campaign.kind, include_qualification=include_qualification,
        campaign_id=campaign.plan["campaign_id"] if campaign.plan else None,
        plan_config_sha256=campaign.plan["config_sha256"] if campaign.plan else None,
        interpretation=("EXPLORATORY: qualification data were admitted to estimates" if include_qualification
                        else "estimates use only purposes in estimate_purposes"),
    )
    inputs = sorted({(path, sha, role) for a in campaign.attempts for path, sha, role in a.inputs})
    manifest = dict(provenance, inputs=[dict(path=p, sha256=s, role=r) for p, s, r in inputs],
                    skipped_inputs=[dict(path=p, reason=r) for p, r in campaign.skipped],
                    attempt_notes={a.attempt_id: a.notes for a in campaign.attempts if a.notes},
                    warnings=res.warnings)
    _write(out / "manifest.json", _dump(manifest))
    _write(out / "runs.csv", _csv(res.rows))
    _write(out / "runs.json", _dump(dict(provenance, runs=res.rows)))
    _write(out / "cells.json", _dump(dict(provenance, estimates=res.cells)))
    _write(out / "contrasts.json", _dump(dict(provenance, contrasts=res.contrasts, control_mapping=res.controls)))
    _write(out / "completeness.json", _dump(dict(provenance, cells=res.completeness)))
    claim_index = dict(
        provenance, status="STUB: no claims written yet; every future claim must cite estimate IDs below",
        claims=[], claim_template=dict(claim_id="C01", text="", estimate_ids=[], figures=[], caveats=[],
                                      reviewed_by=None),
        available_estimates=sorted(
            [dict(estimate_id=e["estimate_id"], file="cells.json", metric=e["metric"], primary=e["primary"],
                  n_runs_with_value=e.get("n_runs_with_value", e.get("n_assessable")), n_blocks=e["n_blocks"])
             for e in res.cells] +
            [dict(estimate_id=c["estimate_id"], file="contrasts.json", metric=c["metric"], primary=c["primary"],
                  n_runs_with_value=None, n_blocks=c["n_paired_blocks"]) for c in res.contrasts],
            key=lambda e: e["estimate_id"]),
    )
    _write(out / "claim_index.json", _dump(claim_index))
    figure_index = _write_figures(out, campaign, config, res)
    _write(out / "index.html", _index_html(provenance, res, figure_index))
    return out


def _windows(config):
    return dict(event=[x / 1e9 for x in config["sparse_event_window_ns"]],
                post=[x / 1e9 for x in config["sparse_post_window_ns"]])


def _nominal(attempt):
    if attempt.summary is None:
        return {}
    paths = attempt.summary["paths"]
    out = {"A": paths["a"]["nominal"]["forward_mbps"]}
    if paths["b"] is not None:
        out["B"] = paths["b"]["nominal"]["forward_mbps"]
    return out


def _write_figures(out, campaign, config, res):
    index = []
    rows = {r["attempt_id"]: r for r in res.rows}
    for attempt_id in sorted(res.details):
        detail, row = res.details[attempt_id], rows[attempt_id]
        detail["windows"] = _windows(config)
        base = Path("figures") / "runs" / attempt_id
        made = [(base / "timeline.svg", figures.run_timeline(detail, row), "event timeline")]
        if "bulk" in detail:
            made.append((base / "goodput.svg", figures.run_bulk(detail, row, _nominal(detail["attempt"])), "goodput"))
        if "sparse" in detail:
            made.append((base / "sparse.svg", figures.run_sparse(detail, row), "sparse requests"))
        queue = figures.run_queue(detail, row)
        if queue:
            made.append((base / "queue.svg", queue, "queue samples"))
        for path, svg, label in made:
            _write(out / path, svg)
            index.append(dict(scope="run", key=attempt_id, path=str(path), label=label))
    by_cell = {}
    for r in res.rows:
        if r["eligibility"] == INCLUDED and r["cell_id"]:
            by_cell.setdefault(r["cell_id"], []).append(r)
    for cid in sorted(by_cell):
        cell_rows = sorted(by_cell[cid], key=lambda r: (str(r["block_id"]), r["attempt_id"]))
        if cell_rows[0]["workload"] == "bulk":
            svg = figures.cell_bulk_aggregate(cid, [res.details[r["attempt_id"]] for r in cell_rows], cell_rows)
        else:
            svg = figures.cell_sparse_aggregate(cid, cell_rows)
        if svg:
            path = Path("figures") / "cells" / (cid + ".svg")
            _write(out / path, svg)
            index.append(dict(scope="cell", key=cid, path=str(path), label="aggregate"))
    for workload in ("bulk", "sparse"):
        svg = figures.contrast_forest(workload, res.contrasts)
        if svg:
            path = Path("figures") / "contrasts_{}.svg".format(workload)
            _write(out / path, svg)
            index.append(dict(scope="campaign", key=workload, path=str(path), label="primary contrasts"))
    if campaign.plan:
        order = {run["run_id"]: i for i, run in enumerate(campaign.plan["order"])}
        for workload, metric in (("bulk", config["bulk_primary_outcome"]), ("sparse", "whole_run_mean_latency_ms")):
            svg = figures.run_order(res.rows, order, workload, metric)
            if svg:
                path = Path("figures") / "run_order_{}.svg".format(workload)
                _write(out / path, svg)
                index.append(dict(scope="campaign", key=workload, path=str(path), label="control run-order stability"))
    _write(out / "figures" / "index.json", _dump(index))
    return index


_PAGE_STYLE = """
:root{--bg:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--line:#e4e3df;--warn:#fab219}
@media (prefers-color-scheme: dark){:root:not([data-theme="light"]){--bg:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--line:#34332f}}
:root[data-theme="dark"]{--bg:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--line:#34332f}
body{background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,sans-serif;margin:0 auto;max-width:1100px;padding:16px}
table{border-collapse:collapse;font-size:12px;display:block;overflow-x:auto;margin:8px 0 20px}
th,td{border-bottom:1px solid var(--line);padding:3px 8px;text-align:left;white-space:nowrap}
th{color:var(--ink2);font-weight:600} .note{color:var(--ink2)} img{max-width:100%;height:auto;display:block}
.banner{border-left:4px solid var(--warn);padding:6px 10px;margin:10px 0}
"""


def _table(headers, rows):
    head = "".join("<th>{}</th>".format(escape(h)) for h in headers)
    body = "".join("<tr>{}</tr>".format("".join("<td>{}</td>".format(escape(fmt(v) if not isinstance(v, str) else v))
                                                 for v in row)) for row in rows)
    return "<table><thead><tr>{}</tr></thead><tbody>{}</tbody></table>".format(head, body)


def _index_html(provenance, res, figure_index):
    parts = ["<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
             "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
             "<title>Transport recovery analysis</title><style>{}</style></head><body>".format(_PAGE_STYLE),
             "<h1>Transport recovery analysis</h1>",
             "<p class=\"banner\">Analysis config <b>{}</b> ({}) — status <b>{}</b>. {} PROVISIONAL parameters await "
             "design-freeze sign-off. {}. Input kind: {}.</p>".format(
                 escape(provenance["analysis_config_id"]), provenance["analysis_config_sha256"][:12],
                 escape(provenance["analysis_config_status"]), len(provenance["provisional_parameters"]),
                 escape(provenance["interpretation"]), escape(provenance["input_kind"]))]
    parts.append("<h2>Campaign completeness</h2>")
    parts.append(_table(["cell", "planned", "attempted runs", "attempts", "running", "included", "excluded",
                         "post-hoc excl.", "non-primary", "unsummarized", "censored/truncated", "zero exposure",
                         "states"],
                        [[c["cell_id"], c["planned_runs"], c["attempted_runs"], c["attempts"], c["running"],
                          c["included"], c["excluded"], c["post_hoc_excluded"], c["non_primary"], c["unsummarized"],
                          c["censored_or_truncated"], c["zero_exposure"],
                          ", ".join("{}={}".format(k, v) for k, v in sorted(c["states"].items()))]
                         for c in res.completeness]))
    parts.append("<h2>Health, overlap and censoring by run</h2>")
    parts.append(_table(["attempt", "run", "workload", "eligibility", "health", "transition", "horizon basis",
                         "settling / window", "exposed", "tc", "reasons"],
                        [[r["attempt_id"], r["run_id"], r["workload"], r["eligibility"], r["health"],
                          r["transition_status"], r["horizon_basis"],
                          r.get("settling_status") or r.get("window_status"), r.get("exposed_requests"),
                          r.get("tc_status"), (r["eligibility_reasons"] or "")[:160]]
                         for r in sorted(res.rows, key=lambda r: (str(r["cell_id"]), str(r["block_id"]),
                                                                  r["attempt_id"]))]))
    parts.append("<h2>Cell estimates (included runs only)</h2><p class=\"note\">Estimate = mean over runs with a "
                 "value; interval = percentile bootstrap over blocks. Settling uses a Kaplan–Meier median with "
                 "right-censoring. Null-value reasons are counted, never zero-filled.</p>")
    parts.append(_table(["estimate", "primary", "runs w/ value", "blocks", "estimate", "CI low", "CI high",
                         "CI method", "null reasons"],
                        [[e["estimate_id"], e["primary"], e.get("n_runs_with_value", e.get("n_assessable")),
                          e["n_blocks"], e.get("estimate", e.get("km_median_s")), e["ci_low"], e["ci_high"],
                          e["ci_method"], ", ".join("{}={}".format(k, v) for k, v in sorted(e["null_reasons"].items()))]
                         for e in res.cells]))
    parts.append("<h2>Paired contrasts</h2><p class=\"note\">Stack contrasts compare update penalties "
                 "against each stack's own static-A control.</p>")
    parts.append(_table(["estimate", "comparison cell", "paired blocks", "unpaired", "mean diff", "CI", "ratio of means",
                         "CI"],
                        [[c["estimate_id"], c["control_cell_id"], c["n_paired_blocks"], c["n_unpaired_blocks"],
                          c["mean_paired_difference"], "[{}, {}]".format(fmt(c["diff_ci_low"]), fmt(c["diff_ci_high"])),
                          c["ratio_of_means"], "[{}, {}]".format(fmt(c["ratio_ci_low"]), fmt(c["ratio_ci_high"]))]
                         for c in res.contrasts]))
    parts.append("<h2>Figures</h2>")
    for item in figure_index:
        parts.append("<h3>{} — {}</h3><img src=\"{}\" alt=\"{} {}\" loading=\"lazy\">".format(
            escape(item["key"]), escape(item["label"]), escape(item["path"].replace(os.sep, "/")),
            escape(item["label"]), escape(item["key"])))
    parts.append("</body></html>\n")
    return "\n".join(parts)
