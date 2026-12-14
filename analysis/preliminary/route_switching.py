"""Reproduce Section 3 and Table 1 claims for the first preliminary study."""

from __future__ import annotations

import csv
from pathlib import Path
from statistics import mean
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = REPO_ROOT / "data" / "preliminary" / "route-switching"

SENDERS = ("tcp", "quiche", "mvfst")


def load_runs(data_dir: Path | str | None = None) -> list[dict[str, str]]:
    """Load per-run rows from route-switching/runs.csv."""
    root = Path(data_dir) if data_dir is not None else DEFAULT_DATA_DIR
    with (root / "runs.csv").open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _by_block(
    rows: list[dict[str, str]],
    workload: str,
    sender: str,
    route: str,
    switched: str,
    interruption_ms: int,
    column: str,
) -> dict[int, float]:
    out: dict[int, float] = {}
    for row in rows:
        if (
            row["workload"] == workload
            and row["sender"] == sender
            and row["route"] == route
            and row["switched"] == switched
            and int(row["interruption_ms"]) == interruption_ms
        ):
            out[int(row["block"])] = float(row[column])
    return out


def _paired_mean_diff(
    treatment: dict[int, float], control: dict[int, float]
) -> float:
    blocks = sorted(set(treatment) & set(control))
    if not blocks or len(blocks) != len(treatment) or len(blocks) != len(control):
        raise ValueError("incomplete block pairing in route-switching data")
    return mean(treatment[b] - control[b] for b in blocks)


def checks(data_dir: Path | str | None = None) -> list[dict[str, object]]:
    """Recompute every paper number for the first preliminary study."""
    rows = load_runs(data_dir)
    senders = sorted({r["sender"] for r in rows})
    workloads = sorted({r["workload"] for r in rows})
    switched_routes = sorted({r["route"] for r in rows if r["switched"] == "yes"})
    nonzero_interruptions = sorted(
        {int(r["interruption_ms"]) for r in rows if int(r["interruption_ms"]) > 0}
    )

    # Small requests on equal-delay switch (20-20) vs source static control (20)
    # and alternate static control (20-alt).
    sparse_int_diffs: dict[str, float] = {}
    sparse_noint_vs_src: dict[str, float] = {}
    sparse_noint_vs_alt: dict[str, float] = {}
    for sender in SENDERS:
        src = _by_block(rows, "small-requests", sender, "20", "no", 0, "window_mean_latency_ms")
        alt = _by_block(rows, "small-requests", sender, "20-alt", "no", 0, "window_mean_latency_ms")
        with_int = _by_block(rows, "small-requests", sender, "20-20", "yes", 120, "window_mean_latency_ms")
        no_int = _by_block(rows, "small-requests", sender, "20-20", "yes", 0, "window_mean_latency_ms")
        sparse_int_diffs[sender] = _paired_mean_diff(with_int, src)
        sparse_noint_vs_src[sender] = _paired_mean_diff(no_int, src)
        sparse_noint_vs_alt[sender] = _paired_mean_diff(no_int, alt)

    sparse_int_min = min(sparse_int_diffs.values())
    sparse_int_max = max(sparse_int_diffs.values())
    sparse_noint_max_src = max(abs(v) for v in sparse_noint_vs_src.values())
    sparse_noint_max_alt = max(abs(v) for v in sparse_noint_vs_alt.values())

    # Two concurrent 12 MB downloads on equal-delay switch (20-20, 120 ms pause)
    # vs source static control (20).
    bulk_int_diffs: dict[str, float] = {}
    bulk_int_pcts: dict[str, float] = {}
    for sender in SENDERS:
        src = _by_block(rows, "downloads", sender, "20", "no", 0, "makespan_s")
        with_int = _by_block(rows, "downloads", sender, "20-20", "yes", 120, "makespan_s")
        bulk_int_diffs[sender] = _paired_mean_diff(with_int, src)
        bulk_int_pcts[sender] = (mean(with_int.values()) / mean(src.values()) - 1.0) * 100.0

    bulk_int_min = min(bulk_int_diffs.values())
    bulk_int_max = max(bulk_int_diffs.values())
    bulk_pct_min = min(bulk_int_pcts.values())
    bulk_pct_max = max(bulk_int_pcts.values())

    return [
        {
            "section": "Table 1",
            "claim": "First study total runs",
            "expected": "1,200",
            "actual": f"{len(rows):,}",
            "ok": len(rows) == 1200,
        },
        {
            "section": "Table 1",
            "claim": "First study senders",
            "expected": "mvfst, quiche, tcp",
            "actual": ", ".join(senders),
            "ok": set(senders) == set(SENDERS),
        },
        {
            "section": "Table 1",
            "claim": "First study route changes",
            "expected": "20-10mbps, 20-20, 20-60",
            "actual": ", ".join(switched_routes),
            "ok": set(switched_routes) == {"20-20", "20-60", "20-10mbps"},
        },
        {
            "section": "Table 1",
            "claim": "First study workloads",
            "expected": "downloads, small-requests",
            "actual": ", ".join(workloads),
            "ok": set(workloads) == {"downloads", "small-requests"},
        },
        {
            "section": "Section 3",
            "claim": "First study forwarding interruption duration",
            "expected": "120 ms",
            "actual": ", ".join(f"{ms} ms" for ms in nonzero_interruptions),
            "ok": nonzero_interruptions == [120],
        },
        {
            "section": "Section 3",
            "claim": "First study equal-delay small-request penalty with 120 ms interruption",
            "expected": "20 to 42 ms",
            "actual": (
                f"{sparse_int_min:.2f} to {sparse_int_max:.2f} ms "
                f"(quiche {sparse_int_diffs['quiche']:+.2f}, "
                f"mvfst {sparse_int_diffs['mvfst']:+.2f}, "
                f"tcp {sparse_int_diffs['tcp']:+.2f})"
            ),
            "ok": round(sparse_int_min) == 20 and round(sparse_int_max) == 42,
        },
        {
            "section": "Section 3",
            "claim": "First study equal-delay small-request difference without interruption",
            "expected": "< 0.1 ms",
            "actual": (
                f"max |diff| {sparse_noint_max_src:.3f} ms vs source "
                f"({sparse_noint_max_alt:.3f} ms vs alt; "
                f"tcp {sparse_noint_vs_src['tcp']:+.3f}, "
                f"quiche {sparse_noint_vs_src['quiche']:+.3f}, "
                f"mvfst {sparse_noint_vs_src['mvfst']:+.3f})"
            ),
            "ok": sparse_noint_max_src < 0.1 and sparse_noint_max_alt < 0.1,
        },
        {
            "section": "Section 3",
            "claim": "First study equal-delay download makespan penalty with 120 ms interruption",
            "expected": "0.07 to 0.26 s",
            "actual": (
                f"{bulk_int_min:.3f} to {bulk_int_max:.3f} s "
                f"(quiche {bulk_int_diffs['quiche']:+.3f}, "
                f"tcp {bulk_int_diffs['tcp']:+.3f}, "
                f"mvfst {bulk_int_diffs['mvfst']:+.3f})"
            ),
            "ok": round(bulk_int_min, 2) == 0.07 and round(bulk_int_max, 2) == 0.26,
        },
        {
            "section": "Section 3",
            "claim": "First study equal-delay download makespan relative increase with 120 ms interruption",
            "expected": "<= 2.5%",
            "actual": (
                f"{bulk_pct_min:.2f}% to {bulk_pct_max:.2f}% "
                f"(rounds to {bulk_pct_max:.1f}%; "
                f"quiche {bulk_int_pcts['quiche']:+.2f}%, "
                f"tcp {bulk_int_pcts['tcp']:+.2f}%, "
                f"mvfst {bulk_int_pcts['mvfst']:+.2f}%)"
            ),
            "ok": round(bulk_pct_max, 1) <= 2.5,
        },
    ]


def main(data_dir: Path | str | None = None) -> int:
    results = checks(data_dir)
    ok = True
    for item in results:
        status = "PASS" if item["ok"] else "FAIL"
        ok = ok and bool(item["ok"])
        print(
            f"[{status}] {item['section']} | {item['claim']}: "
            f"paper={item['expected']} | computed={item['actual']}"
        )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
