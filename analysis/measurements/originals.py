"""Public names for the labels in our original recordings.

The recordings, and the run requests inside them, use the labels from when we ran
the experiments. Everything else in this repository uses the public names.

`runs(results, label)` is the only reader of our plans. It returns plain `Run` objects, so
the extraction itself never sees an original label.
"""

import json

from .downloads import Attempt, Run

# Original study label -> (path under data/, folder name of the raw recordings)
STUDIES = {
    "main": ("migration", "formal.UAqx0btw"),
    "E1": ("followups/quicgo-reset", "e1.yL5dtFKr"),
    "E2": ("followups/neqo-probing", "e2.2lBNF5uW"),
    "E3": ("followups/picoquic-controllers", "e3.7VKr0t1j"),
    "E4": ("followups/picoquic-builds", "e4.pm7aGRFE"),
    "E5": ("followups/additional-conditions", "e5.OIQi4buG"),
    "E6": ("followups/picoquic-c4", "e6.F7Xf4hmv"),
    "E7": ("followups/equal-delay", "e7.JUCyxG2K"),
    "E8": ("followups/equal-delay-cubic", "e8.kDMAb4lo"),
}

# A single number is a path that never switches. "20-20" is a real switch between two 20 ms paths.
ROUTES = {
    "s20": "20", "s36": "36", "s150": "150",
    "n0": "20-20", "du16": "20-36", "ud16": "36-20", "du130": "20-150", "ud130": "150-20", "eq150": "150-150",
}

CHANGES = {"none": "none", "port": "port", "addr_port": "ip-port"}

# (implementation, treatment) -> sender. The main study had no treatments.
SENDERS = {
    ("tcp_tls", ""): "tcp", ("tcp_tls", "tcp"): "tcp",
    ("quic_go", ""): "quic-go", ("quic_go", "keep"): "quic-go-keep", ("quic_go", "reset"): "quic-go-reset",
    ("neqo", ""): "neqo", ("neqo", "stock"): "neqo", ("neqo", "pmtud_stock"): "neqo",
    ("neqo", "no_pmtud"): "neqo-no-discovery",
    ("picoquic", ""): "picoquic-c4", ("picoquic", "c4"): "picoquic-c4", ("picoquic", "c4_stock"): "picoquic-c4",
    ("picoquic", "cubic"): "picoquic-cubic", ("picoquic", "cubic_stock"): "picoquic-cubic",
    ("picoquic", "c4_fix94"): "picoquic-updated-c4", ("picoquic", "cubic_fix94"): "picoquic-updated-cubic",
    ("ngtcp2", ""): "ngtcp2",
}

CONTROLLERS = {
    "tcp": "cubic", "quic-go": "newreno", "quic-go-keep": "newreno", "quic-go-reset": "newreno",
    "neqo": "cubic", "neqo-no-discovery": "cubic", "picoquic-c4": "c4", "picoquic-cubic": "cubic",
    "picoquic-updated-c4": "c4", "picoquic-updated-cubic": "cubic", "ngtcp2": "bbr",
}


def run_id(round_, sender, route, change):
    """Public ID for one run, such as r1-quic-go-20-150-port."""
    return "r%d-%s-%s-%s" % (round_, sender, route, change)


def label_of(study):
    """Original label for a public study name such as quicgo-reset."""
    for label, (path, _) in STUDIES.items():
        if study in (path, path.rsplit("/", 1)[-1]):
            return label
    raise ValueError("unknown study %r. Choose from: %s"
                     % (study, ", ".join(path.rsplit("/", 1)[-1] for path, _ in STUDIES.values())))


def label_from_folder(folder):
    """Original label of a raw folder or unpacked archive, from the name it was recorded under."""
    for label, (_, name) in STUDIES.items():
        if folder.resolve().name == name or (folder / name / "results").is_dir():
            return label
    raise ValueError("cannot tell which study %s holds. Add --study" % folder)


def find_results(folder, label):
    """Find results/ in a raw folder or in an unpacked archive."""
    for path in (folder / "results", folder / STUDIES[label][1] / "results", folder):
        if (path / "study").is_dir():
            return path
    raise ValueError("no results/study folder under %s" % folder)


def read_json(path):
    return json.loads(path.read_text())


def claimed(run_folder, attempt_id):
    return read_json(run_folder / "claims" / (attempt_id + ".json"))["claimed_epoch_ns"]


def read_attempt(folder, request_id, item, recording):
    """One attempt's outcome, after checking that its own request matches the plan."""
    summary = read_json(folder / "summary.json")
    accepted = summary["state"] == "completed_valid"
    if summary["attempt_id"] != folder.name:
        raise ValueError("%s: summary names another attempt" % folder)
    if accepted:
        request, planned = read_json(folder / "pilot_request.json"), item["request"]
        for key in ("stack", "path_case", "transition", "endpoint_image"):
            if request[key] != planned[key]:
                raise ValueError("%s: %s differs from the plan" % (folder, key))
        if request["formal_run_id"] != request_id:
            raise ValueError("%s: request names another run" % folder)
    failure = "" if accepted else summary["infrastructure_failure_class"] or ""
    reason = "" if accepted else summary["state_reason"] or ""
    return Attempt(folder.name, accepted, folder, recording, failure, reason)


def runs(results, label):
    """Every planned run of one of our studies, with public names and all attempts."""
    plans = sorted(results.glob("*_plan.json"))
    if len(plans) != 1:
        raise ValueError("expected one plan in %s, found %d" % (results, len(plans)))
    requests = read_json(plans[0])["requests"]
    if {p.name for p in (results / "study").iterdir()} != {item["id"] for item in requests}:
        raise ValueError("%s: run folders differ from the plan" % results)
    found = []
    for order, item in enumerate(requests, 1):
        request = item["request"]
        sender = SENDERS[request["stack"], item.get("arm") or ""]
        route, change = ROUTES[request["path_case"]], CHANGES[request["transition"]["binding"]]
        folder = results / "study" / item["id"]
        names = sorted((p.name for p in (folder / "attempts").iterdir()), key=lambda name: claimed(folder, name))
        recording = "%s/results/study/%s/attempts/" % (STUDIES[label][1], item["id"])
        run = Run(run_id(item["block"], sender, route, change), order, item["block"], sender, CONTROLLERS[sender],
                  route, change, sender != "ngtcp2",
                  [read_attempt(folder / "attempts" / name, item["id"], item, recording + name) for name in names])
        if sum(a.accepted for a in run.attempts) != 1:
            raise ValueError("%s: expected one accepted attempt" % run.run_id)
        found.append(run)
    if len({run.run_id for run in found}) != len(found):
        raise ValueError("%s: two runs share a public name" % results)
    return found
