"""Combine a study, its senders and its routes into an ordered list of downloads.

Nothing here depends on a particular study. A study is one YAML file in experiments/studies/.
A published study also has <name>.order.txt, the order we ran it in. Any round that file does
not cover exactly gets a seeded shuffle instead.
"""

from dataclasses import dataclass
import hashlib
from itertools import product
from pathlib import Path

import yaml

from experiments.endpoints import launch
from experiments.instrumentation import taps
from experiments.runner.storage import json_sha256

ROOT = Path(__file__).resolve().parents[1]
STUDIES = ROOT / "studies"
CHANGES = ("none", "port", "ip-port")
IMPLEMENTATIONS = ("tcp", "quic-go", "neqo", "picoquic", "ngtcp2")

ORDER_SEED = 2026112701
SEC = 10 ** 9
OBJECT_BYTES = 40_000_000
OBJECT_SHA256 = "178e52236fafb6946795b67a64d409d4fc7077eabc3cd3f8f53032dd67f3af5f"
SWITCH_MIN_NS, SWITCH_SPAN_NS = 6 * SEC, 3 * SEC
AFTER_SWITCH_NS = 30 * SEC
SETUP_NS = 20 * SEC
DRAIN_NS = 2 * SEC
TCP_DEADLINE_MS = 1000
RATE_MBPS, QUEUE_BYTES = 20, 50_000  # the queue holds 20 ms at 20 Mbit/s


class PlanError(ValueError):
    """A study, sender or route that cannot be planned as written."""


@dataclass(frozen=True)
class Download:
    run_id: str
    order: int  # position in the complete study, also when only part of it runs
    round: int
    sender: str
    route: str
    change: str
    seed: int
    switch_ns: int
    allowance_bytes: int


@dataclass(frozen=True)
class Plan:
    study: str
    downloads: tuple
    senders: dict
    routes: dict
    shuffled_rounds: tuple
    skipped_senders: tuple
    config_sha256: str

    @property
    def disk_bytes(self):
        return sum(d.allowance_bytes for d in self.downloads) + taps.RESERVE_BYTES + taps.SCRATCH_BYTES

    def document(self):
        """The contents of plan.json."""
        return dict(
            study=self.study, config_sha256=self.config_sha256, shuffled_rounds=list(self.shuffled_rounds),
            skipped_senders=list(self.skipped_senders), disk_bytes=self.disk_bytes,
            downloads=[dict(run_id=d.run_id, order=d.order, round=d.round, sender=d.sender,
                            controller=self.senders[d.sender]["controller"],
                            server_image=self.senders[d.sender]["server_image"], route=d.route, change=d.change,
                            switch_offset_ns=d.switch_ns, allowance_bytes=d.allowance_bytes,
                            request_sha256=json_sha256(build_request(self, d)))
                       for d in self.downloads])


def _load(path):
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise PlanError(f"cannot read {path.name}: {error}") from error
    if not isinstance(value, dict):
        raise PlanError(f"{path.name} must hold a mapping")
    return value


def load_senders(path=ROOT / "senders.yaml"):
    senders = _load(path)
    for name, sender in senders.items():
        needed = {"implementation", "controller", "server_image", "client_image"}
        if sender.get("implementation") not in IMPLEMENTATIONS:
            raise PlanError(f"sender {name}: implementation must be one of {', '.join(IMPLEMENTATIONS)}")
        if sender["implementation"] != "tcp":
            needed |= {"server", "client"}
        unknown = set(sender) - needed - {"server_env", "optional"}
        if needed - set(sender) or unknown:
            raise PlanError(f"sender {name}: missing {sorted(needed - set(sender))}, unknown {sorted(unknown)}")
        if sender["implementation"] == "tcp" and (sender["server_image"], sender["client_image"]) != ("tcp", "tcp"):
            raise PlanError(f"sender {name}: both TCP endpoints use the image tcp")
    return senders


def load_routes(path=ROOT / "routes.yaml"):
    routes = {str(name): route for name, route in _load(path).items()}
    for name, route in routes.items():
        rtts = [route.get(key) for key in ("before", "after") if key in route]
        if "before" not in route or set(route) - {"before", "after"} or not all(rtt in (20, 36, 150) for rtt in rtts):
            raise PlanError(f"route {name}: give before, and after if it switches, as 20, 36 or 150")
        if name != "-".join(map(str, rtts)):
            raise PlanError(f"route {name}: name it {'-'.join(map(str, rtts))}")
    return routes


def studies():
    return sorted(path.stem for path in STUDIES.glob("*.yaml"))


def run_id(round_, sender, route, change):
    return f"r{round_}-{sender}-{route}-{change}"


def round_seed(round_):
    return int(json_sha256([ORDER_SEED, "formal", round_])[:8], 16)


def switch_offset_ns(seed):
    """Seeded switch time in [6, 9) s. Every download of a round switches at the same time."""
    # The text is part of the original draw. Changing it would change every switch time.
    digest = hashlib.sha256(f"design-v2:switch:{seed}:bulk:s20".encode()).digest()
    return SWITCH_MIN_NS + (int.from_bytes(digest[:8], "big") * SWITCH_SPAN_NS >> 64)


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _conditions(name, study, senders, routes):
    conditions = []
    for entry in study.get("runs") or []:
        if not isinstance(entry, dict) or set(entry) != {"route", "change", "sender"}:
            raise PlanError(f"study {name}: every run needs route, change and sender")
        conditions += [(sender, str(route), change) for route, change, sender in product(
            _as_list(entry["route"]), _as_list(entry["change"]), _as_list(entry["sender"]))]
    if not conditions:
        raise PlanError(f"study {name}: no runs")
    for sender, route, change in conditions:
        if sender not in senders or route not in routes or change not in CHANGES:
            raise PlanError(f"study {name}: unknown sender, route or change in {sender} / {route} / {change}")
        if change != "none" and "after" not in routes[route]:
            raise PlanError(f"study {name}: {route} never switches, so its change must be none")
    if len(set(conditions)) != len(conditions):
        raise PlanError(f"study {name}: the same run is listed twice")
    return conditions


def build_plan(name, sender=None, rounds=None, studies_dir=STUDIES, senders=None, routes=None):
    """Plan a study, or only its first `rounds` rounds, or only the senders in `sender` (comma separated)."""
    path = Path(studies_dir) / f"{name}.yaml"
    if not path.is_file():
        raise PlanError(f"unknown study {name!r}. Choose one of: {', '.join(studies())}")
    senders = load_senders() if senders is None else senders
    routes = load_routes() if routes is None else routes
    study = _load(path)
    total = study.get("rounds")
    if type(total) is not int or total < 1 or set(study) != {"rounds", "runs"}:
        raise PlanError(f"study {name}: give rounds, a positive number, and runs")
    wanted_rounds = total if rounds is None else rounds
    if not 1 <= wanted_rounds <= total:
        raise PlanError(f"study {name} has {total} round(s), so --rounds must be 1 to {total}")
    conditions = _conditions(name, study, senders, routes)
    listed = {condition[0] for condition in conditions}
    chosen = None if sender is None else {item.strip() for item in sender.split(",") if item.strip()}
    if chosen is not None and (not chosen or chosen - listed):
        raise PlanError(f"study {name} has no sender {', '.join(sorted(chosen - listed)) or sender!r}. "
                        f"It has: {', '.join(sorted(listed))}")
    if chosen is None:
        chosen = {item for item in listed if not senders[item].get("optional")}

    order_path = path.with_suffix(".order.txt")
    published = order_path.read_text(encoding="utf-8").split() if order_path.is_file() else []
    downloads, shuffled, position = [], [], 0
    for round_ in range(1, total + 1):
        seed = round_seed(round_)
        by_id = {run_id(round_, *condition): condition for condition in conditions}
        order = [item for item in published if item.startswith(f"r{round_}-")]
        if len(order) != len(by_id) or set(order) != set(by_id):
            order = sorted(by_id, key=lambda item: json_sha256([seed, item]))
            if round_ <= wanted_rounds:
                shuffled.append(round_)
        for item in order:
            position += 1
            who, route, change = by_id[item]
            if round_ <= wanted_rounds and who in chosen:
                downloads.append(Download(
                    item, position, round_, who, route, change, seed, switch_offset_ns(seed),
                    taps.storage_bytes(senders[who]["implementation"], route, change)))
    used_senders = {key: senders[key] for key in sorted({d.sender for d in downloads})}
    used_routes = {key: routes[key] for key in sorted({d.route for d in downloads})}
    return Plan(name, tuple(downloads), used_senders, used_routes, tuple(shuffled),
                tuple(sorted(listed - chosen)) if sender is None else (),
                json_sha256(dict(study=name, rounds=total, runs=sorted(conditions), senders=used_senders,
                                 routes=used_routes)))


def _path(rtt_ms):
    # Four delayed hops make one round trip.
    return dict(forward_mbps=RATE_MBPS, reverse_mbps=RATE_MBPS, hop_delay_ms=rtt_ms / 4,
                qdisc_hierarchy=["htb", "netem", "bfifo"], queue_limit_bytes=QUEUE_BYTES, queue_limit_packets=None,
                queue_policy="shared_bytes_20ms")


def build_request(plan, download, images=None, origin_ns=0, attempt_id=None, stall_threshold_ms=5.0):
    """Everything the testbed needs for one attempt.

    The field names are the ones in our original recordings, so one reader handles both.
    `images` maps image keys to local image IDs. `origin_ns` is the planned zero of the run clock.
    """
    sender, route = plan.senders[download.sender], plan.routes[download.route]
    implementation, switches = sender["implementation"], "after" in route
    tcp = implementation == "tcp"
    switch, end = download.switch_ns, download.switch_ns + AFTER_SWITCH_NS
    identity = dict(schema_version=1, campaign_id=plan.study, config_sha256=plan.config_sha256,
                    run_id=download.run_id)
    if attempt_id is not None:
        identity["attempt_id"] = attempt_id
    work = dict(
        identity=identity, workload="bulk" if tcp else "bulk_interop", session_count=1, seed=download.seed,
        monotonic_origin_ns=origin_ns, start_offset_ns=SEC // 2, observation_end_offset_ns=end,
        connect_timeout_ns=3 * SEC // 2, request_timeout_ns=end, progress_interval_ns=25_000_000,
        draw_algorithm="one seeded switch time in [6, 9) s per round; one verified 40 MB download, "
                       "observed until 30 s after the switch",
        phase_distribution="single session at phase 0", think_distribution=None,
        objects=dict(bulk=dict(path="/bulk.bin", bytes=OBJECT_BYTES, sha256=OBJECT_SHA256)),
        sessions=[dict(session_id="s0", phase_ns=0, requests=["bulk"], think_times_ns=[])])
    capture = taps.capture_taps(implementation, download.route, download.change)
    request = dict(
        request_version=1, identity=dict(identity), stack=implementation, workload="bulk_interop",
        path_case=download.route, update_mode="update_no_interruption" if switches else "static_b",
        requested_interruption_ms=0 if switches else None,
        paths=dict(a=_path(route["before"]), b=_path(route["after"]) if switches else None),
        topology_mode="S", sweep_v3=True, cbr=None, migration_profile="formal_full",
        migration_tcp_sender=tcp, migration_taps={tap: list(settings) for tap, settings in capture.items()},
        transition=dict(binding=download.change, cutover_variant="paired_purge"),
        endpoint_image=sender["server_image"], switch_offset_ns=switch, setup_allowance_ns=SETUP_NS,
        transition_delay_ns=3 * SEC, post_transition_window_ns=3 * SEC, drain_grace_ns=DRAIN_NS,
        stall_detector=dict(enabled=True, max_oversleep_ms=float(stall_threshold_ms)), workload_plan=work)
    if tcp:
        request.update(tcp_deadline_ms=TCP_DEADLINE_MS, commands=launch.tcp_commands(work, TCP_DEADLINE_MS))
    else:
        ids = images or {}
        roles = {role: dict(image=sender[role + "_image"], image_id=ids.get(sender[role + "_image"]), entrypoint=[])
                 for role in ("client", "server")}
        request.update(interface_rx=True, reference=dict(spec="experiments/senders.yaml", **roles),
                       commands=launch.quic_commands(sender, work))
    return request
