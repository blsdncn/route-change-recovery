"""Which downloads are behind every figure, table and key number in the paper.

A condition is (study, sender, route, change). Figures, tables and checks read this file and
never choose data themselves. `printed` is always the value as it appears in the paper.
Senders and routes are explained in experiments/senders.yaml and experiments/routes.yaml.
"""

from typing import NamedTuple


class Condition(NamedTuple):
    study: str
    sender: str
    route: str
    change: str

    def __str__(self):
        return "%s: %s %s %s" % self


# Study names, as used in the data folders.
MAIN = "migration"
QUICGO = "quicgo-reset"
NEQO = "neqo-probing"
CONTROLLERS = "picoquic-controllers"
BUILDS = "picoquic-builds"
MORE = "additional-conditions"
C4 = "picoquic-c4"
EQUAL = "equal-delay"
EQUAL_CUBIC = "equal-delay-cubic"
STUDY_FOLDERS = {MAIN: "migration", **{name: "followups/" + name for name in (
    QUICGO, NEQO, CONTROLLERS, BUILDS, MORE, C4, EQUAL, EQUAL_CUBIC)}}
FOLLOWUPS = tuple(name for name in STUDY_FOLDERS if name != MAIN)


# ---------------------------------------------------------------- Figures

CHANGES = (("Route only", "none"), ("New port", "port"), ("New IP + port", "ip-port"))
MAIN_SENDERS = (("TCP+TLS", "tcp"), ("quic-go", "quic-go"), ("neqo", "neqo"), ("picoquic", "picoquic-c4"))

# Figure 2 uses every route and change for the four main senders, beside both static paths.
# Figure 3 is its 20 to 150 ms column, with the five runs of each condition.
FIGURE_2_ROUTES = ("20-20", "20-36", "36-20", "20-150", "150-20")
FIGURE_3_ROUTE = "20-150"

# The labels printed in Figure 2, in seconds, for Route only, New port and New IP + port.
# A label appears only where the median is above both controls.
FIGURE_2_LABELS = {
    ("tcp", "20-20"): ("≈0", "+0.1", "+0.1"),
    ("tcp", "20-36"): (None, "+0.2", "+0.2"),
    ("tcp", "36-20"): ("≈0", "+0.1", "+0.1"),
    ("tcp", "20-150"): ("+4.0", "+5.2", "+5.1"),
    ("tcp", "150-20"): (None, None, "+0.4"),
    ("quic-go", "20-20"): (None, "+0.03", "+0.03"),
    ("quic-go", "20-36"): (None, "+0.03", "+0.04"),
    ("quic-go", "36-20"): ("≈0", "+0.04", "+0.05"),
    ("quic-go", "20-150"): ("+7.0", None, None),
    ("quic-go", "150-20"): (None, None, None),
    ("neqo", "20-20"): ("+0.01", "+0.1", "+0.1"),
    ("neqo", "20-36"): (None, "+0.2", "+0.2"),
    ("neqo", "36-20"): (None, "+0.2", "+0.2"),
    ("neqo", "20-150"): (None, "+0.05", "+0.1"),
    ("neqo", "150-20"): (None, None, None),
    ("picoquic-c4", "20-20"): (None, "+0.2", "+0.1"),
    ("picoquic-c4", "20-36"): (None, None, None),
    ("picoquic-c4", "36-20"): (None, None, None),
    ("picoquic-c4", "20-150"): (None, None, None),
    ("picoquic-c4", "150-20"): (None, None, None),
}

# Window traces. Each figure line is (legend label, condition).
FIGURE_4 = (
    ("Route only", Condition(MAIN, "quic-go", "20-150", "none")),
    ("New port", Condition(MAIN, "quic-go", "20-150", "port")),
)
FIGURE_6 = (
    ("PMTUD on", Condition(NEQO, "neqo", "20-150", "ip-port")),
    ("PMTUD off", Condition(NEQO, "neqo-no-discovery", "20-150", "ip-port")),
)
FIGURE_7 = (
    ("Original, new IP + port", Condition(BUILDS, "picoquic-cubic", "20-150", "ip-port")),
    ("Updated, new port", Condition(BUILDS, "picoquic-updated-cubic", "20-150", "port")),
    ("Updated, new IP + port", Condition(BUILDS, "picoquic-updated-cubic", "20-150", "ip-port")),
)

# Figure 5 plots the first condition minus the second, within each round.
FIGURE_5 = (
    ("PMTUD on", Condition(NEQO, "neqo", "20-150", "ip-port"), Condition(NEQO, "neqo", "20-150", "none")),
    ("PMTUD off", Condition(NEQO, "neqo-no-discovery", "20-150", "ip-port"),
     Condition(NEQO, "neqo-no-discovery", "20-150", "none")),
)


def _column(static_20, static_150, none, port, ip_port):
    """One Figure 8 column from five (study, sender) pairs."""
    cells = (static_20, "20", "none"), (static_150, "150", "none"), (none, "20-150", "none"), (
        port, "20-150", "port"), (ip_port, "20-150", "ip-port")
    return {(route, change): Condition(*where, route, change) for where, route, change in cells}


# Figure 8 fills gaps in one study from another, so each column names its five sources in the
# order 20 ms path, 150 ms path, route only, new port, new IP and port. The Keep patch acts only
# when the address changes, so its first three cells ran the default policy.
FIGURE_8 = (
    ("TCP+TLS", (("Original", _column(*[(MAIN, "tcp")] * 5)),)),
    ("quic-go", (
        ("Original", _column(*[(MAIN, "quic-go")] * 5)),
        ("Keep\nour patch", _column(*[(QUICGO, "quic-go-reset")] * 3, (QUICGO, "quic-go-keep"), (MORE, "quic-go-keep"))))),
    ("neqo", (
        ("Original", _column(*[(MAIN, "neqo")] * 5)),
        ("PMTUD off", _column((MORE, "neqo-no-discovery"), (NEQO, "neqo-no-discovery"), (NEQO, "neqo-no-discovery"),
                              (MORE, "neqo-no-discovery"), (NEQO, "neqo-no-discovery"))))),
    ("picoquic", (
        ("Original\nC4", _column(*[(MAIN, "picoquic-c4")] * 5)),
        ("Original\nCUBIC", _column((C4, "picoquic-cubic"), (CONTROLLERS, "picoquic-cubic"), (CONTROLLERS, "picoquic-cubic"),
                                    (MORE, "picoquic-cubic"), (CONTROLLERS, "picoquic-cubic"))),
        ("Updated\nC4", _column(*[(C4, "picoquic-updated-c4")] * 5)),
        ("Updated\nCUBIC", _column((MORE, "picoquic-updated-cubic"), (BUILDS, "picoquic-updated-cubic"),
                                   (MORE, "picoquic-updated-cubic"), (BUILDS, "picoquic-updated-cubic"),
                                   (BUILDS, "picoquic-updated-cubic"))))),
)


def plotted(figure):
    """Every condition that a figure draws."""
    if figure in (2, 3):
        routes = FIGURE_2_ROUTES if figure == 2 else (FIGURE_3_ROUTE,)
        paths = {path for route in routes for path in route.split("-")}
        return {Condition(MAIN, sender, route, change) for _, sender in MAIN_SENDERS
                for route, change in [*((r, c) for r in routes for _, c in CHANGES), *((p, "none") for p in paths)]}
    if figure == 8:
        return {condition for _, columns in FIGURE_8 for _, column in columns for condition in column.values()}
    lines = {4: FIGURE_4, 5: FIGURE_5, 6: FIGURE_6, 7: FIGURE_7}.get(figure, ())
    return {condition for _, *conditions in lines for condition in conditions}


# ---------------------------------------------------------------- Tables

class Cell(NamedTuple):
    """A median download time, or a paired median when there is a baseline."""

    printed: str
    condition: Condition
    baseline: Condition = None


TABLE_3 = {
    "title": "Table 3. Median picoquic download times in seconds for the 20 to 150 ms switch",
    "columns": ("", "Original build, C4", "Original build, CUBIC", "Updated build, C4", "Updated build, CUBIC"),
    "rows": (
        ("150 ms, no switch", (
            Cell("19.26", Condition(CONTROLLERS, "picoquic-c4", "150", "none")),
            Cell("18.55", Condition(CONTROLLERS, "picoquic-cubic", "150", "none")),
            Cell("19.31", Condition(C4, "picoquic-updated-c4", "150", "none")),
            Cell("18.54", Condition(BUILDS, "picoquic-updated-cubic", "150", "none")))),
        ("Route only", (
            Cell("18.13", Condition(CONTROLLERS, "picoquic-c4", "20-150", "none")),
            Cell("23.07", Condition(CONTROLLERS, "picoquic-cubic", "20-150", "none")),
            Cell("18.20", Condition(C4, "picoquic-updated-c4", "20-150", "none")),
            Cell("23.75", Condition(MORE, "picoquic-updated-cubic", "20-150", "none")))),
        ("New port", (
            Cell("19.01", Condition(MAIN, "picoquic-c4", "20-150", "port")),  # The cell the paper marks with *
            Cell("24.91", Condition(MORE, "picoquic-cubic", "20-150", "port")),
            Cell("19.51", Condition(C4, "picoquic-updated-c4", "20-150", "port")),
            Cell("24.30", Condition(BUILDS, "picoquic-updated-cubic", "20-150", "port")))),
        ("New IP + port", (
            Cell("18.56", Condition(CONTROLLERS, "picoquic-c4", "20-150", "ip-port")),
            Cell("24.89", Condition(CONTROLLERS, "picoquic-cubic", "20-150", "ip-port")),
            Cell("19.21", Condition(C4, "picoquic-updated-c4", "20-150", "ip-port")),
            Cell("18.66", Condition(BUILDS, "picoquic-updated-cubic", "20-150", "ip-port")))),
    ),
}

# Keep and Reset in one row come from one study. The NewReno and C4 controls come from another.
TABLE_4 = {
    "title": "Table 4. Median download times in seconds for the 20 to 150 ms switch with a new IP and port",
    "columns": ("Controller", "Keep", "Reset", "No switch"),
    "rows": (
        ("NewReno (quic-go)", (
            Cell("29.06", Condition(MORE, "quic-go-keep", "20-150", "ip-port")),
            Cell("19.11", Condition(MORE, "quic-go-reset", "20-150", "ip-port")),
            Cell("19.64", Condition(QUICGO, "quic-go-reset", "150", "none")))),
        ("CUBIC (picoquic)", (
            Cell("24.86", Condition(BUILDS, "picoquic-cubic", "20-150", "ip-port")),
            Cell("18.66", Condition(BUILDS, "picoquic-updated-cubic", "20-150", "ip-port")),
            Cell("18.54", Condition(BUILDS, "picoquic-updated-cubic", "150", "none")))),
        ("C4 (picoquic)", (
            Cell("18.95", Condition(BUILDS, "picoquic-c4", "20-150", "ip-port")),
            Cell("19.22", Condition(BUILDS, "picoquic-updated-c4", "20-150", "ip-port")),
            Cell("19.31", Condition(C4, "picoquic-updated-c4", "150", "none")))),
    ),
}


def _extra(printed, study, sender, change, baseline_sender=None):
    return Cell(printed, Condition(study, sender, "150-150", change),
                Condition(study, baseline_sender or sender, "150-150", "none"))


# Every cell is the median of paired differences from route only in the same study. Keep equals
# the default policy until an address changes, so its baseline is the default server. Both CUBIC
# rows come from equal-delay-cubic, although equal-delay also ran the updated build.
TABLE_5 = {
    "title": "Table 5. Median extra download time in seconds when the address changed between two 150 ms paths",
    "columns": ("Sender", "New port", "New IP and port"),
    "rows": (
        ("TCP+TLS", (_extra("+4.97", EQUAL, "tcp", "port"), _extra("+7.17", EQUAL, "tcp", "ip-port"))),
        ("quic-go, Reset", (_extra("+1.10", EQUAL, "quic-go-reset", "port"), _extra("+1.08", EQUAL, "quic-go-reset", "ip-port"))),
        ("quic-go, Keep", (_extra("+1.87", EQUAL, "quic-go-keep", "port", "quic-go-reset"), None)),
        ("neqo, discovery on", (_extra("+4.39", EQUAL, "neqo", "port"), _extra("+5.94", EQUAL, "neqo", "ip-port"))),
        ("neqo, discovery off", (
            _extra("+1.02", EQUAL, "neqo-no-discovery", "port"), _extra("+0.68", EQUAL, "neqo-no-discovery", "ip-port"))),
        ("picoquic CUBIC, original", (
            _extra("+0.33", EQUAL_CUBIC, "picoquic-cubic", "port"), _extra("+0.39", EQUAL_CUBIC, "picoquic-cubic", "ip-port"))),
        ("picoquic CUBIC, updated", (
            _extra("+1.49", EQUAL_CUBIC, "picoquic-updated-cubic", "port"),
            _extra("+0.67", EQUAL_CUBIC, "picoquic-updated-cubic", "ip-port"))),
    ),
}


# ---------------------------------------------------------------- Key numbers in the text

class KeyNumber(NamedTuple):
    """One number the text states. `how` names a method in key_numbers.py."""

    sections: str
    claim: str
    printed: str
    how: str
    conditions: tuple
    options: dict = {}


def _main(sender, route="20-150", change="none"):
    return Condition(MAIN, sender, route, change)


_NEQO_ON, _NEQO_OFF = FIGURE_6[0][1], FIGURE_6[1][1]
_NEQO_ON_ROUTE, _NEQO_OFF_ROUTE = FIGURE_5[0][2], FIGURE_5[1][2]
_OLD_CUBIC, _NEW_CUBIC_PORT, _NEW_CUBIC = (condition for _, condition in FIGURE_7)
_OLD_C4, _NEW_C4 = Condition(BUILDS, "picoquic-c4", "20-150", "ip-port"), Condition(BUILDS, "picoquic-updated-c4", "20-150", "ip-port")
_KEEP, _RESET = (Condition(QUICGO, "quic-go-" + policy, "20-150", "port") for policy in ("keep", "reset"))
_KEEP_20, _RESET_20 = (Condition(QUICGO, "quic-go-" + policy, "20-20", "port") for policy in ("keep", "reset"))
_KEEP_IP, _RESET_IP = (Condition(MORE, "quic-go-" + policy, "20-150", "ip-port") for policy in ("keep", "reset"))


def _controller(sender, route, change):
    return Condition(CONTROLLERS, sender, route, change)


def _c4(change):
    return Condition(C4, "picoquic-updated-c4", "20-150", change)


def _equal(sender, change):
    return Condition(EQUAL, sender, "150-150", change)


def _equal_cubic(sender, change):
    return Condition(EQUAL_CUBIC, sender, "150-150", change)


# For a paired method the first condition minus the second gives the number, so the slower one
# comes first. "5 of 5" counts the rounds in which the first condition took longer.
KEY_NUMBERS = (
    # How much was measured
    KeyNumber("1, 4", "Downloads in the main study", "360", "downloads", (MAIN,)),
    KeyNumber("4", "Conditions per implementation", "18", "conditions per sender", (MAIN,)),
    KeyNumber("4", "Rounds with one shared switch time between 6 and 9 s", "5 of 5", "rounds sharing a switch time", (MAIN,)),
    KeyNumber("4", "Attempts in the main study", "372", "attempts", (MAIN,)),
    KeyNumber("4", "Main study attempts that were repeated", "12", "rejected attempts", (MAIN,)),
    KeyNumber("4", "Repeated main study runs that succeeded on the second try", "12 of 12", "second tries", (MAIN,)),
    KeyNumber("4", "Follow-up experiments", "8", "studies", FOLLOWUPS),
    KeyNumber("4", "Additional downloads in the follow-ups", "380", "downloads", FOLLOWUPS),
    KeyNumber("4", "Downloads in the first equal-delay experiment", "125", "downloads", (EQUAL,)),
    KeyNumber("4", "Downloads in the CUBIC equal-delay experiment", "40", "downloads", (EQUAL_CUBIC,)),

    # Section 5
    KeyNumber("1", "TCP+TLS after 20 to 150 ms, longer than the 150 ms path", "4.02 s", "paired median",
              (_main("tcp"), _main("tcp", "150"))),
    KeyNumber("1", "quic-go after 20 to 150 ms, longer than the 150 ms path", "6.97 s", "paired median",
              (_main("quic-go"), _main("quic-go", "150"))),
    KeyNumber("5", "TCP+TLS after 20 to 150 ms, longer than the slower control", "4.02 s", "extra median", (_main("tcp"),)),
    KeyNumber("5", "The same, smallest round", "3.38 s", "extra minimum", (_main("tcp"),)),
    KeyNumber("5", "The same, largest round", "5.32 s", "extra maximum", (_main("tcp"),)),
    KeyNumber("5", "The same, rounds longer than both controls", "5 of 5", "extra rounds", (_main("tcp"),)),
    KeyNumber("5", "quic-go after 20 to 150 ms, longer than the slower control", "6.97 s", "extra median", (_main("quic-go"),)),
    KeyNumber("5", "The same, smallest round", "6.83 s", "extra minimum", (_main("quic-go"),)),
    KeyNumber("5", "The same, largest round", "8.52 s", "extra maximum", (_main("quic-go"),)),
    KeyNumber("5", "The same, rounds longer than both controls", "5 of 5", "extra rounds", (_main("quic-go"),)),
    KeyNumber("5", "quic-go after 150 to 20 ms, rounds between the two controls", "5 of 5", "rounds between controls",
              (_main("quic-go", "150-20"),)),
    KeyNumber("5", "TCP+TLS after 150 to 20 ms, rounds longer than the slower control", "3 of 5", "extra rounds",
              (_main("tcp", "150-20"),)),
    KeyNumber("5", "Senders whose 20 to 36 ms median is below the slower control", "4 of 4", "medians below slower control",
              tuple(_main(s, "20-36") for _, s in MAIN_SENDERS)),
    KeyNumber("5", "Largest median difference between two 20 ms paths, any sender", "< 0.1 s", "largest extra median",
              tuple(_main(s, "20-20") for _, s in MAIN_SENDERS)),
    KeyNumber("5", "TCP+TLS median after 20 to 150 ms", "24.13 s", "median", (_main("tcp"),)),
    KeyNumber("5", "neqo median after 20 to 150 ms", "24.27 s", "median", (_main("neqo"),)),
    KeyNumber("5", "TCP+TLS median on the 150 ms path", "19.95 s", "median", (_main("tcp", "150"),)),
    KeyNumber("5", "neqo median on the 150 ms path", "26.44 s", "median", (_main("neqo", "150"),)),
    KeyNumber("5", "neqo after 20 to 150 ms, rounds longer than the slower control", "0 of 5", "extra rounds", (_main("neqo"),)),
    KeyNumber("5, 8", "picoquic after 20 to 150 ms, rounds longer than the slower control", "0 of 5", "extra rounds",
              (_main("picoquic-c4"),)),

    # Section 6
    KeyNumber("6", "quic-go at 20 ms, added by a new port", "37 ms", "paired median",
              (_main("quic-go", "20-20", "port"), _main("quic-go", "20-20"))),
    KeyNumber("Abstract, 1, 6, 11", "quic-go after 20 to 150 ms, saved by a new port", "7.54 s", "paired median",
              (_main("quic-go"), _main("quic-go", change="port"))),
    KeyNumber("6", "The same, smallest round", "7.39 s", "paired minimum", (_main("quic-go"), _main("quic-go", change="port"))),
    KeyNumber("6", "The same, largest round", "9.00 s", "paired maximum", (_main("quic-go"), _main("quic-go", change="port"))),
    KeyNumber("6", "The same, rounds in which the new port finished sooner", "5 of 5", "paired rounds",
              (_main("quic-go"), _main("quic-go", change="port"))),
    KeyNumber("6", "quic-go after 20 to 150 ms, saved by a new IP and port", "7.53 s", "paired median",
              (_main("quic-go"), _main("quic-go", change="ip-port"))),
    KeyNumber("1, 6, 11", "TCP+TLS after 20 to 150 ms, added by a new port", "0.97 s", "paired median",
              (_main("tcp", change="port"), _main("tcp"))),
    KeyNumber("1, 6, 7, 11", "neqo after 20 to 150 ms, added by a new port", "2.30 s", "paired median",
              (_main("neqo", change="port"), _main("neqo"))),
    KeyNumber("1, 6, 11", "picoquic after 20 to 150 ms, added by a new port", "0.93 s", "paired median",
              (_main("picoquic-c4", change="port"), _main("picoquic-c4"))),
    KeyNumber("6", "quic-go window after the reset", "38.4 kB", "smallest window", (FIGURE_4[1][1],)),
    KeyNumber("6", "quic-go with a new port, time to 375 kB", "0.88 s", "time to 375 kB", (FIGURE_4[1][1],)),
    KeyNumber("6", "quic-go with a new port, runs that passed 375 kB", "5 of 5", "runs reaching 375 kB", (FIGURE_4[1][1],)),
    KeyNumber("6", "quic-go with a new port, window after two cuts", "280 kB", "window after cuts", (FIGURE_4[1][1],),
              {"after_ms": 900, "before_ms": 1500, "cuts": 2, "step": "1E1"}),
    KeyNumber("6", "quic-go with rerouting alone, runs that reached 375 kB", "0 of 5", "runs reaching 375 kB", (FIGURE_4[0][1],)),
    KeyNumber("6, 10", "Keep attempts with a new port that were repeated", "9 of 19", "rejected of attempts", (QUICGO,),
              {"sender": "quic-go-keep", "change": "port"}),
    KeyNumber("6, 10", "Reset attempts with a new port that were repeated", "4 of 14", "rejected of attempts", (QUICGO,),
              {"sender": "quic-go-reset", "change": "port"}),
    KeyNumber("6, 10", "All attempts in that experiment that were repeated", "27 of 67", "rejected of attempts", (QUICGO,)),
    KeyNumber("6, 9", "Keep longer than Reset after 20 to 150 ms and a new port", "9.99 s", "paired median", (_KEEP, _RESET)),
    KeyNumber("6", "The same, rounds in which Keep took longer", "5 of 5", "paired rounds", (_KEEP, _RESET)),
    KeyNumber("6", "Reset longer than Keep at 20 ms with a new port", "9 ms", "paired median", (_RESET_20, _KEEP_20)),
    KeyNumber("6", "The same, rounds in which Reset took longer", "5 of 5", "paired rounds", (_RESET_20, _KEEP_20)),
    KeyNumber("6, 9", "Keep longer than Reset after a new IP and port", "9.89 s", "paired median", (_KEEP_IP, _RESET_IP)),
    KeyNumber("6, 9", "The same, rounds in which Keep took longer", "5 of 5", "paired rounds", (_KEEP_IP, _RESET_IP)),
    KeyNumber("10", "Attempts repeated in that later comparison", "0 of 10", "rejected of attempts", (MORE,),
              {"sender": ("quic-go-keep", "quic-go-reset"), "change": "ip-port"}),
    KeyNumber("6", "Keep runs that lost 30% of the window to the old port before using the new one", "10 of 10",
              "cut by 30% before new address", (_KEEP, _KEEP_IP)),

    # Section 7
    KeyNumber("7", "Size of neqo's largest probe, in bytes", "1999", "probe size", (_main("neqo", change="port"), _NEQO_ON)),
    KeyNumber("7", "neqo after a new port, first window cut", "1 s", "first cut time", (_main("neqo", change="port"),)),
    KeyNumber("7", "neqo with discovery, early cuts caused by packets that never left the server", "15 of 15",
              "cuts from unsent packets", (_NEQO_ON,), {"after_ms": 900, "before_ms": 1600}),
    KeyNumber("7", "neqo with discovery, added by a new IP and port", "2.05 s", "paired median", (_NEQO_ON, _NEQO_ON_ROUTE)),
    KeyNumber("7", "The same, rounds in which the change took longer", "5 of 5", "paired rounds", (_NEQO_ON, _NEQO_ON_ROUTE)),
    KeyNumber("7", "neqo without discovery, saved by a new IP and port", "3.66 s", "paired median", (_NEQO_OFF_ROUTE, _NEQO_OFF)),
    KeyNumber("7", "The same, rounds in which the change finished sooner", "5 of 5", "paired rounds", (_NEQO_OFF_ROUTE, _NEQO_OFF)),
    KeyNumber("7", "Saved by disabling discovery, new IP and port", "5.25 s", "paired median", (_NEQO_ON, _NEQO_OFF)),
    KeyNumber("7", "Route-only rounds shortened by disabling discovery", "2 of 5", "paired rounds", (_NEQO_ON_ROUTE, _NEQO_OFF_ROUTE)),
    KeyNumber("7", "Saved by disabling discovery on the 150 ms path", "3.68 s", "paired median",
              (Condition(NEQO, "neqo", "150", "none"), Condition(NEQO, "neqo-no-discovery", "150", "none"))),
    KeyNumber("7", "neqo without discovery, saved by a new port", "3.63 s", "paired median",
              (Condition(MORE, "neqo-no-discovery", "20-150", "none"), Condition(MORE, "neqo-no-discovery", "20-150", "port"))),
    KeyNumber("7", "The same, rounds in which the new port finished sooner", "5 of 5", "paired rounds",
              (Condition(MORE, "neqo-no-discovery", "20-150", "none"), Condition(MORE, "neqo-no-discovery", "20-150", "port"))),
    KeyNumber("7", "neqo with discovery, runs with three early window cuts", "5 of 5", "runs with cuts", (_NEQO_ON,),
              {"after_ms": 900, "before_ms": 1600, "cuts": 3}),
    KeyNumber("7", "neqo with discovery, window before those cuts", "167 kB", "window before cuts", (_NEQO_ON,),
              {"after_ms": 900, "before_ms": 1600, "cuts": 3}),
    KeyNumber("7", "neqo with discovery, window after those cuts", "57.3 kB", "window after cuts", (_NEQO_ON,),
              {"after_ms": 900, "before_ms": 1600, "cuts": 3}),
    KeyNumber("7", "neqo with discovery, time to 375 kB", "12.45 s", "time to 375 kB", (_NEQO_ON,)),
    KeyNumber("7", "neqo without discovery, time to 375 kB", "1.20 s", "time to 375 kB", (_NEQO_OFF,)),

    # Section 8
    KeyNumber("8", "quic-go after 20 to 150 ms, rounds longer than its 150 ms control", "5 of 5", "paired rounds",
              (_main("quic-go"), _main("quic-go", "150"))),
    KeyNumber("8", "picoquic after 20 to 150 ms, rounds shorter than its 150 ms control", "5 of 5", "paired rounds",
              (_main("picoquic-c4", "150"), _main("picoquic-c4"))),
    KeyNumber("8", "C4 longer than CUBIC on the 150 ms path", "0.67 s", "paired median",
              (_controller("picoquic-c4", "150", "none"), _controller("picoquic-cubic", "150", "none"))),
    KeyNumber("8", "The same, rounds", "5 of 5", "paired rounds",
              (_controller("picoquic-c4", "150", "none"), _controller("picoquic-cubic", "150", "none"))),
    KeyNumber("8", "CUBIC longer than C4 after rerouting alone", "4.90 s", "paired median",
              (_controller("picoquic-cubic", "20-150", "none"), _controller("picoquic-c4", "20-150", "none"))),
    KeyNumber("8", "The same, rounds", "5 of 5", "paired rounds",
              (_controller("picoquic-cubic", "20-150", "none"), _controller("picoquic-c4", "20-150", "none"))),
    KeyNumber("8", "CUBIC longer than C4 after a new IP and port", "6.33 s", "paired median",
              (_controller("picoquic-cubic", "20-150", "ip-port"), _controller("picoquic-c4", "20-150", "ip-port"))),
    KeyNumber("8", "The same, rounds", "5 of 5", "paired rounds",
              (_controller("picoquic-cubic", "20-150", "ip-port"), _controller("picoquic-c4", "20-150", "ip-port"))),
    KeyNumber("8", "Original build with CUBIC, window lost after a new IP and port", "12.5%", "size of cut", (_OLD_CUBIC,),
              {"after_ms": 100, "before_ms": 500}),
    KeyNumber("8", "The same, rounds with a cut of 12 to 13%", "5 of 5", "runs with cut size", (_OLD_CUBIC,),
              {"after_ms": 100, "before_ms": 500, "low": "0.12", "high": "0.13"}),
    KeyNumber("8", "Original build with CUBIC, those cuts caused only by packets sent to the old address", "5 of 5",
              "cuts from old address", (_OLD_CUBIC,), {"after_ms": 100, "before_ms": 500}),
    KeyNumber("8", "Updated build with CUBIC, reset before the new path was validated", "150 ms", "reset before validation",
              (_NEW_CUBIC,), {"step": "1E1"}),
    KeyNumber("8", "Updated build with CUBIC, window after the reset", "15.4 kB", "smallest window", (_NEW_CUBIC,)),
    KeyNumber("8", "Updated build with CUBIC, time to 375 kB", "0.8 s", "time to 375 kB", (_NEW_CUBIC,)),
    KeyNumber("8, 9", "Original build with CUBIC, time to 375 kB", "11.5 s", "time to 375 kB", (_OLD_CUBIC,)),
    KeyNumber("8, 9", "Updated build sooner than original with CUBIC, new IP and port", "6.18 s", "paired median",
              (_OLD_CUBIC, _NEW_CUBIC)),
    KeyNumber("8, 9", "The same, rounds", "5 of 5", "paired rounds", (_OLD_CUBIC, _NEW_CUBIC)),
    KeyNumber("8", "Updated build with CUBIC, gap to its 150 ms control", "0.03 s", "paired median",
              (_NEW_CUBIC, Condition(BUILDS, "picoquic-updated-cubic", "150", "none"))),
    KeyNumber("8", "Updated build with CUBIC, new port longer than new IP and port", "5.64 s", "paired median",
              (_NEW_CUBIC_PORT, _NEW_CUBIC)),
    KeyNumber("8", "Updated build sooner than original with CUBIC, new port", "0.63 s", "paired median",
              (Condition(MORE, "picoquic-cubic", "20-150", "port"), Condition(MORE, "picoquic-updated-cubic", "20-150", "port"))),
    KeyNumber("8", "Original build with CUBIC, shortest time it still used the old port", "11 ms",
              "shortest use of old port", (Condition(MORE, "picoquic-cubic", "20-150", "port"),)),
    KeyNumber("8", "Original build with CUBIC, longest time it still used the old port", "18 ms", "longest use of old port", (Condition(MORE, "picoquic-cubic", "20-150", "port"),)),
    KeyNumber("8", "Original build with CUBIC, window lost after a new port", "12.5%", "size of logged cuts",
              (Condition(MORE, "picoquic-cubic", "20-150", "port"),), {"after_ms": 200, "before_ms": 500}),
    KeyNumber("8", "Updated build with C4, new port longer than new IP and port", "0.29 s", "paired median", (_c4("port"), _c4("ip-port"))),
    KeyNumber("8", "The same, rounds", "4 of 5", "paired rounds", (_c4("port"), _c4("ip-port"))),
    KeyNumber("8, 9", "Updated build later than original with C4, new IP and port", "0.19 s", "paired median", (_NEW_C4, _OLD_C4)),
    KeyNumber("8, 9", "The same, rounds", "5 of 5", "paired rounds", (_NEW_C4, _OLD_C4)),
    KeyNumber("8, 9", "Original build with C4, slowest run to 375 kB", "1.2 s", "slowest time to 375 kB", (_OLD_C4,)),
    KeyNumber("8", "Updated build with C4, window after the reset", "15.4 kB", "smallest window", (_NEW_C4,)),
    KeyNumber("8", "Updated build with C4, time to 375 kB", "1.3 s", "time to 375 kB", (_NEW_C4,)),
    KeyNumber("8", "Equal delay, original build sooner after a new IP and port", "0.38 s", "paired median",
              (_equal_cubic("picoquic-updated-cubic", "ip-port"), _equal_cubic("picoquic-cubic", "ip-port"))),
    KeyNumber("8", "The same, rounds", "5 of 5", "paired rounds",
              (_equal_cubic("picoquic-updated-cubic", "ip-port"), _equal_cubic("picoquic-cubic", "ip-port"))),
    KeyNumber("8", "Equal delay, original build sooner after a new port", "1.21 s", "paired median",
              (_equal_cubic("picoquic-updated-cubic", "port"), _equal_cubic("picoquic-cubic", "port"))),
    KeyNumber("8", "The same, rounds", "5 of 5", "paired rounds",
              (_equal_cubic("picoquic-updated-cubic", "port"), _equal_cubic("picoquic-cubic", "port"))),
    KeyNumber("8", "Equal delay, original build's window after the port losses", "384 kB", "window after first cut",
              (_equal_cubic("picoquic-cubic", "port"),)),
    KeyNumber("8", "Equal delay, updated build's window after the port losses", "289 kB", "window after first cut",
              (_equal_cubic("picoquic-updated-cubic", "port"),)),
    KeyNumber("8", "Difference between those two medians", "95 kB", "difference after first cut",
              (_equal_cubic("picoquic-cubic", "port"), _equal_cubic("picoquic-updated-cubic", "port"))),
    KeyNumber("9", "Original build's windows still at 375 kB or more", "5 of 5", "windows at 375 kB after first cut",
              (_equal_cubic("picoquic-cubic", "port"),)),

    # Section 9
    KeyNumber("9", "Largest gap in Table 4 between Reset and No switch", "0.5 s", "largest gap between medians",
              tuple((cells[1].condition, cells[2].condition) for _, cells in TABLE_4["rows"])),
    KeyNumber("9", "Keep with NewReno after a new IP and port, runs that reached 375 kB", "0 of 5", "runs reaching 375 kB", (_KEEP_IP,)),
    KeyNumber("9", "TCP after a new IP and port, smallest window at its first cut", "148 kB", "smallest TCP first cut",
              (_main("tcp", change="ip-port"),)),
    KeyNumber("9", "TCP after a new IP and port, largest window at its first cut", "210 kB", "largest TCP first cut", (_main("tcp", change="ip-port"),)),
    KeyNumber("9", "TCP after a new IP and port, time to 375 kB", "13 s", "time to 375 kB", (_main("tcp", change="ip-port"),)),
    KeyNumber("9", "Rerouting alone with NewReno or CUBIC, lowest median", "23 s", "lowest median",
              tuple(column["20-150", "none"] for _, columns in FIGURE_8 for _, column in columns
                    if not column["20-150", "none"].sender.endswith("-c4"))),
    KeyNumber("9", "Rerouting alone with NewReno or CUBIC, highest median", "27 s", "highest median",
              tuple(column["20-150", "none"] for _, columns in FIGURE_8 for _, column in columns
                    if not column["20-150", "none"].sender.endswith("-c4"))),
    KeyNumber("9", "Rerouting alone with C4, lowest median", "18 s", "lowest median",
              (_main("picoquic-c4"), _controller("picoquic-c4", "20-150", "none"), _c4("none"))),
    KeyNumber("9", "Rerouting alone with C4, highest median", "18 s", "highest median",
              (_main("picoquic-c4"), _controller("picoquic-c4", "20-150", "none"), _c4("none"))),
    KeyNumber("9", "TCP+TLS and neqo, later with a new IP and port than rerouting alone", "2 of 2", "positive paired medians",
              tuple((_main(s, change="ip-port"), _main(s)) for s in ("tcp", "neqo"))),
    KeyNumber("9", "Equal delay, implementations slowed by a new port", "4 of 4", "positive paired medians",
              tuple((_equal(s, "port"), _equal(s, "none")) for s in ("tcp", "quic-go-reset", "neqo", "picoquic-updated-cubic"))),
    KeyNumber("9", "Equal delay, Keep longer than Reset after a new port", "0.62 s", "paired median",
              (_equal("quic-go-keep", "port"), _equal("quic-go-reset", "port"))),
    KeyNumber("9", "The same, rounds", "5 of 5", "paired rounds", (_equal("quic-go-keep", "port"), _equal("quic-go-reset", "port"))),
    KeyNumber("9", "Equal delay, updated build longer after a new port than a new IP and port", "0.78 s", "paired median",
              (_equal_cubic("picoquic-updated-cubic", "port"), _equal_cubic("picoquic-updated-cubic", "ip-port"))),
    KeyNumber("9", "Smallest penalty in Table 5 for a new port", "0.33 s", "smallest paired median",
              tuple((cells[0].condition, cells[0].baseline) for _, cells in TABLE_5["rows"])),
)

# Numbers in the text that this command cannot recompute, and where they come from.
NOT_CHECKED = (
    ("2", "50 kB and 375 kB to fill the paths, 30 seconds, five round trips", "arithmetic from the link rate and RTT"),
    ("3", "The single mvfst windows behind the averages of 92 and 364 kB", "only the averages are published"),
    ("4", "0.5 s client start, 10 ms polling, packet sizes, queue and link settings", "experiment configuration"),
    ("7", "neqo's ten-packet window after a reset", "neqo's source. It first logs the window one acknowledgment later"),
    ("7", "One refused probe that was sent alone and caused no cut", "packet captures and server logs"),
    ("8", "Ten windows reproduced, four deeper cuts, and 95 kB reduced to 3 kB", "make cubic-check"),
)
