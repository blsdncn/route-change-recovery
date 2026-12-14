"""Verification checks for the two preliminary studies in Section 3."""

from __future__ import annotations

from pathlib import Path

from . import route_switching, shared_bottleneck


def checks(
    route_switching_dir: Path | str | None = None,
    shared_bottleneck_dir: Path | str | None = None,
) -> list[dict[str, object]]:
    """Return paper-reproduction checks for both preliminary studies."""
    return (
        route_switching.checks(route_switching_dir)
        + shared_bottleneck.checks(shared_bottleneck_dir)
    )


__all__ = ["checks", "route_switching", "shared_bottleneck"]
