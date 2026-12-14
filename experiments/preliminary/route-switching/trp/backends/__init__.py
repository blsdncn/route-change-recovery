"""Execution backends for the campaign runner."""

from .base import PILOT_INTEGRATION_TASK, Backend, RunSpec, validate_run_spec, validate_workload_plan
from .mock import MockBackend, SimulatedCrashError
from .pilot import FAILURE_CLASSES, LaunchError, PilotBackend, RootLauncher, validate_attempt_request


def create_backend(name, **kwargs):
    """Instantiate a named backend ('mock' or 'pilot')."""
    if isinstance(name, Backend):
        return name
    if name == "mock":
        return MockBackend(**kwargs)
    if name == "pilot":
        return PilotBackend(**kwargs)
    raise ValueError("unknown backend {!r}; expected 'mock' or 'pilot'".format(name))


__all__ = [
    "Backend",
    "FAILURE_CLASSES",
    "LaunchError",
    "MockBackend",
    "PILOT_INTEGRATION_TASK",
    "PilotBackend",
    "RootLauncher",
    "RunSpec",
    "SimulatedCrashError",
    "create_backend",
    "validate_attempt_request",
    "validate_run_spec",
    "validate_workload_plan",
]
