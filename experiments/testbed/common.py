"""Clock, waiting and failure type shared by the code inside the controller. Python 3.6 compatible."""

import time

H1_IP = "10.0.0.1"
BINDING_ALIAS = "10.0.1.1"
BINDING_PORT = 20000  # Outside the client ephemeral range; verified before running.

# Why an attempt failed. runner/validation.py adds the checks that run afterwards.
FAILURE_CLASSES = ("container_start", "ovs_flow_install", "readiness_timeout", "capture_loss",
                   "endpoint_failure", "unclean_teardown")


class AttemptFailure(Exception):
    def __init__(self, failure_class, reason):
        assert failure_class in FAILURE_CLASSES, failure_class
        Exception.__init__(self, reason)
        self.failure_class = failure_class
        self.reason = reason


def mono_ns():
    return int(round(time.clock_gettime(time.CLOCK_MONOTONIC) * 1e9))


def sleep_until(target_ns, now_ns=mono_ns, sleep=time.sleep):
    while True:
        remaining = target_ns - now_ns()
        if remaining <= 0:
            return
        sleep(min(remaining / 1e9, 0.005))
