#!/usr/bin/env python3
"""Entry point of the cleanup container. It removes our OVS datapath. Python 3.6, no Docker socket."""

import sys

sys.path.insert(0, '/trp-code')
from experiments.testbed.resources import BRIDGES, DATAPATH, UnsafeState, labels, remove_datapath

if __name__ == '__main__':
    # The host launcher starts this only after it checked that no datapath existed before the attempt.
    run_id, token = sys.argv[1:3]
    labels(run_id, token)
    names = tuple(sys.argv[3:])
    if names != BRIDGES + (DATAPATH,):
        raise UnsafeState('Invalid datapath port names')
    remove_datapath(token, names)
