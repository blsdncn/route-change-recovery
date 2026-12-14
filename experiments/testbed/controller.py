#!/usr/bin/env python3
"""Entry point of the Containernet container: start a private OVS, then run one download. Python 3.6."""

import ctypes
import os
import sys

sys.path.insert(0, '/trp-code')
from experiments.testbed.resources import (
    BRIDGES, DATAPATH, UnsafeState, docker, interface_inventory, labels, ovs_processes, run)

CAP_SYS_MODULE = 16
PR_CAPBSET_DROP = 24
CAP_VERSION_3 = 0x20080522
CAP_FIELDS = ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')


class CapHeader(ctypes.Structure):
    _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]


class CapData(ctypes.Structure):
    _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32),
                ('inheritable', ctypes.c_uint32)]


def module_capability_fields(status_path):
    """Names of /proc status capability sets that still hold CAP_SYS_MODULE."""
    with open(status_path) as stream:
        sets = dict(line.split(':', 1) for line in stream if line.startswith(CAP_FIELDS))
    if set(CAP_FIELDS) - set(sets):
        raise UnsafeState('Incomplete capability sets in ' + status_path)
    return sorted(name for name in CAP_FIELDS if int(sets[name], 16) >> CAP_SYS_MODULE & 1)


def drop_module_capability(libc=None, status_path='/proc/self/status'):
    """Stop this process tree loading modules by name (dev_load) or modprobe; fail closed."""
    # --privileged grants CAP_SYS_MODULE; root re-gains permitted caps from the
    # bounding set on exec, so drop it there first, then from this process.
    libc = libc or ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_CAPBSET_DROP, CAP_SYS_MODULE, 0, 0, 0) != 0:
        raise UnsafeState('PR_CAPBSET_DROP failed: errno %d' % ctypes.get_errno())
    header, data = CapHeader(CAP_VERSION_3, 0), (CapData * 2)()
    if libc.capget(ctypes.byref(header), data) != 0:
        raise UnsafeState('capget failed: errno %d' % ctypes.get_errno())
    for field in ('effective', 'permitted', 'inheritable'):
        setattr(data[0], field, getattr(data[0], field) & ~(1 << CAP_SYS_MODULE))
    if libc.capset(ctypes.byref(header), data) != 0:
        raise UnsafeState('capset failed: errno %d' % ctypes.get_errno())
    held = module_capability_fields(status_path)
    if held:
        raise UnsafeState('CAP_SYS_MODULE still present in ' + ', '.join(held))


def main():
    # First, before OVS, Docker clients or the Mininet import in download.py.
    drop_module_capability()
    # Check both clients: the CLI is used by Mininet's shells, docker-py by Docker nodes.
    try:
        print(docker('version'), flush=True)
        import docker as sdk
        client = sdk.from_env()
        print('Containernet docker-py daemon API: ' + client.version()['ApiVersion'], flush=True)
        client.close()
    except Exception as error:
        raise UnsafeState('Containernet Docker client cannot talk to the local daemon; '
                          'check the socket and min-api-version=1.24: %s' % error) from error

    run_id, token = os.environ['TRP_RUN_ID'], os.environ['TRP_TOKEN']
    labels(run_id, token)
    if set(BRIDGES + (DATAPATH,)).intersection(interface_inventory()) or ovs_processes():
        raise UnsafeState('OVS objects/processes appeared after host preflight')

    # OVS DB and pid/control sockets stay in this container's filesystem.
    # No distribution service script, host /run, kernel module mount or modprobe.
    rundir = '/var/run/openvswitch'
    db = rundir + '/trp-conf.db'
    socket = 'unix:' + rundir + '/db.sock'
    os.makedirs(rundir, exist_ok=True)
    run(['ovsdb-tool', 'create', db, '/usr/share/openvswitch/vswitch.ovsschema'])
    run(['ovsdb-server', '--detach', '--pidfile', '--remote=p' + socket, db])
    run(['ovs-vsctl', '--timeout=5', '--no-wait', 'init'])
    if run(['ovs-dpctl', 'dump-dps']).strip():
        raise UnsafeState('An OVS datapath appeared after host preflight')
    run(['ovs-vswitchd', '--detach', '--pidfile', socket])

    os.chdir('/work')
    from experiments.testbed import download
    return download.main(sys.argv[1], run_id)


if __name__ == '__main__':
    sys.exit(main())
