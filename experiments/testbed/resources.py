"""Names, ownership markers and guarded removal of everything the testbed creates.

Shared by the controller container and the host launcher. Python 3.6 compatible.
A name alone is never permission to remove something. Docker labels, interface
aliases and MAC addresses show that this attempt created it.
"""

import hashlib
import json
import re
import signal
import subprocess


BRIDGES = ('l1', 'l2', 'l3', 'l4', 'sp1', 'sp2')
SPINE_PAIRS = tuple(('l%d-eth%d' % (leaf, spine), 'sp%d-eth%d' % (spine, leaf))
                    for leaf in range(1, 5) for spine in (1, 2))
EDGE_PAIRS = tuple(('h%d-eth0' % host, 'l%d-eth%d' % ((host + 1) // 2, 3 + (host + 1) % 2))
                   for host in range(1, 9))
PAIRS = SPINE_PAIRS + EDGE_PAIRS
LINKS = tuple(name for pair in PAIRS for name in pair)
ENDPOINTS = tuple('mn.h%d' % i for i in range(1, 9))
DATAPATH = 'ovs-system'
RUN_LABEL = 'org.trp.run'
TOKEN_LABEL = 'org.trp.token'
RUN_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z')
TOKEN = re.compile(r'[0-9a-f]{32}\Z')
IMAGE_ID = re.compile(r'sha256:[0-9a-f]{64}\Z')
CONTAINER_ID = re.compile(r'[0-9a-f]{64}\Z')
FABRIC_READY = 'TRP_FABRIC_READY'


class UnsafeState(RuntimeError):
    pass


def run(argv, **kwargs):
    """Checked command with bounded inspection/mutation time, no shell."""
    # Its own session, so that Ctrl-C in the terminal cannot interrupt cleanup halfway.
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                            universal_newlines=True, timeout=kwargs.pop('timeout', 30), **kwargs)
    if result.returncode:
        raise UnsafeState('%s exited %d: %s %s' % (' '.join(argv), result.returncode,
                                                   result.stdout.strip(), result.stderr.strip()))
    return result.stdout


def docker(*args, **kwargs):
    return run(['docker', '--host=unix:///var/run/docker.sock'] + list(args), **kwargs)


def labels(run_id, token):
    if not RUN_ID.fullmatch(run_id) or not TOKEN.fullmatch(token):
        raise UnsafeState('Invalid attempt ID or ownership token')
    return {RUN_LABEL: run_id, TOKEN_LABEL: token}


def alias(token, name):
    return 'trp:%s:%s' % (token, name)


def interface_inventory():
    rows = json.loads(run(['ip', '-j', '-d', 'link', 'show']))
    by_name = {row['ifname']: row for row in rows}
    if len(rows) != len(by_name):
        raise UnsafeState('Ambiguous host link inventory')
    return by_name


def project_link(name):
    return name in BRIDGES + (DATAPATH,) + LINKS or bool(re.match(r'(?:l|sp).*?-eth', name))


def require_alias(row, token, kind=None):
    name = row['ifname']
    if (row.get('ifalias') != alias(token, name) or
            (kind is not None and row.get('linkinfo', {}).get('info_kind') != kind)):
        raise UnsafeState('Refusing unowned or replaced link: ' + name)


def veth_mac(token, name):
    # IFLA_IFALIAS is not reliably applied during RTM_NEWLINK. IFLA_ADDRESS
    # is applied to both peers atomically, so a kill before ip link set alias
    # still leaves a run-specific ownership marker on each down interface.
    suffix = hashlib.sha256(alias(token, name).encode('ascii')).hexdigest()[:10]
    return '02:' + ':'.join(suffix[i:i + 2] for i in range(0, len(suffix), 2))


def require_veth(row, token):
    name = row['ifname']
    if (row.get('linkinfo', {}).get('info_kind') != 'veth' or
            row.get('address') != veth_mac(token, name) or
            row.get('ifalias') not in (None, '', alias(token, name))):
        raise UnsafeState('Refusing unowned or replaced veth: ' + name)


def tag_ovs_link(name, token):
    if name not in BRIDGES + (DATAPATH,):
        raise UnsafeState('Invalid OVS link: ' + name)
    row = interface_inventory()[name]
    if row.get('ifalias') not in (None, '', alias(token, name)):
        raise UnsafeState('Unexpected existing OVS alias: ' + name)
    if row.get('linkinfo', {}).get('info_kind') != 'openvswitch':
        raise UnsafeState('Expected an OVS internal link: ' + name)
    if row.get('ifalias') != alias(token, name):
        run(['ip', 'link', 'set', 'dev', name, 'alias', alias(token, name)])
    require_alias(interface_inventory()[name], token)
    disable_ipv6(name)


def disable_ipv6(name):
    # Do not use net.ipv6.conf.all/default in the host namespace.
    path = '/proc/sys/net/ipv6/conf/%s/disable_ipv6' % name
    with open(path, 'w') as sysctl:
        sysctl.write('1\n')
    with open(path) as sysctl:
        if sysctl.read().strip() != '1':
            raise UnsafeState('IPv6 is still enabled on ' + name)


def container_inventory():
    rows = [line.split() for line in docker('ps', '-a', '--no-trunc',
                                             '--format', '{{.ID}} {{.Names}}').splitlines()]
    by_name = {}
    for cid, name in rows:
        if not CONTAINER_ID.fullmatch(cid) or name in by_name:
            raise UnsafeState('Ambiguous Docker container inventory')
        by_name[name] = cid
    return by_name


def container_info(cid):
    if not CONTAINER_ID.fullmatch(cid):
        raise UnsafeState('Expected a full Docker container ID')
    rows = json.loads(docker('container', 'inspect', cid))
    if len(rows) != 1 or rows[0].get('Id') != cid:
        raise UnsafeState('Docker inspect did not return the requested ID: ' + cid)
    return rows[0]


def require_container(info, name, run_id, token, image_id=None):
    actual = info['Config'].get('Labels') or {}
    if (info.get('Name') != '/' + name or
            (image_id is not None and info.get('Image') != image_id) or
            any(actual.get(key) != value for key, value in labels(run_id, token).items())):
        raise UnsafeState('Refusing unowned or replaced container: ' + name)


def require_endpoint_network(info):
    config = info['HostConfig']
    settings = info['NetworkSettings']
    networks = settings.get('Networks') or {}
    ports = settings.get('Ports') or {}
    if (config.get('NetworkMode') != 'none' or config.get('PublishAllPorts') is not False or
            'PortBindings' not in config or config['PortBindings'] not in (None, {}) or
            set(networks) - {'none'} or any(binding is not None for binding in ports.values())):
        raise UnsafeState('Endpoint network/port isolation failed: ' + info['Name'])


def owned_containers(names, run_id, token, image_id=None):
    live = container_inventory()
    result = {}
    for name in names:
        if name in live:
            info = container_info(live[name])
            require_container(info, name, run_id, token, image_id)
            result[name] = info
    return result


def remove_containers(names, run_id, token):
    for name, info in owned_containers(names, run_id, token).items():
        cid = info['Id']
        require_container(container_info(cid), name, run_id, token)
        docker('rm', '-fv', cid)
    if set(names).intersection(container_inventory()):
        raise UnsafeState('Expected container names to be absent after teardown')


def remove_veths(names, token):
    live = interface_inventory()
    for name in names:
        if name not in LINKS:
            raise UnsafeState('Unrecordable veth name: ' + name)
        if name in live:
            require_veth(live[name], token)
    for name in names:
        row = interface_inventory().get(name)
        if row is not None:
            require_veth(row, token)
            if row['ifindex'] != live.get(name, {}).get('ifindex'):
                raise UnsafeState('Link generation changed during cleanup: ' + name)
            run(['ip', 'link', 'delete', 'dev', name, 'type', 'veth'])
    if set(names).intersection(interface_inventory()):
        raise UnsafeState('Expected veths to be absent after teardown')


def ensure_datapath(token):
    live = interface_inventory()
    dps = run(['ovs-dpctl', 'dump-dps']).split()
    if dps == ['system@ovs-system'] and DATAPATH in live:
        require_alias(live[DATAPATH], token, 'openvswitch')
    elif not dps and DATAPATH not in live:
        # Recovery cannot safely remove an untagged datapath. No capture threads are running yet.
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGTERM, signal.SIGINT))
        try:
            run(['ovs-dpctl', 'add-dp', 'system@ovs-system'])
            tag_ovs_link(DATAPATH, token)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    else:
        raise UnsafeState('Refusing unexpected OVS datapath inventory: %r' % dps)


def datapath_ports(text):
    """Strictly recognize ovs-dpctl show output for the one system datapath."""
    headings = [line.strip() for line in text.splitlines() if line and not line[0].isspace()]
    if headings != ['system@ovs-system:']:
        raise UnsafeState('Expected exactly system@ovs-system, got %r' % headings)
    ports, indexes = {}, set()
    for line in text.splitlines():
        if not line.lstrip().startswith('port '):
            continue
        match = re.fullmatch(r'\s*port (\d+): (\S+)(?: \((internal)\))?\s*', line)
        if not match:
            raise UnsafeState('Unexpected datapath port: ' + line)
        index, name, kind = match.groups()
        index = int(index)
        if name in ports or index in indexes:
            raise UnsafeState('Duplicate OVS datapath port: ' + name)
        indexes.add(index)
        ports[name] = (index, kind)
    if ports.get(DATAPATH) != (0, 'internal'):
        raise UnsafeState('Missing OVS datapath local port')
    return ports


def verify_datapath_ports(live, token, recorded_internal_names, allow_veths=False):
    """Membership in the owned backer proves an untagged planned internal port.

    Never infer ownership from name alone. The datapath must have been
    absent at preflight and is tagged before OVS creates any bridge. A veth
    must still carry its creation MAC; a conflicting alias is never accepted.
    """
    if DATAPATH not in live:
        raise UnsafeState('Missing owned OVS datapath')
    require_alias(live[DATAPATH], token, 'openvswitch')
    ports = datapath_ports(run(['ovs-dpctl', 'show']))
    for name, (_, kind) in ports.items():
        if name in live and name in recorded_internal_names and kind == 'internal':
            row = live[name]
            if (row.get('linkinfo', {}).get('info_kind') != 'openvswitch' or
                    row.get('ifalias') not in (None, '', alias(token, name))):
                raise UnsafeState('Refusing unowned or replaced OVS internal port: ' + name)
        elif name in live and allow_veths and name in LINKS and kind is None:
            require_veth(live[name], token)
        else:
            raise UnsafeState('Refusing datapath with unexpected port: ' + name)
    return ports


def remove_datapath(token, recorded_internal_names):
    live = interface_inventory()
    if DATAPATH not in live:
        if set(recorded_internal_names).intersection(live):
            raise UnsafeState('OVS internal links exist without their recorded datapath')
        return
    ports = verify_datapath_ports(live, token, recorded_internal_names)
    if set(recorded_internal_names).intersection(live) != set(ports):
        raise UnsafeState('Refusing datapath with unverifiable internal links')
    latest = interface_inventory()
    if (verify_datapath_ports(latest, token, recorded_internal_names) != ports or
            set(recorded_internal_names).intersection(latest) != set(ports)):
        raise UnsafeState('OVS datapath ports changed during cleanup')
    for name in ports:
        if latest[name]['ifindex'] != live[name]['ifindex']:
            raise UnsafeState('OVS port generation changed during cleanup: ' + name)
    run(['ovs-dpctl', 'del-dp', 'system@ovs-system'])
    if set(recorded_internal_names).intersection(interface_inventory()):
        raise UnsafeState('OVS internal links remain after datapath deletion')


def ovs_processes():
    return [line.strip() for line in run(['ps', '-e', '-o', 'comm=']).splitlines()
            if line.strip() in ('ovsdb-server', 'ovs-vswitchd')]
