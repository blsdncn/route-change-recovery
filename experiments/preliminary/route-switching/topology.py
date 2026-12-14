#!/usr/bin/env python3
"""Containernet leaf-spine testbed for SDN rule-update transport experiments.

Python 3.6+ compatible (runs inside containernet/containernet:latest).
Topology mirrors proposal Fig. 1:
  - 2 spines: sp1 (Path A), sp2 (Path B)
  - 4 leaves: l1, l2, l3, l4 (each leaf port 1 -> sp1, port 2 -> sp2)
  - 8 hosts:  h1,h2 on l1; h3,h4 on l2; h5,h6 on l3; h7,h8 on l4
              (active endpoints: h1 client on l1 port 3 <-> h8 server on l4 port 4)
"""

import json
import os
import re
import subprocess
import time
from unittest.mock import patch

# Upstream link.py and node.py import each other; load net (node, then link) first.
from mininet import net as mininet_net, node as mininet_node, link as mininet_link
from mininet.net import Containernet
from mininet.node import OVSSwitch
from mininet.link import TCLink

from ops import resources as owned


H1_IP = "10.0.0.1"
H8_IP = "10.0.0.8"
H1_MAC = "00:00:00:00:00:01"
H8_MAC = "00:00:00:00:00:08"

OFFLOAD_FEATURES = ("tso", "gso", "gro", "lro", "tx", "rx")

# Interfaces on Path A (sp1) and Path B (sp2) that carry h1 <-> h8 traffic.
PATH_SHAPED_IFACES = (
    "l1-eth1",
    "sp1-eth1",
    "sp1-eth4",
    "l4-eth1",
    "l1-eth2",
    "sp2-eth1",
    "sp2-eth4",
    "l4-eth2",
)


def _run_cmd(args, check=True):
    """Execute a subprocess command and return stdout (Python 3.6 safe)."""
    proc = subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    out, err = proc.communicate()
    if check and proc.returncode != 0:
        raise RuntimeError(
            "Command failed (%s): %s\nstdout: %s\nstderr: %s"
            % (proc.returncode, " ".join(args), out, err)
        )
    return out


def _ovs_ofctl(args, stdin_text=None):
    """Run an OpenFlow 1.3 ovs-ofctl command, optionally passing flow lines on stdin."""
    proc = subprocess.Popen(
        ["ovs-ofctl", "-O", "OpenFlow13"] + list(args),
        stdin=subprocess.PIPE if stdin_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    out, err = proc.communicate(input=stdin_text)
    if proc.returncode != 0:
        raise RuntimeError(
            "ovs-ofctl failed (%s): %s\nstdout: %s\nstderr: %s"
            % (proc.returncode, " ".join(args), out, err)
        )
    return out


def parse_tc_qdisc_text(dev, text):
    """Parse one interface's text snapshot; never add parent and child counters."""
    from decimal import Decimal, ROUND_HALF_UP

    sent_fields = ("sent_bytes", "sent_pkts", "dropped", "overlimits", "requeues")
    backlog_fields = ("backlog_bytes", "backlog_pkts")
    fields = sent_fields + backlog_fields
    stats = dict.fromkeys(fields)
    stats.update(dev=dev, qdiscs=[], issues=[], summary_scope=None)
    if text is None or not text.strip():
        stats["status"] = "missing"
        return stats

    header = re.compile(r"qdisc\s+(\S+)\s+([0-9a-fA-F]*:[0-9a-fA-F]*)\s+"
                        r"(?:(root)\b|parent\s+([0-9a-fA-F]*:[0-9a-fA-F]*)(?=\s|$))")
    sent = re.compile(r"Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkts?\s*"
                      r"\(\s*dropped\s+(\d+)\s*,\s*overlimits\s+(\d+)\s+requeues\s+(\d+)\s*\)")
    backlog = re.compile(r"backlog\s+(\d+(?:\.\d+)?)\s*([KMGT]?b)\s+(\d+)\s*p(?=\s|$)", re.I)
    scale = {unit: 1024 ** i for i, unit in enumerate(("b", "kb", "mb", "gb", "tb"))}
    current = None
    seen = set()
    stats_seen = set()
    malformed = False
    for raw in text.splitlines():
        line = raw.strip()
        if line == "qdisc" or line.startswith(("qdisc ", "qdisc\t")):
            match = header.match(line)
            current = None
            stats_seen = set()
            if not match:
                stats["issues"].append("malformed qdisc header")
                malformed = True
                continue
            kind, handle, root, parent = match.groups()
            identity = (kind, handle.lower(), bool(root), parent.lower() if parent else None)
            if identity in seen:
                stats["issues"].append("duplicate qdisc identity: %s %s" % (kind, handle))
                malformed = True
            seen.add(identity)
            current = dict.fromkeys(fields)
            current.update(kind=kind, handle=identity[1], root=identity[2], parent=identity[3])
            stats["qdiscs"].append(current)
        elif line.startswith(("Sent", "backlog")):
            is_sent = line.startswith("Sent")
            label = "Sent" if is_sent else "backlog"
            match = (sent if is_sent else backlog).match(line)
            keys = sent_fields if is_sent else backlog_fields
            if current is None or not match or label in stats_seen:
                stats["issues"].append("missing header, malformed or duplicate %s line" % label)
                if current is not None:
                    current.update(dict.fromkeys(keys))
                    stats_seen.add(label)
                malformed = True
                continue
            stats_seen.add(label)
            if is_sent:
                current.update(zip(keys, map(int, match.groups())))
            else:
                size, unit, packets = match.groups()
                # iproute2 can print scaled/rounded queue bytes, not exact bytes.
                size = Decimal(size) * scale[unit.lower()]
                current.update(backlog_bytes=int(size.to_integral_value(rounding=ROUND_HALF_UP)),
                               backlog_pkts=int(packets))

    roots = [q for q in stats["qdiscs"] if q["root"] and q["kind"] not in ("ingress", "clsact")]
    if len(roots) != 1:
        stats["issues"].append("expected one egress root; found %d" % len(roots))
    if not stats["qdiscs"] or malformed or len(roots) > 1:
        stats["status"] = "malformed"
    else:
        if roots:
            stats.update((key, roots[0][key]) for key in fields)
            stats["summary_scope"] = "egress_root_qdisc"
        for qdisc in stats["qdiscs"]:
            if any(qdisc[key] is None for key in fields):
                stats["issues"].append("incomplete stats for %s %s" % (qdisc["kind"], qdisc["handle"]))
        stats["status"] = "partial" if stats["issues"] else "ok"
    return stats


def parse_tc_qdisc_dev(dev):
    """Sample one device; represent failed collection as missing, not zero."""
    try:
        out = _run_cmd(["tc", "-s", "qdisc", "show", "dev", dev])
    except (OSError, RuntimeError):
        stats = parse_tc_qdisc_text(dev, None)
        stats["issues"].append("tc command failed")
        return stats
    return parse_tc_qdisc_text(dev, out)


def tc_qdisc_deltas(previous, current):
    """Cumulative-counter deltas by identity over two adjacent snapshots.

    Pass None for a missing snapshot. A decrease in any observed cumulative
    counter taints the interval for that qdisc (reset/wrap); never clamp to zero.
    Backlog is a gauge and is deliberately not differenced here.
    """
    counters = ("sent_bytes", "sent_pkts", "dropped", "overlimits", "requeues")

    def index(sample):
        if not sample or sample["status"] in ("missing", "malformed"):
            return {}
        return {(sample["dev"], q["kind"], q["handle"], q["root"], q["parent"]): q
                for q in sample["qdiscs"]}

    if previous and current and previous["dev"] != current["dev"]:
        raise ValueError("cannot difference qdiscs across interfaces")
    before, after = index(previous), index(current)
    rows = []
    for identity in sorted(set(before) | set(after), key=repr):
        a, b = before.get(identity), after.get(identity)
        values = dict.fromkeys(counters)
        status = "missing"
        if a is not None and b is not None:
            observed = {k: b[k] - a[k] for k in counters if a[k] is not None and b[k] is not None}
            if any(delta < 0 for delta in observed.values()):
                status = "reset"
            else:
                values.update(observed)
                status = "ok" if len(observed) == len(counters) else "partial"
        dev, kind, handle, root, parent = identity
        rows.append(dict(dev=dev, kind=kind, handle=handle, root=root, parent=parent,
                         status=status, deltas=values))
    return rows


def path_link_params(path, egress_forward):
    """TCIntf params for one egress side of a shaped hop from a planned path dict.

    Forward is the response direction (h8 -> h1). Only the qdisc hierarchy the
    planner names and TCIntf builds (htb rate, netem delay/limit) is accepted.
    """
    if list(path["qdisc_hierarchy"]) != ["htb", "netem"]:
        raise ValueError("Unsupported qdisc hierarchy: %r" % (path["qdisc_hierarchy"],))
    if not path.get("queue_limit_packets") or path.get("queue_limit_bytes") is not None:
        raise ValueError("Only a packet queue limit is supported by TCIntf (netem limit)")
    return dict(bw=float(path["forward_mbps"] if egress_forward else path["reverse_mbps"]),
                delay="%.3fms" % float(path["hop_delay_ms"]),
                max_queue_size=int(path["queue_limit_packets"]))


def _disable_host_offloads(node, iface):
    """Best-effort disable TSO/GSO/GRO/checksum offloads inside a container."""
    for feat in OFFLOAD_FEATURES:
        node.cmd("ethtool -K %s %s off >/dev/null 2>&1 || true" % (iface, feat))


def _disable_host_if_offloads(iface):
    """Best-effort disable TSO/GSO/GRO/checksum offloads on a host-netns OVS port."""
    for feat in OFFLOAD_FEATURES:
        _run_cmd(["ethtool", "-K", iface, feat, "off"], check=False)


TCP_BUFFERS = {
    'net.ipv4.tcp_rmem': '10240 87380 16777216',
    'net.ipv4.tcp_wmem': '10240 87380 16777216',
}
ENDPOINT_SYSCTLS = dict(TCP_BUFFERS, **{
    'net.ipv4.tcp_congestion_control': 'cubic',
    'net.ipv6.conf.all.disable_ipv6': '1',
    'net.ipv6.conf.default.disable_ipv6': '1',
})


def _docker_node_class(run_id, token):
    """2021 Containernet hardcodes labels; inject ours at create, not afterward."""
    sdk = mininet_node.docker

    class OwnedDocker(mininet_node.Docker):
        def __init__(self, *args, **kwargs):
            client = sdk.from_env()
            api = client.api
            original = api.create_container

            def create(*create_args, **create_kwargs):
                create_kwargs['labels'] = dict(owned.labels(run_id, token), **{'com.containernet': ''})
                return original(*create_args, **create_kwargs)

            # One synchronous constructor, before any trial worker is running.
            with patch.object(sdk, 'from_env', return_value=client), patch.object(api, 'create_container', create):
                super(OwnedDocker, self).__init__(*args, **kwargs)

        def _check_image_exists(self, imagename=None, pullImage=False, _id=None):
            # The launcher supplies content IDs. The old upstream tag parser
            # would otherwise treat sha256:<id> as a repository and pull it.
            if not imagename or not owned.IMAGE_ID.fullmatch(imagename):
                raise owned.UnsafeState('Expected a prebuilt local endpoint image ID')
            if self.dcli.inspect_image(imagename)['Id'] != imagename:
                raise owned.UnsafeState('Endpoint image ID did not match the prepared image')
            return True

    return OwnedDocker


def stdio_handshake(resource, out_stream=None, in_stream=None):
    """Report a created resource over stdout and wait for a matching JSON ack line on stdin."""
    import sys

    out_stream = sys.stdout if out_stream is None else out_stream
    in_stream = sys.stdin if in_stream is None else in_stream
    out_stream.write(owned.RESOURCE_EVENT_PREFIX + json.dumps(resource, sort_keys=True) + '\n')
    out_stream.flush()
    line = in_stream.readline()
    if not line:
        return False
    try:
        reply = json.loads(line)
    except ValueError:
        return False
    return isinstance(reply, dict) and reply.get('ack') == resource['locator'] and reply.get('ok') is True


def _link_class(token, base=TCLink, report=None):
    class OwnedLink(base):
        @classmethod
        def makeIntfPair(cls, name1, name2, addr1=None, addr2=None,
                         node1=None, node2=None, deleteIntfs=False):
            if (name1, name2) not in owned.PAIRS or node1 is None or node2 is None or deleteIntfs:
                raise owned.UnsafeState('Unreserved or destructive link creation')
            # Unlike the fallback upstream path, never delete a conflicting
            # interface before creation. Both peers start down with owned MACs.
            owned.run(['ip', 'link', 'add', 'name', name1, 'address', owned.veth_mac(token, name1),
                       'type', 'veth', 'peer', 'name', name2, 'address', owned.veth_mac(token, name2)])
            for name, node in ((name1, node1), (name2, node2)):
                row = owned.interface_inventory()[name]
                owned.require_veth(row, token)
                owned.run(['ip', 'link', 'set', 'dev', name, 'alias', owned.alias(token, name)])
                owned.disable_ipv6(name)
                if node.inNamespace:
                    # Same namespace move as Containernet util.moveIntf, using
                    # the endpoint PID from Docker inspect (not Docker bridging).
                    owned.run(['ip', 'link', 'set', 'dev', name, 'netns', str(node.pid)])
                elif report is not None:
                    report('interface', name, row['ifindex'])

    return OwnedLink


class LeafSpineFabric(object):
    """Manages a 2-spine, 4-leaf, 8-host Containernet topology and SDN updates."""

    def __init__(
        self,
        client_image,
        server_image,
        bg_image=None,
        bw_mbps=20.0,
        path_a_hop_delay_ms=5.0,
        path_b_hop_delay_ms=15.0,
        max_queue_size=60,
        include_all_hosts=True,
        host_results_dir=None,
        path_a=None,
        path_b=None,
        handshake=None,
    ):
        self.client_image = client_image
        self.server_image = server_image
        self.bg_image = bg_image or server_image
        self.bw_mbps = float(bw_mbps)
        self.path_a_hop_delay_ms = float(path_a_hop_delay_ms)
        self.path_b_hop_delay_ms = float(path_b_hop_delay_ms)
        self.max_queue_size = int(max_queue_size)
        self.include_all_hosts = bool(include_all_hosts)
        # Planned per-path dicts (trp path params) override the symmetric legacy settings.
        self.path_params = (path_a, path_b) if path_a is not None else None
        self.handshake = handshake
        self.created = {'container': set(), 'ovs_bridge': set(), 'interface': set()}
        self.acked = {'container': set(), 'ovs_bridge': set(), 'interface': set()}
        # The legacy host_results_dir argument was a repo-wide RW bind. Only
        # accept the exact run path and RO code source supplied by the launcher.
        self.net = None
        self.hosts = {}
        self.leaves = []
        self.spines = []
        self.active_path = "A"

    def _report_created(self, kind, locator, native_id):
        self.created[kind].add(locator)
        if self.handshake is not None:
            resource = dict(kind=kind, locator=locator, native_id=str(native_id),
                            owner_token='trp:' + self.run_id)
            if not self.handshake(resource):
                raise owned.UnsafeState('Missing receipt acknowledgement for %s %s' % (kind, locator))
        self.acked[kind].add(locator)

    def start(self):
        """Construct the Containernet topology and initialize OpenFlow Path A."""
        self.run_id, self.token = os.environ['TRP_RUN_ID'], os.environ['TRP_TOKEN']
        owned.labels(self.run_id, self.token)
        if self.handshake is None and os.environ.get('TRP_HANDSHAKE') == '1':
            self.handshake = stdio_handshake
        self.created = {'container': set(), 'ovs_bridge': set(), 'interface': set()}
        self.acked = {'container': set(), 'ovs_bridge': set(), 'interface': set()}
        results = os.environ['TRP_RESULTS_DIR']
        code = os.environ['TRP_CODE_DIR']
        images = json.loads(os.environ['TRP_ENDPOINT_IMAGES'])
        if set(owned.BRIDGES + owned.LINKS).intersection(owned.interface_inventory()) or any(
                name.startswith('mn.') for name in owned.container_inventory()):
            raise owned.UnsafeState('Fabric names appeared after host preflight')
        if os.geteuid() != 0:
            raise owned.UnsafeState('Containernet must have root privileges')
        # Suppress only fixLimits; preserve Mininet's ensureRoot and init logic.
        with patch.object(mininet_net, 'fixLimits', lambda: None):
            self.net = Containernet(controller=None)

        mounted_result = '%s:/shared/results/%s:rw' % (results, self.run_id)
        sparse_code = '%s/bin/tcp_sparse_client.py:/shared/bin/tcp_sparse_client.py:ro' % code
        endpoint_node = _docker_node_class(self.run_id, self.token)
        report = self._report_created if self.handshake is not None else None
        shaped_link = _link_class(self.token, report=report)
        plain_link = _link_class(self.token, mininet_net.Link, report=report)

        # Create 4 leaves and 2 spines with OpenFlow 1.3 and secure fail-mode
        # so unprogrammed ports never flood/loop.
        self.leaves = [
            self.net.addSwitch(
                "l%d" % idx,
                cls=OVSSwitch,
                protocols="OpenFlow13",
                failMode="secure",
                dpid="%016x" % idx,
            )
            for idx in range(1, 5)
        ]
        self.spines = [
            self.net.addSwitch(
                "sp%d" % idx,
                cls=OVSSwitch,
                protocols="OpenFlow13",
                failMode="secure",
                dpid="%016x" % (10 + idx),
            )
            for idx in range(1, 3)
        ]

        # Wire full leaf-spine bipartite mesh with fixed port numbers:
        #   leaf port 1 <-> sp1 port <leaf_idx>
        #   leaf port 2 <-> sp2 port <leaf_idx>
        for leaf_idx, leaf in enumerate(self.leaves, start=1):
            if self.path_params is not None:
                # Leaf egress carries forward only on the server leaf (l4); the spine
                # egress toward l1 carries forward. Idle leaves l2/l3 use forward.
                for spine_idx, path in enumerate(self.path_params):
                    self.net.addLink(leaf, self.spines[spine_idx], port1=1 + spine_idx, port2=leaf_idx,
                                     cls=plain_link, intf=mininet_link.TCIntf,
                                     params1=path_link_params(path, leaf_idx != 1),
                                     params2=path_link_params(path, leaf_idx != 4))
                continue
            self.net.addLink(
                leaf,
                self.spines[0],
                port1=1,
                port2=leaf_idx,
                cls=shaped_link,
                bw=self.bw_mbps,
                delay="%.3fms" % self.path_a_hop_delay_ms,
                max_queue_size=self.max_queue_size,
            )
            self.net.addLink(
                leaf,
                self.spines[1],
                port1=2,
                port2=leaf_idx,
                cls=shaped_link,
                bw=self.bw_mbps,
                delay="%.3fms" % self.path_b_hop_delay_ms,
                max_queue_size=self.max_queue_size,
            )

        # Create hosts: always create h1 (client on l1 port 3) and h8 (server on l4 port 4).
        # Optionally create h2..h7 to match the full 8-host proposal layout.
        host_specs = []
        for leaf_idx in range(1, 5):
            for offset, leaf_port in ((0, 3), (1, 4)):
                host_num = (leaf_idx - 1) * 2 + 1 + offset
                if not self.include_all_hosts and host_num not in (1, 8):
                    continue
                if host_num == 1:
                    dimage = self.client_image
                    host_vols = [mounted_result, sparse_code]
                elif host_num == 8:
                    dimage = self.server_image
                    host_vols = [mounted_result]
                else:
                    # Do not pull a separate TCP image for inactive peers when
                    # the operator requested only quiche or mvfst.
                    dimage = self.bg_image if self.bg_image in images else self.server_image
                    host_vols = []
                host_specs.append((host_num, leaf_idx, leaf_port, images[dimage], host_vols))

        metadata = {}
        for host_num, leaf_idx, leaf_port, dimage, host_vols in host_specs:
            hname = "h%d" % host_num
            hip = "10.0.0.%d/24" % host_num
            hmac = "00:00:00:00:00:%02x" % host_num
            host = self.net.addDocker(hname, cls=endpoint_node, ip=hip, dimage=dimage, rm=False,
                                      network_mode="none", publish_all_ports=False, port_bindings={}, ports=[],
                                      sysctls=ENDPOINT_SYSCTLS.copy(), volumes=host_vols)
            self.hosts[hname] = host
            info = owned.container_info(host.did)
            owned.require_container(info, 'mn.' + hname, self.run_id, self.token, dimage)
            owned.require_endpoint_network(info)
            actual_mounts = {(m['Source'], m['Destination'], m['RW']) for m in info['Mounts'] if m['Type'] == 'bind'}
            expected_mounts = {(src, dest, mode == 'rw') for src, dest, mode in (v.split(':') for v in host_vols)}
            if actual_mounts != expected_mounts or len(info['Mounts']) != len(expected_mounts):
                raise owned.UnsafeState('Unexpected endpoint mount(s): ' + hname)
            if host.pid != info['State']['Pid'] or not host.inNamespace or host.pid <= 1:
                raise owned.UnsafeState('Invalid endpoint namespace PID: ' + hname)
            self._report_created('container', 'mn.' + hname, host.did)
            self.net.addLink(host, self.leaves[leaf_idx - 1], port1=0, port2=leaf_port, cls=plain_link)
            sysctls = dict(ENDPOINT_SYSCTLS, **{'net.ipv6.conf.%s-eth0.disable_ipv6' % hname: '1'})
            paths = ['/proc/sys/' + key.replace('.', '/') for key in sorted(sysctls)]
            out = owned.docker('exec', host.did, 'cat', *paths)
            readback = dict(zip(sorted(sysctls), (' '.join(line.split()) for line in out.splitlines())))
            if readback != sysctls:
                raise owned.UnsafeState('Endpoint sysctl readback mismatch on %s: %r' % (hname, readback))
            config = info['HostConfig']
            metadata[hname] = dict(id=host.did, image=dimage, network_mode=config['NetworkMode'],
                                   publish_all_ports=config['PublishAllPorts'], port_bindings=config['PortBindings'],
                                   mounts=sorted(actual_mounts), sysctls=readback)
            host._pilot_mac = hmac

        owned.ensure_datapath(self.token)
        self.net.start()
        for name in owned.BRIDGES:
            owned.tag_ovs_link(name, self.token)
            if self.handshake is not None:
                self._report_created('ovs_bridge', name, owned.interface_inventory()[name]['ifindex'])
            else:
                self.acked['ovs_bridge'].add(name)
        meta_path = os.path.join('/work/results', self.run_id, 'endpoint-network-%s.json' % self.hosts['h1'].did)
        with open(meta_path, 'x') as stream:
            json.dump(metadata, stream, indent=2, sort_keys=True)
            stream.write('\n')

        # Assign deterministic MACs, static ARP entries, disable offloads/IPv6 SLAAC noise.
        for hname, host in self.hosts.items():
            iface = "%s-eth0" % hname
            host.cmd("ip link set dev %s down" % iface)
            host.cmd("ip link set dev %s address %s" % (iface, host._pilot_mac))
            host.cmd("ip link set dev %s up" % iface)
            _disable_host_offloads(host, iface)

        if "h1" in self.hosts and "h8" in self.hosts:
            self.hosts["h1"].cmd(
                "ip neigh replace %s lladdr %s nud permanent dev h1-eth0" % (H8_IP, H8_MAC)
            )
            self.hosts["h8"].cmd(
                "ip neigh replace %s lladdr %s nud permanent dev h8-eth0" % (H1_IP, H1_MAC)
            )

        for iface in list(PATH_SHAPED_IFACES) + ["l1-eth3", "l4-eth4"]:
            _disable_host_if_offloads(iface)

        self.install_base_rules()
        self.set_active_path("A")
        time.sleep(0.3)
        print(owned.FABRIC_READY, flush=True)
        if os.environ.get('TRP_HOLD_READY') == '1':
            while True:
                time.sleep(1)

    def stop(self):
        """Clean the private OVS DB, exact owned veths and labeled endpoints."""
        if self.net is None:
            return
        scoped = self.handshake is not None
        allowed_bridges = [b for b in owned.BRIDGES if b in self.acked['ovs_bridge']] if scoped else list(owned.BRIDGES)
        allowed_links = [l for l in owned.LINKS if l in self.acked['interface']] if scoped else list(owned.LINKS)
        allowed_containers = [c for c in owned.ENDPOINTS if c in self.acked['container']] if scoped else list(owned.ENDPOINTS)

        def remove_bridges():
            bridges = owned.run(['ovs-vsctl', '--timeout=5', 'list-br']).split()
            if not set(bridges).issubset(owned.BRIDGES):
                raise owned.UnsafeState('Unexpected bridge in private OVS DB: ' + repr(bridges))
            target = [b for b in bridges if b in allowed_bridges] if scoped else bridges
            if target:
                live = owned.interface_inventory()
                live_bridges = set(target).intersection(live)
                if live_bridges:
                    ports = owned.verify_datapath_ports(live, self.token, owned.BRIDGES + (owned.DATAPATH,),
                                                        allow_veths=True)
                    if not live_bridges.issubset(ports):
                        raise owned.UnsafeState('Unverifiable private OVS bridge: ' + repr(live_bridges - set(ports)))
                args = ['ovs-vsctl', '--timeout=5']
                for name in target:
                    args += ['--', 'del-br', name]
                owned.run(args)

        # Mininet's normal stop deletes links by name and may miss links from
        # a partially constructed topology. Do not use it or mininet.clean.
        # In handshake mode, unrecorded (unacked) resources are never torn down.
        errors = []
        actions = [remove_bridges, lambda: owned.remove_veths(allowed_links, self.token),
                   lambda: owned.remove_containers(allowed_containers, self.run_id, self.token)]
        actions += [switch.terminate for switch in getattr(self.net, 'switches', ())
                    if not scoped or switch.name in allowed_bridges]
        actions += [host.cleanup for hname, host in self.hosts.items()
                    if not scoped or ('mn.' + hname) in allowed_containers]
        for action in actions:
            try:
                action()
            except Exception as error:
                errors.append(str(error))
        self.net = None
        self.hosts = {}
        if errors:
            raise owned.UnsafeState('Incomplete in-container teardown: ' + '; '.join(errors))

    def install_base_rules(self):
        """Install host-delivery and spine transit rules on sp1, sp2, l1, and l4."""
        for sw in self.leaves + self.spines:
            _ovs_ofctl(["del-flows", sw.name])

        # Static forwarding on both spines: port 1 <-> l1, port 4 <-> l4.
        for sp in self.spines:
            _ovs_ofctl(["add-flow", sp.name, "priority=100,dl_dst=%s,actions=output:1" % H1_MAC])
            _ovs_ofctl(["add-flow", sp.name, "priority=100,dl_dst=%s,actions=output:4" % H8_MAC])
            _ovs_ofctl(["add-flow", sp.name, "priority=90,arp,arp_tpa=%s,actions=output:1" % H1_IP])
            _ovs_ofctl(["add-flow", sp.name, "priority=90,arp,arp_tpa=%s,actions=output:4" % H8_IP])

        # Host-facing local delivery rules never get removed during spine flips.
        _ovs_ofctl(["add-flow", "l1", "priority=100,dl_dst=%s,actions=output:3" % H1_MAC])
        _ovs_ofctl(["add-flow", "l1", "priority=90,arp,arp_tpa=%s,actions=output:3" % H1_IP])
        _ovs_ofctl(["add-flow", "l4", "priority=100,dl_dst=%s,actions=output:4" % H8_MAC])
        _ovs_ofctl(["add-flow", "l4", "priority=90,arp,arp_tpa=%s,actions=output:4" % H8_IP])

    def _add_uplink_flows(self, out_port):
        """Program l1 and l4 transit rules toward either spine 1 (A) or spine 2 (B)."""
        l1_flows = (
            "cookie=0x2,priority=200,dl_dst=%s,actions=output:%d\n"
            "cookie=0x2,priority=190,arp,arp_tpa=%s,actions=output:%d\n"
        ) % (H8_MAC, out_port, H8_IP, out_port)
        l4_flows = (
            "cookie=0x2,priority=200,dl_dst=%s,actions=output:%d\n"
            "cookie=0x2,priority=190,arp,arp_tpa=%s,actions=output:%d\n"
        ) % (H1_MAC, out_port, H1_IP, out_port)
        p1 = subprocess.Popen(
            ["ovs-ofctl", "-O", "OpenFlow13", "add-flows", "l1", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        p4 = subprocess.Popen(
            ["ovs-ofctl", "-O", "OpenFlow13", "add-flows", "l4", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        o1, e1 = p1.communicate(l1_flows)
        o4, e4 = p4.communicate(l4_flows)
        if p1.returncode != 0 or p4.returncode != 0:
            raise RuntimeError("Failed add-flows l1/l4: %s %s %s %s" % (o1, e1, o4, e4))

    def _del_uplink_flows(self):
        """Remove l1 and l4 uplink transit rules concurrently via cookie=0x2."""
        p1 = subprocess.Popen(
            ["ovs-ofctl", "-O", "OpenFlow13", "del-flows", "l1", "cookie=0x2/-1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        p4 = subprocess.Popen(
            ["ovs-ofctl", "-O", "OpenFlow13", "del-flows", "l4", "cookie=0x2/-1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        o1, e1 = p1.communicate()
        o4, e4 = p4.communicate()
        if p1.returncode != 0 or p4.returncode != 0:
            raise RuntimeError("Failed del-flows l1/l4: %s %s %s %s" % (o1, e1, o4, e4))

    def set_active_path(self, path):
        """Switch l1/l4 uplink rules immediately to Path A (sp1) or Path B (sp2)."""
        if path not in ("A", "B"):
            raise ValueError("Unknown path %r (expected 'A' or 'B')" % (path,))
        port = 1 if path == "A" else 2
        self._del_uplink_flows()
        self._add_uplink_flows(port)
        self.active_path = path

    def trigger_sdn_update(self, blackout_ms=150.0):
        """Flip traffic from Path A (sp1) to Path B (sp2) with optional blackout."""
        gap_s = max(0.0, float(blackout_ms) / 1000.0)
        t_start = time.time()
        mono_start = time.monotonic()
        mono_removed = None
        if gap_s > 0.0:
            self._del_uplink_flows()
            mono_removed = time.monotonic()
            time.sleep(gap_s)
        mono_install = time.monotonic()
        self._add_uplink_flows(2)
        mono_end = time.monotonic()
        t_done = time.time()
        self.active_path = "B"
        return {
            "t_remove_epoch": t_start,
            "t_install_epoch": t_done,
            "requested_blackout_ms": float(blackout_ms),
            "measured_control_gap_ms": (t_done - t_start) * 1000.0,
            # CLOCK_MONOTONIC seconds (shared kernel) for readiness-relative offsets.
            "mono_start": mono_start,
            "mono_removed": mono_removed,
            "mono_install": mono_install,
            "mono_end": mono_end,
        }

    def snapshot_qdiscs(self):
        """Capture `tc -s qdisc` counters on all spine-facing and edge ports."""
        return {dev: parse_tc_qdisc_dev(dev) for dev in PATH_SHAPED_IFACES}

    def snapshot_flow_stats(self):
        """Capture packet/byte counters from ovs-ofctl dump-flows on l1 and l4."""
        return {
            "l1": _ovs_ofctl(["dump-flows", "l1"]),
            "l4": _ovs_ofctl(["dump-flows", "l4"]),
            "sp1": _ovs_ofctl(["dump-flows", "sp1"]),
            "sp2": _ovs_ofctl(["dump-flows", "sp2"]),
        }
