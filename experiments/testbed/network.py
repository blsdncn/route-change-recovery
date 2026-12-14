"""The test network: eight-port leaf-spine fabric in Containernet with one route switch.

Runs inside the pinned Containernet image, so it stays Python 3.6 compatible.

    h1 client -- l1 --+-- sp1 (path A) --+-- l4 -- h8 server
                      +-- sp2 (path B) --+

Every leaf (l1 to l4) connects to both spines: port 1 to sp1, port 2 to sp2.
The client h1 is on l1 port 3. The server h8 is on l4 port 4.
"""

import json
import os
import shlex
import socket
import subprocess
import time
from unittest.mock import patch

# Upstream link.py and node.py import each other, so net must load first.
from mininet import net as mininet_net, node as mininet_node
from mininet.net import Containernet
from mininet.node import OVSSwitch

from experiments.instrumentation.queues import parse_tc_qdisc_dev
from experiments.testbed import resources as owned
from experiments.testbed.common import BINDING_ALIAS, BINDING_PORT, H1_IP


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

# The one bottleneck sits on the leaf egress after the two paths merge, in each
# direction: l1-eth3 toward h1 (data, h8 -> h1) and l4-eth4 toward h8 (ACKs,
# h1 -> h8). Both are switch ports, so no endpoint carries a local queue. The
# spine links only add delay.
BOTTLENECK_FWD = "l1-eth3"
BOTTLENECK_REV = "l4-eth4"
SNAPSHOT_DEVS = PATH_SHAPED_IFACES + (BOTTLENECK_FWD, BOTTLENECK_REV)
QUEUE_MS = 20.0


def delay_line_limit_pkts(rate_mbps=20.0, rtt_ms=150.0, queue_ms=QUEUE_MS, min_frame_bytes=1200,
                             margin=2.0):
    """netem packet limit that holds any delay line without drops.

    A delay-only netem never holds more packets than are in flight. In flight
    is at most about twice (BDP + queue) at a slow-start overshoot, summed over
    both flows, even if a whole window lands in one hop at line rate. Count it
    in the smallest full data frame (QUIC ~1200 B; TCP uses 1514 B) and keep a
    2x margin. ACK lines carry fewer packets than the data they acknowledge.
    The worst case here is 150 ms at 20 Mbit/s: 2 x 425 kB / 1200 B = 709 pkts.
    """
    in_flight_bytes = 2.0 * float(rate_mbps) * 125.0 * (float(rtt_ms) + float(queue_ms))
    return int(-(-margin * in_flight_bytes // min_frame_bytes))


# 1417 for the 150 ms path. The netem limit only caps memory; it costs nothing
# unless reached, and any spine drop shows in the sampled dropped counters.
SPINE_DELAY_LIMIT_PKTS = delay_line_limit_pkts()
# Transit rules carry cookie 0x2. The switch between the two 20 ms paths installs
# its rules under this cookie instead, as in the original recordings.
COOKIE_20_20 = "0x4"
# Edge-leaf transit rules: l4's rule (dl_dst h1) sends the data (h8 -> h1) up
# to a spine; l1's rule (dl_dst h8) sends the ACKs (h1 -> h8).
DIRECTION_SWITCH = (("data", "l4"), ("ack", "l1"))
# Time for both pre-spawned ovs-ofctl processes to finish startup and block on
# stdin before release. ovs-ofctl startup is a few ms; a slower start shows up
# as measured l1/l4 skew, never as a wrong rule.
INSTALL_SETTLE_S = 0.02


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


def _purge_datapath():
    """Use the private controller unixctl socket to avoid another fork at cutover."""
    rundir = "/var/run/openvswitch"
    try:
        with open(rundir + "/ovs-vswitchd.pid", "r") as stream:
            pid = int(stream.read().strip())
        if pid <= 0:
            raise ValueError("invalid ovs-vswitchd PID")
        deadline = time.monotonic() + 2.0
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(rundir + "/ovs-vswitchd.%d.ctl" % pid)
            sock.sendall(b'{"method":"revalidator/purge","params":[],"id":1}')
            data = b""
            while len(data) < 4096:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError("timed out waiting for unixctl reply")
                sock.settimeout(remaining)
                chunk = sock.recv(4096 - len(data))
                if not chunk:
                    break
                data += chunk
                try:
                    reply = json.loads(data.decode("utf-8"))
                except ValueError:
                    continue  # unixctl JSON can arrive in several reads
                if (isinstance(reply, dict) and reply.get("id") == 1 and
                        reply.get("error") is None and isinstance(reply.get("result"), str)):
                    return
                break
            raise RuntimeError("invalid or unsuccessful unixctl reply: %r" % data)
    except (OSError, ValueError, RuntimeError) as error:
        raise RuntimeError("OVS datapath purge failed: %s" % error) from error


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


def htb_burst_bytes(rate_mbps):
    """~1 ms of burst at the shaped rate (same rule as high_rate_htb_cmd, applied always)."""
    return max(15360, int(float(rate_mbps) * 125.0))


def shaped_rate_mbit(path, egress_forward):
    """Shaped rate for one egress side; forward is the response direction (h8 -> h1)."""
    return float(path["forward_mbps"] if egress_forward else path["reverse_mbps"])


def bottleneck_cmds(iface, rate_mbps, queue_bytes):
    """Exact tc argv for the shared bottleneck: htb(rate) -> bfifo(queue), no delay.

    The delay lives on the spines, so the root backlog here is the queue alone.
    """
    rate = "%.6gmbit" % float(rate_mbps)
    burst = "%db" % htb_burst_bytes(rate_mbps)
    return [
        ["tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:",
         "htb", "default", "10"],
        ["tc", "class", "replace", "dev", iface, "parent", "1:", "classid", "1:10",
         "htb", "rate", rate, "ceil", rate, "burst", burst, "cburst", burst, "quantum", "60000"],
        ["tc", "qdisc", "replace", "dev", iface, "parent", "1:10", "handle", "20:",
         "bfifo", "limit", "%db" % int(queue_bytes)],
    ]


def spine_delay_cmds(iface, delay_ms, rate_mbps=20.0, pair_rtt_ms=150.0):
    """Exact tc argv for a delay-only spine link, with room for at least the 150 ms path."""
    limit = max(SPINE_DELAY_LIMIT_PKTS, delay_line_limit_pkts(rate_mbps, max(150.0, pair_rtt_ms)))
    return [["tc", "qdisc", "replace", "dev", iface, "root", "handle", "1:",
             "netem", "delay", "%.3fms" % float(delay_ms), "limit", str(limit)]]


def iface_queues(path_a, path_b):
    """Interface -> queue map (offline, no mininet needed).

    One htb+bfifo bottleneck per direction after the paths merge, l1-eth3 (data
    h8 -> h1) and l4-eth4 (ACKs h1 -> h8). Every spine-facing link only adds its
    own path's hop delay.
    """
    sp1 = ("l1-eth1", "sp1-eth1", "sp1-eth4", "l4-eth1")
    sp2 = ("l1-eth2", "sp2-eth1", "sp2-eth4", "l4-eth2")
    queues = {}
    for iface, fwd in ((BOTTLENECK_FWD, True), (BOTTLENECK_REV, False)):
        queues[iface] = dict(kind="shared-bottleneck", egress_forward=fwd,
                             rate_mbps=shaped_rate_mbit(path_a, fwd), delay_ms=0.0,
                             queue_bytes=int(path_a["queue_limit_bytes"]))
    for ifaces, path in ((sp1, path_a), (sp2, path_b)):
        for iface in ifaces:
            queues[iface] = dict(kind="spine-delay-only", egress_forward=None,
                                 rate_mbps=None, delay_ms=float(path["hop_delay_ms"]),
                                 queue_bytes=None)
    return queues


def flow_lines(switch, out_port, cookie):
    """OpenFlow transit-rule lines for one edge leaf (data on l1, ACKs on l4)."""
    if switch == "l1":
        mac, ip = H8_MAC, H8_IP
    elif switch == "l4":
        mac, ip = H1_MAC, H1_IP
    else:
        raise ValueError("transit rules live on l1/l4, not %r" % (switch,))
    return ("cookie=%s,priority=200,dl_dst=%s,actions=output:%d\n"
            "cookie=%s,priority=190,arp,arp_tpa=%s,actions=output:%d\n"
            % (cookie, mac, out_port, cookie, ip, out_port))


BINDING_COOKIE = "0x5"


def binding_flow_lines(binding, client_port, out_port):
    """Translate one live client binding at l1. Fresh connections keep their ports."""
    if binding == "none":
        return ""
    if (binding not in ("port", "ip-port") or not 1 <= client_port <= 65535
            or client_port == BINDING_PORT or out_port not in (1, 2)):
        raise ValueError("invalid binding, client port or spine")
    external_ip = BINDING_ALIAS if binding == "ip-port" else H1_IP
    lines = []

    def add(priority, match, actions):
        lines.append("cookie=%s,priority=%d,%s,actions=%s\n" % (BINDING_COOKIE, priority, match, actions))

    up = "in_port=3,dl_dst=%s,nw_src=%s,nw_dst=%s" % (H8_MAC, H1_IP, H8_IP)
    add(340, "ip,ip_frag=yes," + up, "drop")
    for ingress in (1, 2):
        down = "in_port=%d,dl_dst=%s,nw_src=%s" % (ingress, H1_MAC, H8_IP)
        for ip in sorted({H1_IP, external_ip}):
            add(340, "ip,ip_frag=yes,%s,nw_dst=%s" % (down, ip), "drop")
    for proto in ("tcp", "udp"):
        src_ip = "set_field:%s->ip_src," % external_ip if binding == "ip-port" else ""
        dst_ip = "set_field:%s->ip_dst," % H1_IP if binding == "ip-port" else ""
        from_client = "%s,%s,tp_dst=443" % (proto, up)
        add(330, "%s,tp_src=%d" % (from_client, client_port),
            "%sset_field:%d->%s_src,output:%d" % (src_ip, BINDING_PORT, proto, out_port))
        if src_ip:
            add(320, from_client, "%soutput:%d" % (src_ip, out_port))
        for ingress in (1, 2):
            from_server = "%s,in_port=%d,dl_dst=%s,nw_src=%s,tp_src=443" % (proto, ingress, H1_MAC, H8_IP)
            add(330, "%s,nw_dst=%s,tp_dst=%d" % (from_server, external_ip, BINDING_PORT),
                "%sset_field:%d->%s_dst,output:3" % (dst_ip, client_port, proto))
            add(330, "%s,nw_dst=%s,tp_dst=%d" % (from_server, H1_IP, client_port), "drop")
            if dst_ip:
                add(320, "%s,nw_dst=%s" % (from_server, external_ip), "%soutput:3" % dst_ip)
    return "".join(lines)


def ovs_add_flows(switch, out_port, cookie, binding="none", client_port=None):
    """Exact ovs-ofctl add-flows argv plus stdin for one switch (offline-testable).

    An OpenFlow add with the same match and priority replaces the installed
    rule in one flow-mod (new port and cookie), so there is no window without
    a transit rule. ovs-ofctl waits for a barrier reply before it exits.
    """
    argv = ["ovs-ofctl", "-O", "OpenFlow13", "add-flows", switch, "-"]
    flows = flow_lines(switch, out_port, cookie)
    if binding != "none":
        # A plain l4 flow-mod can start a revalidation pass before l1's bundle commits.
        argv.insert(3, "--bundle")
        if switch == "l1":
            flows += binding_flow_lines(binding, client_port, out_port)
    return argv, flows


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

        def start(self):
            override = self.params.get('trp_start')
            if override is None:
                return super(OwnedDocker, self).start()
            if override:
                # Same background start and log redirection as Containernet's own image start.
                self.cmd(' '.join(shlex.quote(part) for part in override) + ' > /dev/pts/0 2>&1 &')
            return None

        def _check_image_exists(self, imagename=None, pullImage=False, _id=None):
            # The launcher supplies content IDs. The old upstream tag parser
            # would otherwise treat sha256:<id> as a repository and pull it.
            if not imagename or not owned.IMAGE_ID.fullmatch(imagename):
                raise owned.UnsafeState('Expected a prebuilt local endpoint image ID')
            if self.dcli.inspect_image(imagename)['Id'] != imagename:
                raise owned.UnsafeState('Endpoint image ID did not match the prepared image')
            return True

    return OwnedDocker


def _link_class(token, base):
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
                owned.require_veth(owned.interface_inventory()[name], token)
                owned.run(['ip', 'link', 'set', 'dev', name, 'alias', owned.alias(token, name)])
                owned.disable_ipv6(name)
                if node.inNamespace:
                    # Same namespace move as Containernet util.moveIntf, using
                    # the endpoint PID from Docker inspect (not Docker bridging).
                    owned.run(['ip', 'link', 'set', 'dev', name, 'netns', str(node.pid)])

    return OwnedLink


class LeafSpineFabric(object):
    """Builds the fabric, switches the route and tears everything down."""

    def __init__(self, client_image, server_image, path_a, path_b, start_overrides=None):
        # Per host: None keeps the image's ENTRYPOINT/CMD start, [] runs nothing, [...] runs that.
        self.start_overrides = dict(start_overrides or {})
        self.client_image = client_image
        self.server_image = server_image
        self.path_params = (path_a, path_b)
        self.net = None
        self.hosts = {}
        self.leaves = []
        self.spines = []
        self.active_path = "A"

    def start(self):
        """Construct the Containernet topology and initialize OpenFlow Path A."""
        self.run_id, self.token = os.environ['TRP_RUN_ID'], os.environ['TRP_TOKEN']
        owned.labels(self.run_id, self.token)
        results = os.environ['TRP_RESULTS_DIR']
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
        endpoint_node = _docker_node_class(self.run_id, self.token)
        plain_link = _link_class(self.token, mininet_net.Link)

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
            # Plain links. apply_shaping() installs the delays and queues after start.
            for spine_idx in range(2):
                self.net.addLink(leaf, self.spines[spine_idx], port1=1 + spine_idx, port2=leaf_idx,
                                 cls=plain_link)

        # The client h1 is on l1 port 3 and the server h8 is on l4 port 4.
        host_specs = ((1, 1, 3, images[self.client_image], [mounted_result]),
                      (8, 4, 4, images[self.server_image], [mounted_result]))

        metadata = {}
        for host_num, leaf_idx, leaf_port, dimage, host_vols in host_specs:
            hname = "h%d" % host_num
            hip = "10.0.0.%d/24" % host_num
            hmac = "00:00:00:00:00:%02x" % host_num
            host = self.net.addDocker(hname, cls=endpoint_node, ip=hip, dimage=dimage, rm=False,
                                      trp_start=self.start_overrides.get(hname),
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
            host.fixed_mac = hmac

        owned.ensure_datapath(self.token)
        self.net.start()
        for name in owned.BRIDGES:
            owned.tag_ovs_link(name, self.token)
        meta_path = os.path.join('/work/results', self.run_id, 'endpoint-network-%s.json' % self.hosts['h1'].did)
        with open(meta_path, 'x') as stream:
            json.dump(metadata, stream, indent=2, sort_keys=True)
            stream.write('\n')

        # Assign deterministic MACs, static ARP entries, disable offloads/IPv6 SLAAC noise.
        for hname, host in self.hosts.items():
            iface = "%s-eth0" % hname
            host.cmd("ip link set dev %s down" % iface)
            host.cmd("ip link set dev %s address %s" % (iface, host.fixed_mac))
            host.cmd("ip link set dev %s up" % iface)
            _disable_host_offloads(host, iface)

        self.hosts["h1"].cmd(
            "ip neigh replace %s lladdr %s nud permanent dev h1-eth0" % (H8_IP, H8_MAC)
        )
        self.hosts["h8"].cmd(
            "ip neigh replace %s lladdr %s nud permanent dev h8-eth0" % (H1_IP, H1_MAC)
        )

        for iface in SNAPSHOT_DEVS:
            _disable_host_if_offloads(iface)

        self.apply_shaping()
        self.install_base_rules()
        self.set_active_path("A")
        time.sleep(0.3)
        print(owned.FABRIC_READY, flush=True)

    def stop(self):
        """Clean the private OVS DB, exact owned veths and labeled endpoints."""
        if self.net is None:
            return

        def remove_bridges():
            bridges = owned.run(['ovs-vsctl', '--timeout=5', 'list-br']).split()
            if not set(bridges).issubset(owned.BRIDGES):
                raise owned.UnsafeState('Unexpected bridge in private OVS DB: ' + repr(bridges))
            if bridges:
                live = owned.interface_inventory()
                live_bridges = set(bridges).intersection(live)
                if live_bridges:
                    ports = owned.verify_datapath_ports(live, self.token, owned.BRIDGES + (owned.DATAPATH,),
                                                        allow_veths=True)
                    if not live_bridges.issubset(ports):
                        raise owned.UnsafeState('Unverifiable private OVS bridge: ' + repr(live_bridges - set(ports)))
                args = ['ovs-vsctl', '--timeout=5']
                for name in bridges:
                    args += ['--', 'del-br', name]
                owned.run(args)

        # Mininet's normal stop deletes links by name and may miss links from
        # a partially constructed topology. Do not use it or mininet.clean.
        errors = []
        actions = [remove_bridges, lambda: owned.remove_veths(owned.LINKS, self.token),
                   lambda: owned.remove_containers(owned.ENDPOINTS, self.run_id, self.token)]
        actions += [switch.terminate for switch in getattr(self.net, 'switches', ())]
        actions += [host.cleanup for host in self.hosts.values()]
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

    def apply_shaping(self):
        """Install the queues and delays from iface_queues()."""
        path_a, path_b = self.path_params
        pair_rtt_ms = 4 * max(path_a["hop_delay_ms"], path_b["hop_delay_ms"])
        for iface, queue in iface_queues(path_a, path_b).items():
            if queue["kind"] == "spine-delay-only":
                cmds = spine_delay_cmds(iface, queue["delay_ms"], path_a["forward_mbps"], pair_rtt_ms)
            else:
                cmds = bottleneck_cmds(iface, queue["rate_mbps"], queue["queue_bytes"])
            for cmd in cmds:
                _run_cmd(cmd)  # a silent failure would change what the download measures

    def _install_rules(self, out_port, cookie, binding, client_port):
        """Replace the data (l4) and ACK (l1) transit rules concurrently.

        Both ovs-ofctl processes are spawned first, then released together by
        writing their flow text. ovs-ofctl reads all of stdin before it sends a
        flow-mod, so no rule can change before its release stamp. Spawning one
        after the other would put a full fork of this controller (several ms
        under Python 3.6) between the l4 and l1 installs. Each switch's end time
        is taken when its own process exits (polled every 0.2 ms), so the stamps
        bracket control-plane commits, not the packet-level datapath cutover.
        """
        procs, stamps, texts = {}, {}, {}
        try:
            for direction, switch in DIRECTION_SWITCH:
                argv, texts[direction] = ovs_add_flows(switch, out_port, cookie, binding, client_port)
                procs[direction] = (switch, subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                             stderr=subprocess.PIPE, universal_newlines=True))
        except BaseException:
            for _, proc in procs.values():  # never released: nothing was installed
                proc.kill()
                proc.wait()
            raise
        time.sleep(INSTALL_SETTLE_S)
        for direction, _ in DIRECTION_SWITCH:
            proc = procs[direction][1]
            stamps["mono_install_%s_start" % direction] = time.monotonic()
            try:
                proc.stdin.write(texts[direction])
                proc.stdin.close()
            except BrokenPipeError:
                pass  # ovs-ofctl already exited; its status and stderr report why
        pending = dict(procs)
        while pending:
            for direction, (switch, proc) in list(pending.items()):
                if proc.poll() is not None:
                    stamps["mono_install_%s_end" % direction] = time.monotonic()
                    del pending[direction]
            if pending:
                time.sleep(0.0002)
        try:
            errors = ["%s: %s" % (switch, proc.stderr.read().strip())
                      for switch, proc in procs.values() if proc.returncode != 0]
            if errors:
                raise RuntimeError("Failed add-flows: " + "; ".join(errors))
            # Cached kernel flows would keep the old route until OVS revalidates them.
            stamps["mono_purge_start"] = time.monotonic()
            _purge_datapath()
            stamps["mono_purge_end"] = time.monotonic()
        finally:
            for _, proc in procs.values():
                proc.stdout.close()
                proc.stderr.close()
        if binding != "none":
            stamps["mono_paired_bundle_confirmed"] = max(stamps["mono_install_data_end"],
                                                         stamps["mono_install_ack_end"])
        return stamps

    def switch_route(self, out_port=2, cookie="0x2", binding="none", client_port=None):
        """Move both edge leaves to out_port in place (no OpenFlow rule deletion)."""
        mono_start = time.monotonic()
        stamps = self._install_rules(out_port, cookie, binding, client_port)
        self.active_path = "B" if out_port == 2 else "A"
        stamps.update(mono_start=mono_start, mono_end=time.monotonic(), out_port=out_port,
                      cookie=cookie, active_path=self.active_path, cutover_variant="paired_purge")
        return stamps

    def set_active_path(self, path):
        """Switch l1/l4 uplink rules immediately to Path A (sp1) or Path B (sp2)."""
        if path not in ("A", "B"):
            raise ValueError("Unknown path %r (expected 'A' or 'B')" % (path,))
        port = 1 if path == "A" else 2
        self._del_uplink_flows()
        self._add_uplink_flows(port)
        self.active_path = path

    def snapshot_queues(self):
        """Counters of `tc -s qdisc` on every shaped port."""
        return {dev: parse_tc_qdisc_dev(dev) for dev in SNAPSHOT_DEVS}

    def snapshot_flow_stats(self):
        """Capture packet/byte counters from ovs-ofctl dump-flows on l1 and l4."""
        return {
            "l1": _ovs_ofctl(["dump-flows", "l1"]),
            "l4": _ovs_ofctl(["dump-flows", "l4"]),
            "sp1": _ovs_ofctl(["dump-flows", "sp1"]),
            "sp2": _ovs_ofctl(["dump-flows", "sp2"]),
        }
