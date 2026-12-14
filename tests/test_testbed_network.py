"""The test network without Containernet: rules, queues, the route switch, ownership and teardown."""

import os
import signal
import sys
import threading
import types
import unittest
from unittest.mock import Mock, mock_open, patch

from experiments.testbed import resources as r


def _stub_mininet():
    """Containernet only exists inside its image. Stand in for the few names the testbed imports."""
    stubs = {name: types.ModuleType(name) for name in ("mininet", "mininet.net", "mininet.node", "mininet.log")}
    stubs["mininet"].net, stubs["mininet"].node = stubs["mininet.net"], stubs["mininet.node"]
    stubs["mininet.net"].Containernet = stubs["mininet.node"].OVSSwitch = stubs["mininet.net"].Link = object
    stubs["mininet.log"].setLogLevel = lambda level: None
    sys.modules.update(stubs)


_stub_mininet()
from experiments.testbed import download, network  # noqa: E402

RUN, TOKEN = "test-attempt", "a" * 32
CID, IID = "b" * 64, "sha256:" + "c" * 64
HOPS = {
    ("data", "A"): ("l4-eth1", "sp1-eth1", "l1-eth3"), ("data", "B"): ("l4-eth2", "sp2-eth1", "l1-eth3"),
    ("ack", "A"): ("l1-eth1", "sp1-eth4", "l4-eth4"), ("ack", "B"): ("l1-eth2", "sp2-eth4", "l4-eth4"),
}


def link(name, kind, index=10, tagged=True):
    return dict(ifname=name, ifindex=index, linkinfo={"info_kind": kind},
                ifalias=r.alias(TOKEN, name) if tagged else None, address=r.veth_mac(TOKEN, name))


def path(rtt_ms):
    return dict(forward_mbps=20, reverse_mbps=20, hop_delay_ms=rtt_ms / 4, queue_limit_bytes=50000,
                queue_limit_packets=None, queue_policy="shared_bytes_20ms", qdisc_hierarchy=["htb", "netem", "bfifo"])


def make_fabric():
    return network.LeafSpineFabric("client", "server", path(20), path(150))


class RuleTests(unittest.TestCase):
    def test_route_only_changes_the_uplink_of_each_leaf(self):
        argv, rules = network.ovs_add_flows("l4", 2, "0x2")
        self.assertEqual(argv, ["ovs-ofctl", "-O", "OpenFlow13", "add-flows", "l4", "-"])
        self.assertEqual(rules, "cookie=0x2,priority=200,dl_dst=00:00:00:00:00:01,actions=output:2\n"
                                "cookie=0x2,priority=190,arp,arp_tpa=10.0.0.1,actions=output:2\n")
        self.assertIn("dl_dst=00:00:00:00:00:08", network.ovs_add_flows("l1", 1, "0x4")[1])
        self.assertEqual(dict(network.DIRECTION_SWITCH), {"data": "l4", "ack": "l1"})
        with self.assertRaises(ValueError):
            network.ovs_add_flows("sp1", 1, "0x2")

    def test_address_change_bundles_both_leaves_but_rewrites_only_on_l1(self):
        for binding, visible_ip in (("port", "10.0.0.1"), ("ip-port", "10.0.1.1")):
            with self.subTest(binding=binding):
                argv, rules = network.ovs_add_flows("l1", 2, "0x4", binding, 34567)
                self.assertIn("--bundle", argv)
                self.assertTrue(rules.startswith(network.flow_lines("l1", 2, "0x4")))
                self.assertIn("ip,ip_frag=yes,in_port=3", rules)
                for proto in ("tcp", "udp"):
                    self.assertRegex(rules, rf"{proto},in_port=3,.*tp_src=34567,actions=.*20000->{proto}_src,output:2")
                    for ingress in (1, 2):
                        rx = rf"{proto},in_port={ingress},.*nw_src=10\.0\.0\.8,tp_src=443,nw_dst="
                        self.assertRegex(rules, rx + r"10\.0\.0\.1,tp_dst=34567,actions=drop")
                        self.assertRegex(rules, rx + rf"{visible_ip},tp_dst=20000,actions=.*34567->{proto}_dst,output:3")
                self.assertEqual("10.0.1.1->ip_src" in rules and "10.0.0.1->ip_dst" in rules, binding == "ip-port")
                l4_argv, l4_rules = network.ovs_add_flows("l4", 2, "0x4", binding, 34567)
                self.assertIn("--bundle", l4_argv)
                self.assertEqual(l4_rules, network.flow_lines("l4", 2, "0x4"))
        with self.assertRaises(ValueError):
            network.binding_flow_lines("port", network.BINDING_PORT, 2)

    def test_path_check_needs_the_port_and_the_cookie(self):
        line = " cookie=0x4, duration=1s, priority=200,dl_dst=00:00:00:00:00:08 actions=output:1\n"
        dumps = dict(l1=line, l4=line.replace(":08", ":01"))
        self.assertTrue(download.verify_path(dumps, "A", "0x4"))
        self.assertFalse(download.verify_path(dumps, "A", "0x2"))
        self.assertFalse(download.verify_path(dumps, "B"))
        self.assertFalse(download.verify_path(dict(dumps, l4=""), "A"))

    def test_readback_records_time_and_counters_and_survives_failure(self):
        with patch.object(download, "mono_ns", side_effect=[3_010_000_000, 3_015_000_000]), \
                patch.object(download, "sleep_until") as sleep_until, \
                patch.object(download.subprocess, "check_output", return_value="cookie=0x5,n_packets=17"):
            row = download.binding_readback(1_000_000_000, 3_000_000_000)
        sleep_until.assert_called_once_with(3_000_000_000)
        self.assertEqual(row, dict(target_offset_ns=2_000_000_000, start_offset_ns=2_010_000_000,
                                   end_offset_ns=2_015_000_000, l1="cookie=0x5,n_packets=17"))
        with patch.object(download, "sleep_until"), patch.object(
                download.subprocess, "check_output", side_effect=download.subprocess.TimeoutExpired("ovs-ofctl", 1)):
            row = download.binding_readback(0, 1)
        self.assertIn("timed out", row["error"])
        self.assertNotIn("l1", row)


class QueueTests(unittest.TestCase):
    def test_one_queue_per_direction_after_the_paths_merge(self):
        for rtt_a, rtt_b in ((20, 150), (150, 20)):
            queues = network.iface_queues(path(rtt_a), path(rtt_b))
            for (direction, which), hops in HOPS.items():
                found = [queues[dev] for dev in hops if dev in queues]
                self.assertEqual(sum(hop["delay_ms"] for hop in found), (rtt_a if which == "A" else rtt_b) / 2)
                self.assertEqual([dev for dev in hops if queues.get(dev, {}).get("queue_bytes") is not None],
                                 ["l1-eth3" if direction == "data" else "l4-eth4"])
            self.assertEqual(queues["l1-eth3"], dict(kind="shared-bottleneck", egress_forward=True, rate_mbps=20.0,
                                                     delay_ms=0.0, queue_bytes=50000))
            self.assertEqual(sum(queue["kind"] == "spine-delay-only" for queue in queues.values()), 8)
            self.assertNotIn("h1-eth0", queues)

    def test_exact_tc_commands(self):
        self.assertEqual(network.bottleneck_cmds("l4-eth4", 20, 50000), [
            ["tc", "qdisc", "replace", "dev", "l4-eth4", "root", "handle", "1:", "htb", "default", "10"],
            ["tc", "class", "replace", "dev", "l4-eth4", "parent", "1:", "classid", "1:10", "htb", "rate", "20mbit",
             "ceil", "20mbit", "burst", "15360b", "cburst", "15360b", "quantum", "60000"],
            ["tc", "qdisc", "replace", "dev", "l4-eth4", "parent", "1:10", "handle", "20:", "bfifo", "limit",
             "50000b"]])
        self.assertEqual(network.spine_delay_cmds("sp2-eth1", 37.5), [
            ["tc", "qdisc", "replace", "dev", "sp2-eth1", "root", "handle", "1:", "netem", "delay", "37.500ms",
             "limit", "1417"]])


class SwitchTests(unittest.TestCase):
    """Both rule sets are released together, then the cached kernel flows are purged."""

    def setUp(self):
        self.events, self.finished, self.codes = [], [], {}
        test = self

        class FakeProc:
            def __init__(self, argv, **_):
                self.argv, self.stdin, self.returncode, self.polls = argv, self, None, 0
                self.stdout = self.stderr = self
                test.events.append(("spawn", argv[-2], "--bundle" in argv))

            def write(self, text):
                test.events.append(("release", self.argv[-2]))

            def close(self):
                pass

            def read(self):
                return "boom" if test.codes.get(self.argv[-2]) else ""

            def poll(self):
                self.polls += 1
                if self.returncode is None and self.polls >= (2 if self.argv[-2] == "l4" else 4):
                    self.returncode = test.codes.get(self.argv[-2], 0)
                    test.finished.append(self.argv[-2])
                return self.returncode

        self.proc, self.fabric = FakeProc, make_fabric()

    def switch(self, binding="none", route="20-150"):
        with patch.object(network.subprocess, "Popen", self.proc):
            return download.apply_transition(self.fabric, route, 0, 0, binding=binding, client_port=41000)

    def test_installs_concurrently_then_purges(self):
        for binding, route, cookie in (("port", "20-150", "0x2"), ("none", "20-20", "0x4")):
            del self.events[:], self.finished[:]
            with self.subTest(binding=binding), patch.object(network.socket, "socket") as socket, \
                    patch.object(network, "open", mock_open(read_data="42\n"), create=True):
                conn = socket.return_value.__enter__.return_value
                conn.connect.side_effect = lambda _: self.assertEqual(self.finished, ["l4", "l1"])
                conn.recv.side_effect = [b'{"id":1,', b'"result":""}']
                result = self.switch(binding, route)
                conn.connect.assert_called_once_with("/var/run/openvswitch/ovs-vswitchd.42.ctl")
                conn.sendall.assert_called_once_with(b'{"method":"revalidator/purge","params":[],"id":1}')
            bundle = binding != "none"
            self.assertEqual(self.events, [("spawn", "l4", bundle), ("spawn", "l1", bundle),
                                           ("release", "l4"), ("release", "l1")])
            stamps = result["install_stamps"]
            self.assertEqual((stamps["cookie"], stamps["out_port"], self.fabric.active_path), (cookie, 2, "B"))
            self.assertLessEqual(max(stamps["mono_install_ack_end"], stamps["mono_install_data_end"]),
                                 stamps["mono_purge_start"])
            self.assertLessEqual(stamps["mono_purge_start"], stamps["mono_purge_end"])
            self.assertEqual("binding_install" in result, bundle)

    def test_a_failed_install_or_purge_fails_the_download(self):
        for leaf in ("l4", "l1"):
            self.codes = {leaf: 1}
            with self.subTest(leaf=leaf), patch.object(network, "_purge_datapath") as purge:
                with self.assertRaisesRegex(download.AttemptFailure, "Failed add-flows: " + leaf) as caught:
                    self.switch("port")
                purge.assert_not_called()
                self.assertEqual(caught.exception.failure_class, "ovs_flow_install")
        self.codes = {}
        for reply in (b'{"id":1,"error":"purge unavailable"}', b"", TimeoutError("timeout")):
            with self.subTest(reply=reply), patch.object(network.socket, "socket") as socket, \
                    patch.object(network, "open", mock_open(read_data="42\n"), create=True):
                socket.return_value.__enter__.return_value.recv.side_effect = [reply]
                with self.assertRaisesRegex(download.AttemptFailure, "datapath purge failed"):
                    self.switch("port")
        self.assertEqual(self.fabric.active_path, "A")

    def test_nothing_is_installed_when_the_second_process_cannot_start(self):
        killed = []

        def spawn(argv, **_):
            if argv[-2] == "l1":
                raise OSError("no ovs-ofctl")
            proc = self.proc(argv)
            proc.kill, proc.wait = lambda: killed.append(argv[-2]), lambda: None
            return proc

        with patch.object(network.subprocess, "Popen", spawn), self.assertRaises(OSError):
            self.fabric.switch_route(2)
        self.assertEqual(killed, ["l4"])
        self.assertNotIn(("release", "l4"), self.events)

    def test_bounds_between_the_two_leaves(self):
        fabric = Mock()
        fabric.switch_route.return_value = dict(
            cookie="0x4", mono_start=2, mono_end=2.009, mono_install_data_start=2, mono_install_data_end=2.005,
            mono_install_ack_start=2.002, mono_install_ack_end=2.008)
        result = download.apply_transition(fabric, "20-20", 10**9, 10**9, binding="port", client_port=34567)
        fabric.switch_route.assert_called_once_with(2, "0x4", binding="port", client_port=34567)
        self.assertEqual(result["binding_install"]["l1_minus_l4_bounds_ns"], (-3000000, 8000000))
        self.assertEqual(result["binding_install"]["l1_minus_l4_end_ns"], 3000000)


class OwnershipTests(unittest.TestCase):
    """Nothing is removed on its name alone."""

    def test_endpoints_have_no_network_of_their_own(self):
        info = dict(Name="/mn.h1", HostConfig=dict(NetworkMode="none", PublishAllPorts=False, PortBindings=None),
                    NetworkSettings=dict(Networks={"none": {}}, Ports={"443/tcp": None}))
        r.require_endpoint_network(info)
        for section, key, value in (("HostConfig", "NetworkMode", "bridge"), ("HostConfig", "PublishAllPorts", True),
                                    ("HostConfig", "PortBindings", {"443/tcp": [{"HostPort": "443"}]}),
                                    ("NetworkSettings", "Networks", {"bridge": {}})):
            with patch.dict(info[section], {key: value}), self.assertRaisesRegex(r.UnsafeState, "isolation failed"):
                r.require_endpoint_network(info)

    def test_container_removal_needs_both_labels(self):
        info = dict(Id=CID, Name="/mn.h1", Config={"Labels": r.labels(RUN, TOKEN)})
        with patch.object(r, "container_inventory", side_effect=[{"mn.h1": CID, "mn.other": "f" * 64},
                                                                 {"mn.other": "f" * 64}]), \
                patch.object(r, "container_info", return_value=info), patch.object(r, "docker") as docker:
            r.remove_containers(["mn.h1"], RUN, TOKEN)
            docker.assert_called_once_with("rm", "-fv", CID)
        info["Config"]["Labels"].pop(r.TOKEN_LABEL)
        with patch.object(r, "container_inventory", return_value={"mn.h1": CID}), \
                patch.object(r, "container_info", return_value=info), patch.object(r, "docker") as docker:
            with self.assertRaisesRegex(r.UnsafeState, "unowned or replaced container"):
                r.remove_containers(["mn.h1"], RUN, TOKEN)
            docker.assert_not_called()

    def test_link_removal_needs_our_mac_address(self):
        a, b = r.SPINE_PAIRS[0]
        live = {a: link(a, "veth", 10, tagged=False), b: link(b, "veth", 11)}
        with patch.object(r, "interface_inventory", side_effect=[live, live, {}, {}]), patch.object(r, "run") as run:
            r.remove_veths((a, b), TOKEN)
            run.assert_called_once_with(["ip", "link", "delete", "dev", a, "type", "veth"])
        replaced = dict(live, **{b: dict(live[b], address="00:00:00:00:00:00")})
        with patch.object(r, "interface_inventory", return_value=replaced), patch.object(r, "run") as run:
            with self.assertRaisesRegex(r.UnsafeState, "unowned or replaced veth"):
                r.remove_veths((a, b), TOKEN)
            run.assert_not_called()

    def test_signal_during_datapath_creation_is_delivered_after_the_tag(self):
        order = []

        def run(args):
            if "add-dp" in args:
                signal.pthread_kill(threading.get_ident(), signal.SIGTERM)
            return ""

        previous = signal.signal(signal.SIGTERM, lambda *_: order.append("signal"))
        try:
            with patch.object(r, "interface_inventory", return_value={}), patch.object(r, "run", side_effect=run), \
                    patch.object(r, "tag_ovs_link", side_effect=lambda *_: order.append("tag")):
                r.ensure_datapath(TOKEN)
        finally:
            signal.signal(signal.SIGTERM, previous)
        self.assertEqual(order, ["tag", "signal"])

    def test_datapath_removal_refuses_foreign_ports_and_aliases(self):
        names = r.BRIDGES + (r.DATAPATH,)
        datapath, bridge = link(r.DATAPATH, "openvswitch"), link("l1", "openvswitch", 11, tagged=False)
        live = {r.DATAPATH: datapath, "l1": bridge}
        show = "system@ovs-system:\n\tport 0: ovs-system (internal)\n\tport 1: l1 (internal)\n"
        delete = ["ovs-dpctl", "del-dp", "system@ovs-system"]
        with patch.object(r, "interface_inventory", side_effect=[live, live, {}]), \
                patch.object(r, "run", return_value=show) as run:
            r.remove_datapath(TOKEN, names)
            self.assertEqual(run.call_args[0][0], delete)
        for links, output in ((live, show + "\tport 2: eth0\n"), (live, show.split("\tport 1")[0]),
                              ({r.DATAPATH: dict(datapath, ifalias=None), "l1": bridge}, show),
                              ({r.DATAPATH: datapath, "l1": dict(bridge, ifalias="alien")}, show)):
            with self.subTest(output=output), patch.object(r, "interface_inventory", return_value=links), \
                    patch.object(r, "run", return_value=output) as run:
                with self.assertRaises(r.UnsafeState):
                    r.remove_datapath(TOKEN, names)
                self.assertNotIn(delete, [call[0][0] for call in run.call_args_list])


class FabricTests(unittest.TestCase):
    def test_start_never_changes_host_limits(self):
        fix = Mock(side_effect=AssertionError("unsafe sysctl call"))

        def construct(controller):
            network.mininet_net.fixLimits()
            raise RuntimeError("stop before creating anything")

        env = dict(TRP_RUN_ID=RUN, TRP_TOKEN=TOKEN, TRP_RESULTS_DIR="/results", TRP_ENDPOINT_IMAGES="{}")
        with patch.dict(os.environ, env), patch.object(os, "geteuid", return_value=0), \
                patch.object(r, "container_inventory", return_value={}), \
                patch.object(r, "interface_inventory", return_value={}), \
                patch.object(network.mininet_net, "fixLimits", fix, create=True), \
                patch.object(network, "Containernet", construct):
            with self.assertRaisesRegex(RuntimeError, "stop before"):
                make_fabric().start()
        fix.assert_not_called()

    def test_labels_are_set_at_creation_and_nothing_is_pulled(self):
        api = types.SimpleNamespace(create_container=Mock(return_value={}), inspect_image=Mock(return_value={"Id": IID}))
        sdk = types.SimpleNamespace(from_env=Mock(return_value=types.SimpleNamespace(api=api)))

        class UpstreamDocker:
            def __init__(self, **_):
                self.dcli = sdk.from_env().api
                self._check_image_exists(IID, True)
                self.dcli.create_container(labels=["com.containernet"], name="mn.h1")

        original = api.create_container
        with patch.object(network.mininet_node, "docker", sdk, create=True), \
                patch.object(network.mininet_node, "Docker", UpstreamDocker, create=True):
            network._docker_node_class(RUN, TOKEN)()
        original.assert_called_once_with(labels=dict(r.labels(RUN, TOKEN), **{"com.containernet": ""}), name="mn.h1")
        api.inspect_image.assert_called_once_with(IID)

    def test_links_move_by_endpoint_pid_with_ipv6_off_first(self):
        h1, leaf = r.EDGE_PAIRS[0]
        endpoint = types.SimpleNamespace(inNamespace=True, pid=123)
        switch, trace = types.SimpleNamespace(inNamespace=False, pid=234), []
        with patch.object(r, "run", side_effect=trace.append), \
                patch.object(r, "disable_ipv6", side_effect=lambda name: trace.append(["disable_ipv6", name])), \
                patch.object(r, "interface_inventory", return_value={h1: link(h1, "veth"), leaf: link(leaf, "veth")}):
            cls = network._link_class(TOKEN, object)
            cls.makeIntfPair(h1, leaf, node1=endpoint, node2=switch)
            with self.assertRaisesRegex(r.UnsafeState, "destructive link creation"):
                cls.makeIntfPair(h1, leaf, node1=endpoint, node2=switch, deleteIntfs=True)
        self.assertEqual(trace[0][:7], ["ip", "link", "add", "name", h1, "address", r.veth_mac(TOKEN, h1)])
        move = ["ip", "link", "set", "dev", h1, "netns", "123"]
        self.assertLess(trace.index(["disable_ipv6", h1]), trace.index(move))
        self.assertFalse(any("234" in command for command in trace))

    def test_a_signal_cannot_skip_teardown(self):
        unwind, signals = download._unwind_on_signal, {signal.SIGTERM, signal.SIGINT}
        handlers, old_mask, pending = dict.fromkeys(signals, unwind), signal.pthread_sigmask(signal.SIG_BLOCK, ()), [1]

        def change(signum, action):
            if pending and signum == signal.SIGINT and action == signal.SIG_IGN:
                pending.clear()
                self.assertEqual(handlers[signal.SIGTERM], signal.SIG_IGN)
                self.assertTrue(signals <= signal.pthread_sigmask(signal.SIG_BLOCK, ()))
                handlers[signum](signum, None)  # a handler that was already queued can still run
            handlers[signum] = action

        def stop():
            self.assertEqual(set(handlers.values()), {signal.SIG_IGN})
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, ()), old_mask)

        fabric = types.SimpleNamespace(stop=Mock(side_effect=stop))
        with patch.object(download.signal, "getsignal", side_effect=handlers.__getitem__), \
                patch.object(download.signal, "signal", side_effect=change), patch("builtins.print"):
            with self.assertRaises(SystemExit) as caught, download._fabric_lifetime(fabric, "tcp"):
                pass
        self.assertEqual(caught.exception.code, 130)
        fabric.stop.assert_called_once_with()
        self.assertEqual(set(handlers.values()), {unwind})


if __name__ == "__main__":
    unittest.main()
