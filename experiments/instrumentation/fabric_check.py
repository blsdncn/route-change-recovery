"""Read the captures of one download back and check the route switch against them.

Runs on the host, after the download. validation.py decides what each result means.

load_taps() re-checks every capture. fabric_evidence() follows single packets through both edge
switches: it bounds when each switch changed, and looks for packets that still reached the client
on its old address after that address was retired.
"""

from collections import Counter, defaultdict
from decimal import Decimal
import ipaddress
import json
import re
import struct

from experiments.instrumentation.capture import CLOCK_BRACKET_ERROR, CLOCK_LIMIT_NS, read_packets
from experiments.testbed.common import BINDING_ALIAS, BINDING_PORT, H1_IP

NS = 10**9
MS = 10**6
H1 = int(ipaddress.IPv4Address(H1_IP))
# The limit of the switch-timing screen we ran before each study.
MAX_SKEW_NS = 25 * MS


def peer(packet):
    src, dst, sport, dport, *_ = packet[4]
    return (dst, dport) if packet[2] else (src, sport)


def wire_key(packet, tcp):
    _, _, _, _, length, ip_id, signature = packet[4]
    return ((length, ip_id, signature[:10]) if tcp else (length, signature[4:]))


def unique_join(ingress, egress, tcp):
    """Join (tap, packet) egress rows in ingress order; exclude duplicate keys."""
    left = Counter(wire_key(p, tcp) for p in ingress)
    right = defaultdict(list)
    for tap, p in egress:
        right[wire_key(p, tcp)].append((tap, p))
    for p in ingress:
        key = wire_key(p, tcp)
        if left[key] == len(right[key]) == 1:
            tap, q = right[key][0]
            yield p, tap, q


def load_taps(inst, origin, tcp, taps, event, horizon):
    """Re-check every capture. Returns a record per tap, the packets, and each clock uncertainty."""
    checks_path = inst / 'packet_checks.json'
    checks = json.loads(checks_path.read_text()).get('captures', {}) if checks_path.is_file() else {}
    records, traces, offsets = {}, {}, {}
    for tap, (scope, snap, cap) in taps.items():
        row = records[tap] = dict(checks.get(tap, {}), scope=scope)
        try:
            if row.get('error') or row.get('kernel_drops') != 0 or not 0 <= row['captured'] < cap:
                raise ValueError(row.get('error') or 'missing counters, drops, or cap hit')
            log = (inst / (tap + '-switch.log')).read_text()
            stats = json.loads(log.splitlines()[-1])
            if stats['exit_code'] != 0 or set(stats['offloads'].values()) != {'off'} or len(stats['offloads']) != 5:
                raise ValueError('capture exit or offload check failed')
            drop = re.search(r'(?m)^(\d+) packets? dropped by kernel', log)
            if not drop or int(drop[1]) != 0:
                raise ValueError('kernel drops missing or nonzero')
            a, wall, b = stats['start_clock']
            c, wall2, d = stats['end_clock']
            if not a <= b <= c <= d:
                raise ValueError('invalid monotonic clock brackets')
            clock_lo, clock_hi = min(wall - b, wall2 - d), max(wall - a, wall2 - c)
            mid = (clock_lo + clock_hi) // 2
            error = max(mid - clock_lo, clock_hi - mid)
            row['uncertainty_ns'] = error
            row['wall_minus_mono_ns'] = mid
            begin = 0 if scope == 'whole' else event - NS
            end = event + 2 * NS if scope == 'window' else horizon
            if (stats['ready_ns'] - origin > begin or
                    row['covered_until_offset_ns'] < end or c - origin < end or row['snaplen_bytes'] != snap):
                raise ValueError('capture does not cover its window')
            if error > CLOCK_LIMIT_NS:
                raise ValueError(CLOCK_BRACKET_ERROR)
            pcap = inst / (tap + '-switch.pcap')
            if pcap.stat().st_size > 24 + cap * (16 + snap):
                raise ValueError('capture exceeds byte cap')
            packets = list(read_packets(pcap, mid, origin, 6 if tcp else 17, max_snaplen=snap))
            if len(packets) != row['captured']:
                raise ValueError('capture count disagrees with pcap')
            traces[tap], offsets[tap] = packets, error
        except (OSError, ValueError, TypeError, KeyError, IndexError, struct.error) as exc:
            row['error'] = str(exc)
    return records, traces, offsets


def leaf_bound(traces, offsets, holds, ingress, spines, eligible, classify, tcp):
    if any(tap not in traces for tap in (ingress,) + spines):
        return {'reason': 'leaf tap coverage unavailable'}
    sent = [p for p in traces[ingress] if eligible(p)]
    # The direction at a spine tap follows from packet addresses, not receive time.
    wire = [(tap, p) for tap in spines for p in traces[tap] if eligible(p, True)]
    joined, slack = [], None
    for p, tap, q in unique_join(sent, wire, tcp):
        # A spine tap fires after that port's netem delay line, which never releases a packet early.
        excess = q[0] - p[0] + offsets[tap] + offsets[ingress] - holds[tap]
        if excess < 0:
            return {'reason': 'joined egress precedes ingress plus the netem hold outside clock brackets'}
        slack = excess if slack is None else min(slack, excess)
        state = classify(tap, q)
        if state is None:
            return {'reason': 'unique witness took an unexpected spine or tuple'}
        joined.append((p, tap, q, state))
    old = [x for x in joined if not x[3]]
    new = [x for x in joined if x[3]]
    last = max(sent, default=None, key=lambda p: p[0])
    result = dict(old_matches=len(old), new_matches=len(new), unjoined_ingress=len(sent) - len(joined),
                  min_hold_slack_ns=slack, last_ingress_offset_ns=last[0] if last else None,
                  last_ingress_state=next((('new' if x[3] else 'old') for x in joined if x[0] is last), None))
    if not old or not new:
        return dict(result, reason='need old and new unique witnesses')
    last_old = max(x[0][0] for x in old)
    first_new = min(new, key=lambda x: x[0][0])
    if last_old >= first_new[0][0]:
        return dict(result, reason='old/new witnesses interleave in ingress order')
    egress_hi = first_new[2][0] + offsets[first_new[1]]
    return dict(result, bound_ns=[last_old - offsets[ingress], egress_hi - holds[first_new[1]]],
                egress_bound_ns=[last_old - offsets[ingress], egress_hi], netem_hold_ns=holds[first_new[1]],
                old_ingress_offset_ns=last_old, new_egress_offset_ns=first_new[2][0], new_spine=first_new[1])


DESCRIPTIVE_LEAF_REASONS = ('need old and new unique witnesses',)


def skew_hold_reasons(l1, l4):
    """Leaf results that mean the switch or its captures went wrong, not only that witnesses were few."""
    reasons = []
    for name, leaf in (('l1', l1), ('l4', l4)):
        reason = leaf.get('reason')
        if reason and reason not in DESCRIPTIVE_LEAF_REASONS:
            reasons.append('{}: {}'.format(name, reason))
    return reasons


def signed_skew(l1, l4):
    lo, hi = l1[0] - l4[1], l1[1] - l4[0]
    return lo, hi, max(abs(lo), abs(hi))


def fabric_evidence(traces, offsets, records, holds, flows, install, binding_tuple, tcp):
    """Bound both edge switches, count rule hits, and look for traffic that bypassed the retired address."""
    old = (H1, binding_tuple['client_port'])
    new = (int(ipaddress.IPv4Address(binding_tuple['external_ip'])), binding_tuple['external_port'])
    l1_end = install['ack']['end_offset_ns']
    new_spine = install['out_port']
    if new_spine != 2:
        raise ValueError('the route did not move to spine 2')
    l1 = leaf_bound(traces, offsets, holds, 'l1-eth3', ('l1-eth1', 'l1-eth2'),
                    lambda p, egress=False: not p[2] and (peer(p) == old or (egress and peer(p) == new)),
                    lambda tap, p: {('l1-eth1', old): False, ('l1-eth%d' % new_spine, new): True}.get(
                        (tap, peer(p))), tcp)
    l4 = leaf_bound(traces, offsets, holds, 'l4-eth4', ('l4-eth1', 'l4-eth2'),
                    lambda p, egress=False: p[2] and peer(p) in (old, new),
                    lambda tap, p: tap == 'l4-eth2', tcp)
    hold_reasons = skew_hold_reasons(l1, l4)
    # Too few witnesses is only descriptive. The hold reasons reject the download.
    skew = dict(status='skew_unavailable', hold=bool(hold_reasons),
                hold_reasons=hold_reasons, l1=l1, l4=l4)
    if 'bound_ns' in l1 and 'bound_ns' in l4:
        lo, hi, u = signed_skew(l1['bound_ns'], l4['bound_ns'])
        skew.update(status='skew_exceeded' if u > MAX_SKEW_NS else 'measured', signed_interval_ns=[lo, hi],
                    midpoint_ns=(lo + hi) / 2, worst_absolute_ns=u,
                    egress_worst_absolute_ns=signed_skew(l1['egress_bound_ns'], l4['egress_bound_ns'])[2])
    counters = {}
    for phase in ('final', 'binding_after_1s', 'end'):
        rules = []
        for line in flows.get(phase, {}).get('l1', '').splitlines():
            if 'cookie=0x5,' not in line or ('tcp,' if tcp else 'udp,') not in line:
                continue
            if 'tp_src={},'.format(old[1]) in line and '->{}_src'.format('tcp' if tcp else 'udp') in line:
                kind = 'rewrite_old_uplink'
            elif 'tp_dst={}'.format(old[1]) in line and 'actions=drop' in line:
                kind = 'retired_drop'
            else:
                continue
            count = re.search(r'n_packets=(\d+)', line)
            if count:
                rules.append(dict(kind=kind, packets=int(count[1]), rule=line.strip()))
        counters[phase] = rules
    drops_established = sum(r['kind'] == 'retired_drop' for r in counters['final']) == 2
    bypass = {'status': 'unavailable'}
    ports = ('l1-eth1', 'l1-eth2', 'l1-eth3')
    if drops_established and all(p in traces for p in ports):
        received = [p for p in traces['l1-eth3'] if p[2] and peer(p) == old]
        opportunities = [(tap, p) for tap in ports[:2] for p in traces[tap] if p[2] and peer(p) == old]
        post = [(tap, p) for tap, p in opportunities if p[0] - offsets[tap] > l1_end]
        post_ids = {(tap, p) for tap, p in post}
        passed = [(tap, p, q) for q, tap, p in unique_join(received, opportunities, tcp)
                  if (tap, p) in post_ids and q[0] + offsets['l1-eth3'] >= p[0] - offsets[tap]]
        # ovs-ofctl exits when OpenFlow holds the bundle, but cached kernel megaflows keep the old
        # actions until revalidation. The drop is in the datapath once a unique retired packet entered
        # l1 and never left l1-eth3, which still covered a second later. Passes before that are stale
        # cache; any later pass, or a pass with no such drop, is a bypass.
        seen = Counter(wire_key(p, tcp) for _, p in opportunities) + Counter(wire_key(p, tcp) for p in received)
        left = {(tap, p) for tap, p, _ in passed}
        covered = records['l1-eth3'].get('covered_until_offset_ns')
        settled = min((p[0] + offsets[tap] for tap, p in post if (tap, p) not in left and seen[wire_key(p, tcp)] == 1
                       and covered is not None and p[0] + offsets[tap] + NS <= covered), default=None)
        matched = [(p[0], q[0]) for tap, p, q in passed if settled is None or p[0] - offsets[tap] > settled]
        bypass = dict(status='bypass_witnessed' if matched else 'none_witnessed' if post else 'no_opportunity',
                      opportunities=len(post), witnessed=len(matched), first_match_ns=matched[0] if matched else None,
                      datapath_drop_ns=settled, stale_cache_passes=len(passed) - len(matched))
    return dict(skew=skew, rule_counters=counters, retired_bypass=bypass)


def spine_holds(paths):
    """How long each spine port holds a packet. Path a uses spine 1 and path b spine 2."""
    return {tap: int(Decimal(str(paths[path]["hop_delay_ms"])) * MS)
            for tap, path in (("l1-eth1", "a"), ("l4-eth1", "a"), ("l1-eth2", "b"), ("l4-eth2", "b"))}


def check_server_peers(packets, change, binding, switch, settled, tcp_ports=None):
    """Check uplink sources only. A server can still send to the retired address."""
    uplink = [p for p in packets if not p[2]]
    if not uplink:
        return
    old = peer(uplink[0])
    if old[0] != H1 or (tcp_ports and old[1] != tcp_ports[0]):
        raise ValueError("unexpected original client address")
    if change == "none":
        if binding or any(peer(p) != old for p in uplink):
            raise ValueError("the client address changed on a control download")
        return
    ip = BINDING_ALIAS if change == "ip-port" else H1_IP
    if (binding["external_ip"], binding["external_port"], binding["client_port"]) != (ip, BINDING_PORT, old[1]):
        raise ValueError("the recorded translation disagrees with the request or original client port")
    external = int(ipaddress.IPv4Address(ip))
    allowed = {(external, BINDING_PORT)}
    if tcp_ports:
        # The retry uses a fresh source port. Only the original connection gets port 20000.
        fresh = (external, tcp_ports[1])
        if not any(peer(p) == fresh for p in uplink):
            raise ValueError("the server did not see the resumed TCP connection at the planned address")
        allowed.add(fresh)
    for packet in uplink:
        observed = peer(packet)
        if observed == old:
            if packet[0] > settled:
                raise ValueError("the server still sees the original client after the switch")
        elif observed not in allowed or packet[0] < switch - CLOCK_LIMIT_NS:
            raise ValueError("the server saw an unexpected client address or port")


def client_addresses(traces, binding_tuple):
    """Did the client keep one socket, and did the server see only that socket and its translation?"""
    if "h1" not in traces or "h8" not in traces:
        return dict(status="unavailable", reason="whole tap coverage unavailable")
    seen = {(p[4][0], p[4][1], p[4][2], p[4][3]) for p in traces["h1"] if not p[2]}
    at_server = {peer(p) for p in traces["h8"] if not p[2]}
    allowed = {(src, sport) for src, _, sport, _ in seen}
    if binding_tuple:
        allowed.add((int(ipaddress.IPv4Address(binding_tuple["external_ip"])), binding_tuple["external_port"]))
    return dict(status="single" if len(seen) == 1 else "multiple" if seen else "unavailable",
                h8_reconciled=len(seen) == 1 and at_server <= allowed)
