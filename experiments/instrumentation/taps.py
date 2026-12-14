"""Where each download captures packets, and how much disk a download can use.

Shared by the planner and the capture code. Python 3.6 compatible.

A tap is an interface name. Its settings are (scope, bytes kept per packet, packet limit):
  window  from shortly before the switch until two seconds after it
  tail    from shortly before the switch until the end of the observation
  whole   the complete download
"""

TCP_SNAPLEN = 96  # Ethernet + IPv4 + every TCP option
# QUIC servers send from unconnected sockets, so Linux sets IP ID 0 and the UDP checksum alone
# repeats within a window. Keep 32 bytes of the encrypted QUIC packet to tell packets apart.
QUIC_SNAPLEN = 74
FULL_SNAPLEN = 1514  # Ethernet + the experiment's IPv4 MTU

WINDOW_LIMIT = 38000
LONG_LIMIT = 75000
LEAF_LIMIT = 16000
LEAF_TAPS = ("l1-eth3", "l1-eth1", "l1-eth2", "l4-eth4", "l4-eth1", "l4-eth2")

# These clients must keep one socket for the whole download, so their captures cover all of it.
SINGLE_SOCKET = ("neqo", "picoquic")

TCP_SENDER_LOG_BYTES = 2000000
ENDPOINT_LOG_BYTES = 16000000
OTHER_BYTES = 2500000
RESERVE_BYTES = 3 * 1024 ** 3  # free space that must remain after the last download
SCRATCH_BYTES = 512 * 1024 ** 2  # the served file, TLS fixtures and room to copy results


def capture_taps(implementation, route, change):
    """Interface -> (scope, bytes per packet, packet limit) for one download."""
    tcp = implementation == "tcp"
    snap = TCP_SNAPLEN if tcp else QUIC_SNAPLEN
    # After a port change between equal 20 ms paths, these two clients may take long to send again.
    reveal = implementation in ("quic-go", "ngtcp2") and route == "20-20" and change == "port"
    taps = {tap: ("window", snap, LEAF_LIMIT) for tap in LEAF_TAPS} if change != "none" else {}
    if reveal:
        taps.update({tap: ("tail", snap, LONG_LIMIT) for tap in ("l1-eth1", "l1-eth2")})
    if implementation in SINGLE_SOCKET:
        taps["h1"] = ("whole", snap, LONG_LIMIT)
    elif tcp or reveal:
        taps["h1"] = ("tail", snap, LONG_LIMIT)
    else:
        taps["h1"] = ("window", snap, WINDOW_LIMIT)
    taps["h8"] = ("whole", snap if tcp else FULL_SNAPLEN, LONG_LIMIT)
    return taps


def storage_bytes(implementation, route, change):
    """The most one download keeps on disk."""
    captures = sum(24 + count * (16 + snap) for _, snap, count in capture_taps(implementation, route, change).values())
    return OTHER_BYTES + ENDPOINT_LOG_BYTES + captures + (TCP_SENDER_LOG_BYTES if implementation == "tcp" else 0)
