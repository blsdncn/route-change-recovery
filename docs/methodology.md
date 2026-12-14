# What we tested and how

This page covers the design behind the data in `data/`. The paper has the full argument. For commands, see [results.md](results.md) and [experiments.md](experiments.md).

## The testbed

One virtual machine runs the whole network. Containernet places a client and a server in containers, and Open vSwitch connects them.

```text
                 ┌── Spine A (first path) ───┐
 server ── Leaf 2                            Leaf 1 ══ 20 Mbit/s, 50 kB queue ══ client
                 └── Spine B (second path) ──┘
```

- Each path adds a fixed delay, for a round-trip time of 20, 36 or 150 ms.
- The bottleneck comes after the two paths merge. A switch changes the delay without moving the download to a different queue.
- The network carries packets of up to 1,500 bytes.
- At a scheduled time, new forwarding rules move the download from one path to the other. Neither endpoint is told.

When the client's address changes too, Leaf 1 starts rewriting the client's port, or its IP address and port, at the same moment. It then drops packets still sent to the old one. The client itself never moves. The server sees what it would see after a network address translator replaced a mapping.

## One run

Each run downloads one 40 MB file with no other traffic.

| Time | Event |
|---|---|
| 0 s | The run starts. All finish times count from here |
| 0.5 s | The download is requested |
| 6 to 9 s | The route switches. Every run in a round uses the same time |
| Finish | TCP: the client reads the last byte. QUIC: the client process exits |

QUIC finish times are read from a clock that moves in 10 ms steps, even though the files show more digits. We check the size and hash of every downloaded file.

TCP cannot survive an address change, so our TCP client reconnects. It opens a new connection with a full TLS handshake when the old one breaks, or when no data arrives for one second. It then requests the bytes it is missing.

## Conditions

Conditions are written as a route and a change.

| Route | Meaning |
|---|---|
| `20`, `36`, `150` | Stays on one path. These are the controls |
| `20-20`, `20-36`, `36-20`, `20-150`, `150-20`, `150-150` | Switches from the first delay to the second |

| Change | What the server sees at the switch |
|---|---|
| `none` | Same client address |
| `port` | New port |
| `ip-port` | New IP address and port |

`20-20` and `150-150` are real switches between two separate paths with equal delay.

## Senders

| Name | Implementation | Controller | After an address change |
|---|---|---|---|
| `tcp` | Linux TCP with TLS, nginx 1.24 | CUBIC | New connection |
| `quic-go` | Published image, `098776f` | NewReno | Resets |
| `quic-go-reset` | Our build, default policy | NewReno | Resets |
| `quic-go-keep` | Our build, patched policy | NewReno | Keeps its window, pacer and RTT estimate |
| `neqo` | Published image, 0.36.0 | CUBIC | Resets |
| `neqo-no-discovery` | Same image with `--no-pmtud` on the server | CUBIC | Resets |
| `picoquic-c4` | Published image, 1.1.54.0 | C4 | Keeps its state |
| `picoquic-cubic` | Same image, CUBIC on the server | CUBIC | Keeps its state |
| `picoquic-updated-c4` | Built from `3fc2837` | C4 | Resets after a new IP, keeps after a new port |
| `picoquic-updated-cubic` | Built from `3fc2837` | CUBIC | Resets after a new IP, keeps after a new port |
| `ngtcp2` | Published image | BBR | Not in the paper |

Two things to keep in mind when comparing them:
- The implementations differ in controller, pacing and application protocol. The paper compares each one with itself.
- The two picoquic builds differ in more than the migration fix. A difference between them is a difference between builds.

## Studies

| Study | Question | Downloads | Paper |
|---|---|---:|---|
| `migration` | What does a route change cost, with and without an address change? | 360 | Sections 5 and 6 |
| `quicgo-reset` | Does the reset explain why quic-go finished sooner? | 40 | Section 6 |
| `neqo-probing` | Does path MTU discovery explain neqo's slow recovery? | 40 | Section 7 |
| `picoquic-controllers` | What happens when picoquic uses CUBIC instead of C4? | 30 | Section 8 |
| `picoquic-builds` | What changes in a build with the migration fix? | 30 | Sections 8 and 9 |
| `additional-conditions` | Conditions the earlier follow-ups left out | 45 | Sections 6 to 9 |
| `picoquic-c4` | The updated picoquic build with C4 | 30 | Sections 8 and 9 |
| `equal-delay` | What happens when both paths have 150 ms? | 125 | Section 9 |
| `equal-delay-cubic` | Both picoquic builds on those paths, with CUBIC | 40 | Sections 8 and 9 |

The follow-ups came after the main study and were exploratory. Two early studies shaped the design, and [their data](../data/preliminary) is included with lighter support.

### Rounds and comparisons

Every condition ran once in each of five rounds, in shuffled order. To compare two conditions, we subtract their times within each round and report the median of the five differences. That can differ slightly from the gap between the two medians. For example, quic-go Keep has a median of 29.06 s and Reset 19.11 s, which are 9.95 s apart. The median of the five paired differences is 9.89 s, and that is the number in the paper.

A round belongs to one study. The analysis code refuses to pair rounds from different studies.

Five rounds are too few for a precise estimate, so the paper also says how many rounds agree on the direction.

## What we excluded

**Timing stalls.** A thread in the virtual machine checks how late it wakes up. Under a rule set before collecting data, a delay of more than 5 ms meant the run was repeated, whatever its download time. Delays of up to 20 ms were allowed while packet capture started, before the switch. `attempts.csv` in each study lists every attempt, including the rejected ones and the reason.

| Study | Attempts | Rejected |
|---|---:|---:|
| `migration`, the four implementations in the paper | 372 | 12 |
| `quicgo-reset` | 67 | 27 |
| `picoquic-controllers` | 31 | 1 |
| `picoquic-builds` | 32 | 2 |
| `equal-delay` | 129 | 4 |
| `equal-delay-cubic` | 43 | 3 |
| All others | 115 | 0 |

All but one of these were timing stalls. The other was an `equal-delay-cubic` attempt where a packet still got through to the old address mapping after the switch.

The code in `experiments/runner/validation.py` is a cleaned-up version of the checks we used at the time. We ran it over all 880 original attempts with the paper's rules, and it made the same decision on every one, for the same reason.

`quicgo-reset` lost the most. A later comparison with both a new IP and port needed no repeats and gave a similar difference.

**ngtcp2.** It ran in every round of the main study, for another 90 downloads. Its published image was built with memory-checking tools that slow it down, so the paper leaves it out. Its measurements are in `data/migration/` with `in_paper` set to `no`.

## Limits

- One download at a time, one bottleneck rate and one queue size. We did not measure the cost to other traffic.
- An emulated network in one virtual machine, with CPU cores reserved for it.
- The client never moved. A real change between Wi-Fi and cellular can also change capacity and loss.
- Keep in quic-go reacts to packets lost at the old port before it adopts the new one, so it starts with a window that is already 30% smaller.
- The neqo experiment does not separate the effect of avoiding lost probes from the effect of sending smaller packets.
