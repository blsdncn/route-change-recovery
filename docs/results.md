# Results

Each entry says what the paper claims, how to rebuild it, what you should see, and why it happens. `make reproduce` runs everything at once and writes `build/report.md`, which puts every value beside the one in the paper.

**Two kinds of median.** Tables 3 and 4 print the median time of each condition. Most numbers in the text are medians of the five differences within each round. They can differ a little, so do not subtract table cells to check the text. [methodology.md](methodology.md#rounds-and-comparisons) has an example.

**Trying a result live.** Each entry has a command that collects one new round in a virtual machine set up as in [experiments.md](experiments.md). Follow it with `make analyze RUN=runs/<folder>`, which puts your run beside ours. One round shows the direction of a large effect. It cannot confirm a difference of a few tenths of a second, and your times will not match ours digit for digit.

## Contents

| Paper | Result |
|---|---|
| Section 3, Table 1 | [Two early studies](#two-early-studies) |
| Section 5, Figures 2 and 3 | [A longer path costs TCP 4 s and quic-go 7 s](#figures-2-and-3-the-cost-of-a-route-change) |
| Section 6, Figure 4 | [A new port saves quic-go 7.5 s](#figure-4-a-new-port-helps-quic-go) |
| Section 6 | [Keeping the old window costs quic-go 10 s](#keep-or-reset-in-quic-go) |
| Section 7, Figures 5 and 6 | [Path MTU discovery slows neqo's recovery](#figures-5-and-6-path-mtu-discovery-in-neqo) |
| Section 8, Table 3 | [CUBIC adapts slowly, C4 does not](#table-3-controllers-and-builds-of-picoquic) |
| Section 8, Figure 7 | [The updated picoquic build finishes 6.2 s sooner](#figure-7-the-migration-fix-in-picoquic) |
| Section 8 | [Packet size explains the deeper window cut](#picoquics-cubic-code-replayed) |
| Section 9, Figure 8, Table 4 | [A reset helps the controllers that adapt slowly](#figure-8-and-table-4-when-a-reset-helps) |
| Section 9, Table 5 | [Address changes cost time when the delay stays at 150 ms](#table-5-the-same-delay-before-and-after) |

## Two early studies

**Claim.** The first study ran 1,200 downloads and request workloads. A 120 ms interruption during the route change added 20 to 42 ms to small requests and at most about 2.5% to downloads. The second study ran 624. In the first three seconds after a switch from 20 to 150 ms, downloads were 10 to 13 Mbit/s slower than ones that started on the longer path. These studies led to the design of the main one.

```bash
make table-1
```

**Expect.** `8 of 8 values match the paper`. The numbers in Section 3 are checked by `make reproduce`.

**Limits.** These studies used other senders (TCP, quiche and mvfst) and an earlier testbed. We include their data, analysis and original code, but do not support rerunning them. The report shows the second study's lowest reduction as 9.75 Mbit/s, which the paper rounds to 10.

## Figures 2 and 3: the cost of a route change

**Claim.** When the round-trip time rose from 20 to 150 ms and the address stayed the same, TCP took a median of 4.02 s longer than a download that used the 150 ms path throughout. quic-go took 6.97 s longer. Both were slower in all five rounds. picoquic finished sooner than that control in every round.

```bash
make figure-2 figure-3
```

**Expect.** All 31 labels in Figure 2 match. A label gives the extra time compared with the slower of the two paths without a switch, and appears only where the median is above both of them.

| Sender, 20 to 150 ms | Route only | New port | New IP + port |
|---|---:|---:|---:|
| TCP+TLS | +4.0 | +5.2 | +5.1 |
| quic-go | +7.0 | | |
| neqo | | +0.05 | +0.1 |
| picoquic | | | |

**Why.** The sender's congestion window was sized for the 20 ms path, where 50 kB in flight fills the link. The 150 ms path needs 375 kB. TCP's CUBIC and quic-go's NewReno grow the window slowly from where it was. picoquic's C4 measures the new delay and enlarges the window by itself.

**Live.** `make run STUDY=migration SENDER=quic-go ROUNDS=1` runs 18 downloads.

## Figure 4: a new port helps quic-go

**Claim.** After the same switch, changing the client's port as well made quic-go finish a median of 7.54 s *sooner* than rerouting alone, by 7.39 to 9.00 s across the five rounds.

```bash
make figure-4
```

**Expect.** Two groups of lines. With a new port the window falls to 38.4 kB, climbs past 375 kB about 0.88 s after the switch, and settles near 280 kB after two cuts. With rerouting alone it starts below 100 kB, climbs slowly and never reaches 375 kB.

**Why.** quic-go treats a new port as a new path and resets its congestion window. That puts it back in slow start, which doubles the window every round trip.

**Live.** `make demo` runs the two conditions in this figure and the 150 ms control.

## Keep or reset in quic-go

**Claim.** We patched the quic-go server so that it could keep its window, pacer and RTT estimate after a port change. Keep took a median of 9.99 s longer than Reset after the 20 to 150 ms switch, and longer in all five rounds. With a new IP address as well, the difference was 9.89 s. At a constant 20 ms, Keep was 9 ms faster.

```bash
make reproduce
```

**Expect.** Rows for "Keep longer than Reset" in `build/report.md`, and one that says 10 of 10 Keep runs lost 30% of their window to the old port. Figure 8 shows both policies.

**Why.** Keep stays in slow, steady growth from a window that is too small for the new path. It also reacts to packets lost at the old port before it adopts the new one, so it starts about 30% lower still. The experiment cannot say how Keep would do without those losses.

**Live.** `make run STUDY=quicgo-reset ROUNDS=1` runs 8 downloads. The patch is [quic-go-keep-cc.patch](../environment/patches/quic-go-keep-cc.patch).

## Figures 5 and 6: path MTU discovery in neqo

**Claim.** neqo also resets its window after an address change, yet a new IP and port added a median of 2.05 s. With path MTU discovery turned off, the same change *saved* 3.66 s. The direction flipped in every round.

```bash
make figure-5 figure-6
```

**Expect.** In Figure 5 all five rounds are right of zero with discovery on and left of zero with it off. In Figure 6, discovery causes three early window cuts, from 167 kB down to 57.3 kB. The window then needs 12.45 s to reach 375 kB, against 1.20 s without discovery.

**Why.** To find the largest packet the new path can carry, neqo sends a probe of 1,999 bytes, which is larger than the network allows. It hands the probe to the kernel together with a normal data packet, and the kernel rejects both. neqo ignores the lost probe, as it should, but treats the lost data packet as congestion and cuts its window.

**Limit.** Turning discovery off also makes neqo's packets smaller for the whole download. We did not separate the two effects.

**Live.** `make run STUDY=neqo-probing ROUNDS=1` runs 8 downloads.

## Table 3: controllers and builds of picoquic

**Claim.** With the same picoquic program, CUBIC was 0.67 s faster than C4 on the 150 ms path. After a switch onto that path it was 4.90 s slower with rerouting alone, and 6.33 s slower with a new IP and port.

```bash
make table-3
```

**Expect.** 16 of 16 cells match. With C4, every cell is between 18 and 20 s. With CUBIC, switching costs 23 to 25 s, except for the updated build after a new IP and port, at 18.66 s.

**Why.** C4 sizes its window from measured delivery rate and delay. CUBIC grows from the old window, which was sized for the shorter path.

**Live.** `make run STUDY=picoquic-controllers ROUNDS=1` runs 6 downloads.

## Figure 7: the migration fix in picoquic

**Claim.** The picoquic build in our main study did not reset its window after the client's IP address changed, which RFC 9000 requires. A newer build with the upstream fix finished a median of 6.18 s sooner with CUBIC, in all five rounds.

```bash
make figure-7
```

**Expect.** After a new IP and port, the updated build drops to 15.4 kB and passes 375 kB about 0.8 s after the switch. The original build keeps its window, loses about 12.5% of it, and needs 11.5 s. The updated build after a new port alone looks like the original, because RFC 9000 does not require a reset there.

In the data, the original build's window also drops to 3 kB for about 30 ms after the switch. Its retransmission timer fired, and it restored the window when packets arrived from the new address.

**Why.** The original build kept its window. It also cut that window for packets that were lost on their way to the old address.

**Limit.** The builds differ in more than this fix, so we do not credit it with the whole difference.

**Live.** `make run STUDY=picoquic-builds ROUNDS=1` runs 6 downloads.

## picoquic's CUBIC code, replayed

**Claim.** Between two 150 ms paths, the original build finished sooner than the updated one after a new port, because its window stayed larger: a median of 384 kB against 289 kB. CUBIC counts its window in packets, and the two builds disagreed about the packet size at the moment of the loss.

```bash
make cubic-check    # needs git, a C compiler and the network
```

**Expect.**

```text
| Claim in Section 8 | Paper | Rebuilt | Match |
|---|---|---|---|
| Logged windows rebuilt exactly | 10 of 10 | 10 of 10 | yes |
| Updated build rounds with the larger packet size and the deeper cut | 4 of 5 | 4 of 5 | yes |
| Gap between the builds' median windows, as recorded | 95 kB | 95 kB | yes |
| The same gap with every packet at 1,440 bytes | 3 kB | 3 kB | yes |
| The same gap with every packet at 1,252 bytes | 3 kB | 3 kB | yes |
```

**Why.** When CUBIC loses a packet and its window holds fewer packets than at the previous loss, it cuts deeper. The original build had already switched to a smaller packet size, so the same bytes counted as more packets and it avoided the deeper cut. The updated build still used the larger size in four of five rounds. With one fixed packet size, the gap almost disappears.

This command downloads both picoquic revisions, compiles their CUBIC code and gives it the windows from our recordings. The published image does not say which revision it was built from, so for the original build we use the closest one we could identify.

## Figure 8 and Table 4: when a reset helps

**Claim.** Whether a reset helps depends on how fast the controller would adapt without one. After a 20 to 150 ms switch with a new IP and port, a reset saved 9.89 s with NewReno and 6.18 s with CUBIC. With C4 it cost 0.19 s. All three held in every round.

```bash
make figure-8 table-4
```

**Expect.**

| Controller | Keep | Reset | No switch |
|---|---:|---:|---:|
| NewReno (quic-go) | 29.06 | 19.11 | 19.64 |
| CUBIC (picoquic) | 24.86 | 18.66 | 18.54 |
| C4 (picoquic) | 18.95 | 19.22 | 19.31 |

The differences above are medians within rounds, so they are not exactly Keep minus Reset.

**Why.** A reset lets the sender use slow start again. NewReno and CUBIC need that to reach the larger window. C4 gets there on its own.

**Limit.** The rows are different programs, and each picoquic row compares two builds. Figure 8 fills some columns from more than one study. `build/tables/table-4.md` and `analysis/comparisons/sources.py` name the study behind every value.

**Live.** `make run STUDY=additional-conditions ROUNDS=1` runs 9 downloads.

## Table 5: the same delay before and after

**Claim.** When both paths had a 150 ms round-trip time, a new port still slowed every implementation. Keeping the window did not help quic-go: Reset was 0.62 s faster than Keep in all five rounds.

```bash
make table-5
```

**Expect.** 13 of 13 cells match. Every extra time is positive, from +0.33 s for the original picoquic build to +7.17 s for TCP.

**Why.** A reset or a new TCP connection throws away a window that already fit the path. Keeping it did not avoid the cost, because those senders reacted to the packets lost at the old address, and the cut left too little data in flight to fill the path. The exception was the original picoquic build with CUBIC. It stayed above 375 kB and had the smallest penalty.

**Live.** `make run STUDY=equal-delay ROUNDS=1` runs 25 downloads, and `STUDY=equal-delay-cubic` runs 8.

## What the checks do not cover

Figures are pictures, so `make reproduce` checks the numbers behind them, not their appearance. Compare `build/figures/` with the paper by eye. `build/report.md` lists what is checked for each figure and the few statements in the paper that this command does not check, with where each comes from.
