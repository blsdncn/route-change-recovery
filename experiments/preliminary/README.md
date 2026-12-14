# Original code for the preliminary studies

This directory preserves the original experiment code for the two preliminary studies described in Section 3 (Table 1) of the paper. It is kept as a historical record and is **not maintained**. It does not depend on the main study's runner under `experiments/runner/`.

To verify the paper's numbers for these studies offline, use `python3 -m analysis.preliminary` against the published measurements in `data/preliminary/`.

## Source snapshots

| Folder | Paper study | Source commit | Notes |
|---|---|---|---|
| `route-switching/` | First study (1,200 runs) | `ca64633` (`ca6463327b5a6e8a622c674ad24e55d0e86f0479`) | Per-path bottleneck topology, `downloads` and `small-requests`, with and without a 120 ms forwarding interruption |
| `shared-bottleneck/` | Second study (624 runs) | Experiment `3c2af7a` (`3c2af7af48f0ed2064653fb9b476b9d4103c152d`), analysis `fe1cd5f` (`fe1cd5fd2b0fc8cd652faffe2a1125f2c374e78c`) | Shared bottleneck for delay changes, no intentional interruption, `downloads` and `web-pages`. Experiment code is identical between `3c2af7a` and `fe1cd5f`; `fe1cd5f` updated only `trp/analysis_v2/`. |

## Changes made when archiving

- Dropped unrelated files from the development tree (early prototype spikes, provisional and calibration configs, and unused legacy single-trial pilot Dockerfiles).
- Replaced fixed local paths and machine names with general defaults.
- Removed no safety, validation, or measurement logic from the kept experiment code.

Some comments and messages in this code use labels such as `O46` or `N0`. They refer to entries in our development notes, which are not part of this repository.

## What rerunning these studies would need

Rerunning either preliminary study is best effort and not covered by `setup.sh` or the top-level `Makefile`. A full rerun would require:

1. An x86-64 Linux host or VM with Docker, Open vSwitch, and the pinned Containernet image recorded in `route-switching/images.lock.json`.
2. Building the three custom endpoint adapter images (`tcp`, `quiche`, and `mvfst`) from each study's `docker/Dockerfile.*-adapter` and `clients/*-adapter/` sources (note that the `quiche` and `mvfst` Dockerfiles pull pinned upstream sources and compile Rust and C++ dependencies, and expect a `tests/` loopback helper stub if run unmodified).
3. Running the study's `trp` planner/runner with `route-switching/trp/configs/collection_v1.json` (first study) or `shared-bottleneck/trp/configs/design_v2.json` (second study) and the corresponding `images.lock.json` or `images.v2.lock.json`.
4. Roughly 13 hours of VM time for the 1,200-run first study and 8 hours for the 624-run second study.
