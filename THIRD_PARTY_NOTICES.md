# Third-Party Notices

This repository is licensed under the MIT License (see `LICENSE`). Running live
experiments (`./setup.sh`) pulls or builds third-party container images and
installs system and Python packages under their own licenses. No upstream
binaries are redistributed in this repository; `environment/images.lock.json`
pins upstream container digests, source commits, and package snapshots, and
`environment/patches/quic-go-keep-cc.patch` holds our patch to `quic-go`.

## Endpoint Implementations and Testbed Images

| Project | How it is used | License | Source |
|---|---|---|---|
| **quic-go** | Built from commit `098776f6acce57190f41178fa488ea3c14110595` with `environment/patches/quic-go-keep-cc.patch` for `quic-go-patched` | MIT | https://github.com/quic-go/quic-go/blob/098776f6acce57190f41178fa488ea3c14110595/LICENSE |
| **quic-go-interop** | Pulled as `martenseemann/quic-go-interop` (base and stock client/server for `quic-go`), built from `quic-go`'s `interop/` tree | MIT | https://github.com/quic-go/quic-go/blob/098776f6acce57190f41178fa488ea3c14110595/LICENSE and https://hub.docker.com/r/martenseemann/quic-go-interop |
| **neqo** | Pulled as `ghcr.io/mozilla/neqo-qns` for `neqo` | Apache-2.0 OR MIT | https://github.com/mozilla/neqo/blob/main/LICENSE-APACHE and https://github.com/mozilla/neqo/blob/main/LICENSE-MIT |
| **picoquic** | Pulled as `privateoctopus/picoquic` (`picoquic`) and built from commit `3fc2837696fbd7f618fe7b835aee961dd28290c9` (`picoquic-updated`) | MIT | https://github.com/private-octopus/picoquic/blob/3fc2837696fbd7f618fe7b835aee961dd28290c9/LICENSE |
| **picotls** | Built from commit `e446233b4100ebcdec60901c05bfb7f4cd369c5d` as the TLS 1.3 library for `picoquic-updated` | MIT (optional `minicrypto` dependencies carry separate licenses; see source README) | https://github.com/h2o/picotls/blob/e446233b4100ebcdec60901c05bfb7f4cd369c5d/README.md |
| **ngtcp2** | Pulled as `ghcr.io/ngtcp2/ngtcp2-interop` for `ngtcp2` | MIT | https://github.com/ngtcp2/ngtcp2/blob/main/COPYING |
| **Containernet** | Pulled as `containernet/containernet` to run the Open vSwitch and container network topology | Mininet 2.3.1b1 License (permissive MIT-style license with a non-endorsement clause; bundles Open vSwitch userspace under Apache-2.0) | https://github.com/containernet/containernet/blob/master/LICENSE and https://github.com/openvswitch/ovs/blob/main/LICENSE |
| **nginx** | Installed inside the `tcp` endpoint image from Ubuntu 24.04 packages | BSD-2-Clause | https://github.com/nginx/nginx/blob/master/LICENSE |

## Build Toolchains, Ubuntu Packages, and Python Libraries

- **Go toolchain (`go1.27.0.linux-amd64.tar.gz`):** Downloaded and verified by
  `./setup.sh` to compile the patched `quic-go` server binary. Licensed under
  BSD-3-Clause (https://github.com/golang/go/blob/master/LICENSE).
- **Ubuntu base images and packages:** The `tcp` and `picoquic-updated`
  Dockerfiles build from pinned `ubuntu:24.04` images and Ubuntu package
  snapshots (`20261120T065016Z` and `20261211T060000Z`). `./setup.sh` also
  installs Ubuntu host packages (`docker.io`, `docker-buildx`, `tshark`,
  `zstd`, `python3-venv`, `python3-pip`, `iproute2`, `ethtool`, `iputils-ping`,
  `ca-certificates`, `curl`, `git`, `openssl`, `kmod`, `make`, and optionally
  `linux-modules-extra`). Each Ubuntu package is governed by the license
  recorded in `/usr/share/doc/<package>/copyright` (see
  https://ubuntu.com/legal/intellectual-property-policy). Key packages include:
  - **OpenSSL:** Apache-2.0 (https://github.com/openssl/openssl/blob/master/LICENSE.txt)
  - **python3-h2:** MIT (https://github.com/python-hyper/h2/blob/master/LICENSE)
  - **Wireshark / TShark:** GPL-2.0-or-later (https://gitlab.com/wireshark/wireshark/-/blob/master/COPYING)
  - **Zstandard (`zstd`):** Dual-licensed under BSD-3-Clause OR GPL-2.0 (https://github.com/facebook/zstd/blob/dev/LICENSE)
- **Python analysis dependencies (installed into `.venv/`):**
  - **Matplotlib:** Matplotlib License, PSF-based (https://github.com/matplotlib/matplotlib/blob/main/LICENSE/LICENSE)
  - **PyYAML:** MIT (https://github.com/yaml/pyyaml/blob/main/LICENSE)
