# Study Host Record (Optional)

This directory records the KVM virtual machine configuration, CPU pinning, and CPU shielding scripts used on the study laptop to collect the published measurements. You do not need anything in this directory to reproduce the paper (`make reproduce`) or run new experiments (`./setup.sh`, `make demo`, `make run`). Any Ubuntu 26.04 LTS x86-64 VM works.

## Hardware and VM Layout

The published datasets were collected inside a single-level KVM guest on a Fedora Linux laptop with an Intel Core i9-13905H processor (6 performance cores with hyperthreading on logical CPUs `0-11`, plus 8 efficiency cores on logical CPUs `12-19`).

- **Guest allocation:** 6 vCPUs (`-enable-kvm -cpu host -smp 6 -m 12288 -machine q35,accel=kvm -overcommit cpu-pm=off`), 30 GiB thin-provisioned qcow2 disk, user-mode networking with loopback SSH forwarding.
- **vCPU pinning (`pin_vcpus.py`):** QEMU starts paused (`-S`) with a QMP socket. Before resuming the guest, `pin_vcpus.py` pins guest vCPUs 0 to 5 onto one logical CPU per physical performance core (`0,2,4,6,8,10`), leaving their hyperthread siblings (`1,3,5,7,9,11`) unused. Auxiliary QEMU threads remain on the efficiency cores (`12-19`).
- **Guest software:** Ubuntu 26.04 LTS amd64 cloud image, Linux kernel `7.0.0-43-generic`, Docker `29.1.3` with `min-api-version: "1.24"`, and Open vSwitch userspace inside the pinned Containernet image.
- **CPU shielding (`shield.sh`, `shield-root.py`):** During collection runs, host system slices, user sessions, and desktop processes were confined to the efficiency cores (`12-19`) using runtime-only cgroup `AllowedCPUs` and `taskset` masks. The QEMU process was left untouched. Running `shield.sh off` or rebooting restores all CPU masks.

## Files

- `start-vm.sh`, `stop-vm.sh`: Start and gracefully shut down the QEMU/KVM guest via a user systemd unit.
- `pin_vcpus.py`: Pin paused QEMU vCPU threads to distinct physical cores over QMP, then resume execution.
- `shield.sh`, `shield-root.py`: Optional runtime-only host CPU shielding helper (user and privileged halves).
- `original-locks/`: Unchanged Docker image lock files recorded during the original data collection runs (see `original-locks/README.md`).

## Example Host Environment

```bash
export VM_DIR="$HOME/experiment-vm"
export VM_VCPUS=6
export VM_MEM_MB=12288
export VM_CPU_AFFINITY="12-19"
export VM_VCPU_PIN="0,2,4,6,8,10"
export VM_INHIBIT=1
export VM_SSH_PORT=2222
```
