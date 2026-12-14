#!/usr/bin/env bash
# Optional record of the study laptop's QEMU/KVM VM launcher.
set -euo pipefail

UNIT="${VM_UNIT:-experiment-vm}"
VM_DIR="${VM_DIR:-$HOME/experiment-vm}"
OVERLAY="${VM_OVERLAY:-$VM_DIR/guest.qcow2}"
SEED="${VM_SEED:-$VM_DIR/seed.img}"
SSH_PORT="${VM_SSH_PORT:-2222}"
VCPUS="${VM_VCPUS:-6}"
MEM_MB="${VM_MEM_MB:-12288}"
CPU_AFFINITY="${VM_CPU_AFFINITY:-}"
VCPU_PIN="${VM_VCPU_PIN:-}"
INHIBIT="${VM_INHIBIT:-0}"

if systemctl --user is-active --quiet "${UNIT}.service"; then
  echo "${UNIT}.service is already running"
  exit 0
fi

for f in "$OVERLAY" "$SEED"; do
  if [[ ! -f "$f" ]]; then
    echo "missing required VM file: $f" >&2
    exit 1
  fi
done

USE_SG_KVM=0
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  if sg kvm -c 'test -r /dev/kvm && test -w /dev/kvm' 2>/dev/null; then
    USE_SG_KVM=1
  else
    echo "/dev/kvm is not readable/writable by $(id -un)" >&2
    exit 1
  fi
fi

RUN_PROPS=()
if [[ -n "$CPU_AFFINITY" ]]; then
  RUN_PROPS+=(-p "CPUAffinity=${CPU_AFFINITY}")
fi

QEMU_CMD=(
  qemu-system-x86_64
  -enable-kvm -cpu host -smp "$VCPUS" -m "$MEM_MB" -machine q35,accel=kvm
  -overcommit cpu-pm=off
  -drive "file=${OVERLAY},if=virtio,discard=unmap"
  -drive "file=${SEED},if=virtio,format=raw"
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
  -display none
  -serial "file:${VM_DIR}/serial.log"
  -monitor "unix:${VM_DIR}/monitor.sock,server,nowait"
)

if [[ -n "$VCPU_PIN" ]]; then
  [[ -n "$CPU_AFFINITY" && "$VCPU_PIN" =~ ^[0-9]+(,[0-9]+)*$ ]] || {
    echo 'Pinning requires VM_CPU_AFFINITY and comma-separated VM_VCPU_PIN' >&2
    exit 1
  }
  QEMU_CMD+=(-S -qmp "unix:${VM_DIR}/qmp.sock,server=on,wait=off")
fi

if [[ "$USE_SG_KVM" -eq 1 ]]; then
  QEMU_QUOTED="$(printf '%q ' "${QEMU_CMD[@]}")"
  QEMU_CMD=(sg kvm -c "exec ${QEMU_QUOTED}")
fi
if [[ "$INHIBIT" == 1 ]]; then
  QEMU_CMD=(systemd-inhibit --what=sleep:idle:handle-lid-switch --why="experiment VM" "${QEMU_CMD[@]}")
fi
systemd-run --user --unit="$UNIT" --collect "${RUN_PROPS[@]}" -- "${QEMU_CMD[@]}"

if [[ -n "$VCPU_PIN" ]]; then
  if ! python3 "$(dirname "$0")/pin_vcpus.py" "$VM_DIR/qmp.sock" "$VCPUS" "$VCPU_PIN"; then
    systemctl --user stop "${UNIT}.service"
    exit 1
  fi
fi

systemctl --user is-active --quiet "${UNIT}.service"
echo "started ${UNIT}.service (ssh on 127.0.0.1:${SSH_PORT})"
