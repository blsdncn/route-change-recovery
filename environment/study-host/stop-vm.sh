#!/usr/bin/env bash
# Optional record of the study laptop's QEMU/KVM graceful shutdown helper.
set -euo pipefail

UNIT="${VM_UNIT:-experiment-vm}"
VM_DIR="${VM_DIR:-$HOME/experiment-vm}"
MONITOR_SOCK="${VM_DIR}/monitor.sock"
TIMEOUT_S="${VM_STOP_TIMEOUT:-45}"

if ! systemctl --user is-active --quiet "${UNIT}.service"; then
  echo "${UNIT}.service is not running"
  exit 0
fi

if [[ -S "$MONITOR_SOCK" ]]; then
  python3 - "$MONITOR_SOCK" <<'PY' || true
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
s.connect(sys.argv[1])
time.sleep(0.1)
s.sendall(b"system_powerdown\n")
time.sleep(0.2)
s.close()
PY
fi

for _ in $(seq 1 "$TIMEOUT_S"); do
  if ! systemctl --user is-active --quiet "${UNIT}.service"; then
    echo "stopped ${UNIT}.service"
    exit 0
  fi
  sleep 1
done

echo "graceful shutdown timed out after ${TIMEOUT_S}s; stopping unit" >&2
systemctl --user stop "${UNIT}.service"
