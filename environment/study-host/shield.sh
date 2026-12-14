#!/usr/bin/env bash
# Optional record of runtime-only CPU shielding on the study laptop.
# Usage: shield.sh on|off|status
# Keeps host tasks off the VM's physical cores without modifying persistent config.
set -euo pipefail

if [[ -n "${VM_ENV:-}" && -f "$VM_ENV" ]]; then
  # shellcheck disable=SC1090
  source "$VM_ENV"
fi

: "${VM_VCPU_PIN:?Set VM_VCPU_PIN (for example 0,2,4,6,8,10)}"
STATE="${SHIELD_STATE:-${VM_DIR:-$HOME/experiment-vm}/shield.state}"
UNIT_VM="${VM_UNIT:-experiment-vm}.service"
CG=/sys/fs/cgroup
ROOT_HELPER="${SHIELD_ROOT_HELPER:-/usr/local/sbin/experiment-shield-root}"

root_helper() {
  if ! sudo -n "$ROOT_HELPER" "$1"; then
    echo "shield: 'sudo -n $ROOT_HELPER $1' failed. Install shield-root.py and /etc/experiment-shield.conf first." >&2
    exit 1
  fi
}

host_cpus() {
  python3 - "$VM_VCPU_PIN" <<'EOF'
import sys
def expand(s):
    out = set()
    for part in s.strip().split(","):
        a, _, b = part.partition("-")
        out |= set(range(int(a), int(b or a) + 1))
    return out
online = expand(open("/sys/devices/system/cpu/online").read())
vm = set()
for c in sys.argv[1].split(","):
    vm |= expand(open(f"/sys/devices/system/cpu/cpu{c}/topology/thread_siblings_list").read())
host = sorted(online - vm)
print(",".join(map(str, host)))
EOF
}

root_units() {
  echo system.slice init.scope
  for s in "$CG"/user.slice/user-*.slice/session-*.scope; do
    [[ -d "$s" ]] && basename "$s"
  done
}

qemu_pid() {
  local cg
  cg="$(systemctl --user show -p ControlGroup --value "$UNIT_VM")"
  for p in $(<"$CG$cg/cgroup.procs"); do
    [[ "$(<"/proc/$p/comm")" == qemu-system-x86* ]] && { echo "$p"; return; }
  done
  echo "no QEMU process in $UNIT_VM" >&2
  exit 1
}

user_pids() {
  local qcg
  qcg="$(<"/proc/$(qemu_pid)/cgroup")"
  for p in $(pgrep -u "$(id -u)"); do
    [[ -r "/proc/$p/cgroup" ]] || continue
    [[ "$(cat "/proc/$p/cgroup" 2>/dev/null || true)" == "$qcg" ]] && continue
    echo "$p"
  done
}

status() {
  local host q
  host="$(host_cpus)"
  echo "HOST_CPUS=$host VM vCPU pins=$VM_VCPU_PIN"
  for u in $(root_units); do
    local d
    d="$(find "$CG" -maxdepth 3 -type d -name "$u" | head -1)"
    printf '%-24s AllowedCPUs=%-8s effective=%s\n' "$u" "$(systemctl show -p AllowedCPUs --value "$u")" \
      "$(cat "$d/cpuset.cpus.effective" 2>/dev/null || echo n/a)"
  done
  q="$(qemu_pid)"
  echo "QEMU pid $q threads:"
  for t in /proc/"$q"/task/*; do
    printf '  %s %-16s %s\n' "$(basename "$t")" "$(cat "$t"/comm)" \
      "$(taskset -pc "$(basename "$t")" | awk -F': ' '{print $2}')"
  done
  python3 - "$host" "$q" "$(id -u)" <<'EOF2'
import os, sys
host = {int(x) for x in sys.argv[1].split(",")}
qcg = open(f"/proc/{sys.argv[2]}/cgroup").read()
n = bad = 0
for p in os.listdir("/proc"):
    if not p.isdigit():
        continue
    try:
        if os.stat("/proc/" + p).st_uid != int(sys.argv[3]) or open(f"/proc/{p}/cgroup").read() == qcg:
            continue
        for t in os.listdir(f"/proc/{p}/task"):
            n += 1
            bad += not os.sched_getaffinity(int(t)) <= host
    except (OSError, ValueError):
        continue
print(f"user threads outside {sys.argv[2]}: {n}, with CPUs outside HOST: {bad}")
EOF2
  if [[ -f "$STATE" ]]; then
    echo "shield state file: $STATE ($(wc -l < "$STATE") saved masks)"
  else
    echo "shield state file: none"
  fi
}

on() {
  local host q
  host="$(host_cpus)"
  [[ -n "$host" ]] || { echo "no HOST CPUs" >&2; exit 1; }
  q="$(qemu_pid)"
  for t in /proc/"$q"/task/*; do
    local tid m
    tid="$(basename "$t")"
    m="$(taskset -pc "$tid" | awk -F': ' '{print $2}')"
    case ",$VM_VCPU_PIN," in *",$m,"*) continue ;; esac
    python3 -c "import os,sys; a=os.sched_getaffinity(int(sys.argv[1])); h={int(x) for x in sys.argv[2].split(',')}; sys.exit(0 if a<=h else 1)" "$tid" "$host" \
      || { echo "QEMU thread $tid is on $m, not inside HOST $host; refusing" >&2; exit 1; }
  done
  root_helper on
  [[ -f "$STATE" ]] || : > "$STATE"
  for p in $(user_pids); do
    grep -q "^$p " "$STATE" || echo "$p $(taskset -pc "$p" 2>/dev/null | awk -F': ' '{print $2}')" >> "$STATE"
    taskset -apc "$host" "$p" >/dev/null 2>&1 || true
  done
  status
}

off() {
  local all
  root_helper off
  if [[ -f "$STATE" ]]; then
    while read -r k m; do
      [[ -d "/proc/$k" && -n "$m" ]] && { taskset -apc "$m" "$k" >/dev/null 2>&1 || true; }
    done < "$STATE"
    rm -f "$STATE"
  fi
  all="$(<"/sys/devices/system/cpu/online")"
  for p in $(user_pids); do
    python3 -c "import os,sys; h={int(x) for x in sys.argv[2].split(',')}; sys.exit(0 if os.sched_getaffinity(int(sys.argv[1]))<=h else 1)" "$p" "$(host_cpus)" 2>/dev/null \
      && taskset -apc "$all" "$p" >/dev/null 2>&1 || true
  done
  status
}

case "${1:-status}" in
  on) on ;;
  off) off ;;
  status) status ;;
  *) echo "usage: $0 on|off|status" >&2; exit 2 ;;
esac
