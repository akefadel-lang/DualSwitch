#!/usr/bin/env bash
set -euo pipefail

emit_file() {
  local path="$1"
  if [[ -r "$path" ]]; then
    printf '%s=' "${path//\//_}"
    tr '\n' ' ' < "$path" | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//'
    printf '\n'
  fi
}

{
  printf 'schema=doublepulse-host-fingerprint-v1\n'
  printf 'kernel=%s\n' "$(uname -srm 2>/dev/null || true)"
  printf 'architecture=%s\n' "$(uname -m 2>/dev/null || true)"
  printf 'online_cpus=%s\n' "$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
  if command -v lscpu >/dev/null 2>&1; then
    LC_ALL=C lscpu | grep -E '^(Architecture|CPU\(s\)|On-line CPU\(s\) list|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\)|NUMA node\(s\)|NUMA node[0-9]+ CPU\(s\)|Vendor ID|Model name|Hypervisor vendor|Virtualization type):' | sed -E 's/[[:space:]]+/ /g'
  fi
  emit_file /sys/devices/system/cpu/online
  emit_file /sys/devices/system/node/online
  for node in /sys/devices/system/node/node*/cpulist; do
    if [[ -e "$node" ]]; then
      emit_file "$node"
    fi
  done
} | LC_ALL=C sort
