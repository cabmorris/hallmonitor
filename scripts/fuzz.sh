#!/usr/bin/env bash
# Runs every fuzz target in the module at the same time, sharing the CPUs
# between them. Usage: scripts/fuzz.sh [duration]
set -euo pipefail
cd "$(dirname "$0")/.."
duration="${1:-10s}"

targets=()
for pkg in $(go list ./...); do
  for target in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do
    targets+=("$pkg $target")
  done
done
[ "${#targets[@]}" -gt 0 ] || { echo "no fuzz targets found" >&2; exit 1; }

cpus="$(getconf _NPROCESSORS_ONLN)"
workers=$((cpus / ${#targets[@]}))
[ "$workers" -ge 1 ] || workers=1

logs="$(mktemp -d)"
trap 'rm -rf "$logs"' EXIT
pids=()
for i in "${!targets[@]}"; do
  read -r pkg target <<<"${targets[$i]}"
  go test -run '^$' -fuzz "^${target}\$" -fuzztime "$duration" -parallel "$workers" "$pkg" >"$logs/$i" 2>&1 &
  pids+=($!)
done
status=0
for i in "${!targets[@]}"; do
  if wait "${pids[$i]}"; then
    echo "ok   ${targets[$i]}"
  else
    echo "FAIL ${targets[$i]}"
    cat "$logs/$i"
    status=1
  fi
done
exit "$status"
