#!/usr/bin/env bash
# lib.sh: shared helpers for the gwbench stacks. Source it; do not run it.
#
# Every stack runs with network_mode: host so no system under test pays a
# docker-proxy NAT hop the others do not, and every system-under-test
# container (gateway, its database, its cache) is confined to the same
# cpuset and CPU quota:
#   GWB_SUT_CPUSET  default "2,3"  (the driver and the mock run on 0,1 via taskset)
#   GWB_SUT_CPUS    default "2"
# GWB_STATE (default /tmp/gwbench-state) holds generated configs, minted
# throwaway keys and logs. It is never inside the repository.
set -euo pipefail

: "${GWB_STATE:=/tmp/gwbench-state}"
: "${GWB_SUT_CPUSET:=2,3}"
: "${GWB_SUT_CPUS:=2}"
: "${GWB_MOCK_URL:=http://127.0.0.1:18080}"
export GWB_STATE GWB_SUT_CPUSET GWB_SUT_CPUS GWB_MOCK_URL
mkdir -p "$GWB_STATE"

# wait_http URL [seconds]: wait until URL answers anything below 500.
wait_http() {
  local url=$1 secs=${2:-120} i code
  for ((i = 0; i < secs * 2; i++)); do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$url" || true)
    if [[ $code != 000 && $code -lt 500 ]]; then return 0; fi
    sleep 0.5
  done
  echo "timed out waiting for $url (last $code)" >&2
  return 1
}

# write_target NAME SPEC: record the gwbench -target spec for a stack (no
# secret: keys are referenced by environment variable name only).
write_target() { printf '%s\n' "$2" > "$GWB_STATE/$1.target"; }

# write_key VAR VALUE: store a throwaway benchmark key for run scripts to
# export. Mode 600, in GWB_STATE only.
write_key() {
  umask 077
  printf 'export %s=%q\n' "$1" "$2" >> "$GWB_STATE/keys.env"
}

# image_digest IMAGE: the pinned digest a compose file uses, for the dump.
image_digest() { docker image inspect "$1" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "$1"; }

# container_cpus NAME: the quota and cpuset a container really runs with.
container_cpus() {
  docker inspect "$1" --format '{{.Name}} nano_cpus={{.HostConfig.NanoCpus}} cpuset={{.HostConfig.CpusetCpus}} mem_limit={{.HostConfig.Memory}}' 2>/dev/null || true
}
