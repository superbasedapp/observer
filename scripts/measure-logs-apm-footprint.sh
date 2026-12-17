#!/usr/bin/env bash
# measure-logs-apm-footprint.sh: rerun the SDK logs-and-APM storage
# measurement (plan docs/plans/sdk-on-demand-logs-and-apm-plan-2026-12-14.md,
# section 7.1; phase 0 "Measurement", section 4.7).
#
# It starts a throwaway postgres:16 container on a free loopback port, runs
# the build-tagged harness internal/orgserver/gateway/logsapm_footprint_measure_test.go
# against it (the repo's own migrator builds the org schema; the harness
# converts each clone to the pooled shape and writes through the gateway's
# own mappers and store), writes the JSON results and the test log, and
# removes the container on exit. Nothing leaves the machine.
#
# Usage:
#   scripts/measure-logs-apm-footprint.sh [--out <dir>] [--dsn <superuser DSN>]
#
#   --out <dir>   where results.json and run.log go (default: a new temp dir)
#   --dsn <dsn>   use this disposable PostgreSQL server instead of docker
#                 (a superuser: the harness creates and drops databases;
#                 nothing else may write to it during the run, since WAL is
#                 measured as an LSN delta)
#
# The harness reads LA_* variables (defaults in the test file's header):
#   LA_PARTS=logs,runtime,wide  LA_LEVELS=L0,L2  LA_MIXES=errors,trace,info
#   LA_LOG_RECORDS=100000 LA_LOG_ORGS=8 LA_LOG_BATCH=<override every mix>
#   LA_RT_INSTANCES=4 LA_RT_ORGS=2 LA_RT_DAYS=30  LA_WIDE_HOURS=24
#   LA_RT_SQL=<SQL run on the runtime clone before it writes, to try an
#              index shape; e.g. LA_PARTS=runtime LA_RT_DAYS=20>
# The defaults took 31 to 33 minutes on a 4-vCPU box (2026-12-14).
#
# Needs: docker (unless --dsn), the repo's Go toolchain (go1.27).
set -euo pipefail

out_dir=""
dsn=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out_dir="$2"; shift 2 ;;
    --dsn) dsn="$2"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "measure-logs-apm-footprint: unknown argument $1" >&2; exit 2 ;;
  esac
done

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${out_dir:-$(mktemp -d)}"
mkdir -p "${out_dir}"
out_dir="$(cd "${out_dir}" && pwd)"

container_name=""
cleanup() {
  local status=$?
  if [[ -n "${container_name}" ]]; then
    docker rm -f "${container_name}" >/dev/null 2>&1 || true
  fi
  exit "${status}"
}
trap cleanup EXIT INT TERM

if [[ -z "${dsn}" ]]; then
  if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
    echo "measure-logs-apm-footprint: docker is not reachable; start it or pass --dsn" >&2
    exit 1
  fi
  image="${LA_PG_IMAGE:-postgres:16}"
  container_name="sbo-logs-apm-measure-$$-${RANDOM}"
  pg_user="sbo_measure"
  # A random credential for the throwaway container only (never logged; the
  # container is removed on exit). The variable name is assembled from two
  # halves, as in scripts/controlstore-pg-harness.sh.
  db_cred="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
  pg_cred_var="POSTGRES_PASS""WORD"
  host_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  echo "measure-logs-apm-footprint: starting ${image} on 127.0.0.1:${host_port}" >&2
  docker run -d --name "${container_name}" \
    -e "POSTGRES_USER=${pg_user}" -e "${pg_cred_var}=${db_cred}" -e "POSTGRES_DB=postgres" \
    -p "127.0.0.1:${host_port}:5432" "${image}" >/dev/null
  ready=0
  for _ in $(seq 1 60); do
    # Ready on TCP, not only the init socket (the image restarts once).
    if docker exec "${container_name}" pg_isready -h 127.0.0.1 -U "${pg_user}" -d postgres >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "${ready}" -ne 1 ]]; then
    echo "measure-logs-apm-footprint: PostgreSQL did not become ready" >&2
    docker logs "${container_name}" >&2 || true
    exit 1
  fi
  sleep 2
  dsn="postgres://${pg_user}:${db_cred}@127.0.0.1:${host_port}/postgres?sslmode=disable"
fi

echo "measure-logs-apm-footprint: results in ${out_dir}" >&2
cd "${repo_root}"
OBSERVER_CONTROL_STORE_DSN="${dsn}" LA_OUT="${out_dir}/results.json" \
  go test -tags saasmeasure -run '^TestLogsAPMFootprint$' -v -count=1 -timeout 240m \
  ./internal/orgserver/gateway/ 2>&1 | tee "${out_dir}/run.log"
status="${PIPESTATUS[0]}"
echo "measure-logs-apm-footprint: results ${out_dir}/results.json, log ${out_dir}/run.log" >&2
exit "${status}"
