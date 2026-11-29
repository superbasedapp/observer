#!/usr/bin/env bash
# config-dump.sh: Portkey OSS has no runtime config API; the effective
# configuration is the process arguments, the environment, the package
# version and the per-request headers the target spec sends.
source "$(dirname "$0")/../lib.sh"
c=gwb-portkey-portkey-1
docker inspect "$c" --format '{{.Name}} {{.Config.Image}} {{.Config.Entrypoint}} {{.Config.Env}}'; container_cpus "$c"
docker exec "$c" node -e 'console.log("package", require("/app/package.json").version)'
echo "## request headers (target spec)"; tr ',' '\n' < "$GWB_STATE/portkey.target" | grep header=
