#!/bin/sh
set -eu

case ${1:-} in
    ""|--check) ;;
    *) printf 'Usage: %s [--check]\n' "$0" >&2; exit 2 ;;
esac

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
output_dir="$repo/pipeline/synapse"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cp "$repo/api/main.py" "$repo/pyproject.toml" "$scratch/"

cd "$scratch"
# Local Auto defaults to deterministic naming. The CLI still checks provider
# configuration, so choose the keyless provider without invoking inference.
SYNAPSE_TELEMETRY=0 npm exec --registry=https://registry.npmjs.org --yes \
    --package=@2ndbrainlabs-ai/synapse-cli@0.1.9 -- synapse build \
    --local --provider ollama --auto --discover --server-name moat-detector \
    --endpoints 'GET /v1/alerts,GET /v1/alerts/{alert_id},GET /v1/hosts/{host_id}/history,GET /v1/flows/{flow_id},GET /v1/model/status'

patch -s synapse_auto_server.py "$output_dir/transport.patch"
if [ "${1:-}" = --check ]; then
    diff -u "$output_dir/synapse_auto_server.py" synapse_auto_server.py
else
    cp synapse_auto_server.py "$output_dir/"
fi
