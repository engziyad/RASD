#!/usr/bin/env bash
# live_diff.sh - run tools/livediff.py against the lab's own Splunk container, on the host that runs it.
#
#   red/lab/live_diff.sh [container] [output file]
#
# The admin password is read from the container's environment and handed to the test through its
# own environment; it is never printed or written to a file.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$here/../.."
name="${1:-$(docker ps --format '{{.Names}}' | head -n 1)}"
out="${2:-/tmp/livediff.json}"

if [[ -z "$name" ]]; then
  echo "no running container: start the lab Splunk first (start_splunk.sh)" >&2
  exit 2
fi

ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")"
SPLUNK_PASSWORD="$(docker exec "$name" printenv SPLUNK_PASSWORD)"
export SPLUNK_PASSWORD

python3 -c 'import yaml' 2>/dev/null || apt-get install -y -q python3-yaml >/dev/null

python3 "$root/tools/livediff.py" run --url "https://$ip:8089" --out "$out"
