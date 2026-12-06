#!/usr/bin/env bash
# live_diff.sh - run tools/livediff.py against the lab's own Splunk container, on the host that runs it.
#
#   red/lab/live_diff.sh [subcommand and its arguments]      default: run --out /tmp/livediff.json
#   RASD_SPLUNK_CONTAINER=name red/lab/live_diff.sh probe red/lab/live_diff_probes.spl
#
# The admin password is read from the container's environment and handed to the test through its
# own environment; it is never printed or written to a file.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$here/../.."
name="${RASD_SPLUNK_CONTAINER:-$(docker ps --filter name=splunk --format '{{.Names}}' | head -n 1)}"

if [[ -z "$name" ]]; then
  echo "no running container: start the lab Splunk first (start_splunk.sh)" >&2
  exit 2
fi

ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")"
SPLUNK_PASSWORD="$(docker exec "$name" printenv SPLUNK_PASSWORD)"
export SPLUNK_PASSWORD

python3 -c 'import yaml' 2>/dev/null || apt-get install -y -q python3-yaml >/dev/null

if [[ $# -eq 0 ]]; then
  set -- run --out /tmp/livediff.json
fi
sub="$1"
shift
case "$sub" in
  run|probe|inspect|regex|verify) exec python3 "$root/tools/livediff.py" "$sub" --url "https://$ip:8089" "$@" ;;
  *) exec python3 "$root/tools/livediff.py" "$sub" "$@" ;;
esac
