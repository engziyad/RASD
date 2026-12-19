#!/usr/bin/env bash
# elasticlive_all.sh - every live comparison against the lab's Elasticsearch, kept in one directory.
#
#   red/lab/elasticlive_all.sh [OUT]          default OUT: /var/lib/rasd-lab/el
#
# Runs `rasd elasticlive run` for the native schema and for Elastic Common Schema, each three times: as it is,
# and with the two controls that prove the harness sees a wrong filter (--control always, --control never).
# Writes <schema>.json, <schema>-always.json, <schema>-never.json and their logs, the node's own description
# in about.json, and a file named done when the last run has ended. It only reads the node that
# start_elasticsearch.sh started on 127.0.0.1:9200; each run deletes the indexes it made.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../linux/lab_guard.sh
source "$here/../linux/lab_guard.sh"; rasd_assert_lab
out=${1:-/var/lib/rasd-lab/el}
url=${ES_URL:-http://127.0.0.1:9200}
mkdir -p "$out"; rm -f "$out/done"
cd "$here/../.."
for _ in $(seq 1 60); do curl --silent --fail --max-time 5 "$url/" > "$out/about.json" && break; sleep 5; done
for schema in native ecs; do
  python3 tools/elasticlive.py run --url "$url" --schema "$schema" --out "$out/$schema.json" > "$out/$schema.log" 2>&1
  for control in always never; do
    python3 tools/elasticlive.py run --url "$url" --schema "$schema" --control "$control" \
      --out "$out/$schema-$control.json" > "$out/$schema-$control.log" 2>&1
  done
done
date -u +%FT%TZ > "$out/done"
