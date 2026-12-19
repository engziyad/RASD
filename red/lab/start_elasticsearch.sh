#!/usr/bin/env bash
# start_elasticsearch.sh - a single-node Elasticsearch beside a Linux lab host, for the live differential.
#
#   red/lab/start_elasticsearch.sh [image]        default: docker.elastic.co/elasticsearch/elasticsearch:8.17.0
#   python3 tools/elasticlive.py run --out elasticlive.json
#   python3 tools/elasticlive.py run --schema ecs --out elasticlive-ecs.json
#
# Elasticsearch runs under the Elastic License 2.0 (https://www.elastic.co/licensing/elastic-license); the
# basic tier that starts by default includes ES|QL. Nobody can accept a licence for you: the script starts
# nothing until ELASTIC_TERMS=accept says the person running it has read it.
#
# What it does, on a host its owner marked as a RASD lab:
#   - starts one node with security off, published on 127.0.0.1:9200 only, so nothing off the host reaches it
#   - caps the heap at 1 GB, enough for the corpus (each detection's events live in a throwaway index)
#   - waits for the cluster to answer and prints its version and build as the last line
# It holds no telemetry of yours: `rasd elasticlive` indexes RASD's own samples and deletes each index.
# Remove it with: docker rm --force rasd-elasticsearch
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../linux/lab_guard.sh
source "$here/../linux/lab_guard.sh"; rasd_assert_lab

image=${1:-docker.elastic.co/elasticsearch/elasticsearch:8.17.0}
name=rasd-elasticsearch

if [[ "${ELASTIC_TERMS:-}" != "accept" ]]; then
  echo "Refusing to start Elasticsearch: it runs under the Elastic License 2.0." >&2
  echo "Read https://www.elastic.co/licensing/elastic-license and, if you accept it, set ELASTIC_TERMS=accept." >&2
  exit 2
fi
if docker inspect "$name" >/dev/null 2>&1; then
  echo "A container named $name already exists. Remove it first: docker rm --force $name" >&2
  exit 2
fi

docker pull --quiet "$image" >&2
echo "image: $(docker image inspect --format '{{join .RepoDigests ", "}}' "$image")" >&2
docker run --detach --name "$name" --hostname "$name" \
  --publish 127.0.0.1:9200:9200 \
  --env discovery.type=single-node \
  --env xpack.security.enabled=false \
  --env ES_JAVA_OPTS="-Xms1g -Xmx1g" \
  "$image" >/dev/null

about=""
for _ in $(seq 1 60); do
  if about=$(curl --silent --fail --max-time 5 http://127.0.0.1:9200/ 2>/dev/null); then break; fi
  if [[ "$(docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null || echo false)" != true ]]; then break; fi
  sleep 5
done
if [[ -z "$about" ]]; then
  echo "Elasticsearch did not come up. The end of its log:" >&2
  docker logs --tail 60 "$name" >&2 || true
  exit 1
fi
python3 -c 'import json,sys; v=json.load(sys.stdin)["version"]; print("elasticsearch", v["number"], "build", v["build_hash"][:12], "at http://127.0.0.1:9200")' <<<"$about"
