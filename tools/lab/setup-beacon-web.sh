#!/bin/sh
# Lab web host (lab-web01): run the beacon web server (tools/lab/beacon_web.py) as a service and forward its access
# log to the lab Splunk, index web, sourcetype access_combined: the webserver log source RASD maps and the
# document beacon detection reads. Assumes the forwarder of setup-decoy-forwarder.sh is installed.
#   BIND=192.168.56.130 sh setup-beacon-web.sh /path/to/beacon_web.py
# DECOYS names the decoy web paths of deceive/decoys.yml, separated by spaces: the server lists each in /robots.txt
# and answers 401 for it. Left empty, the server publishes no decoy path.
#   DECOYS="/api/v1/backup" sh setup-beacon-web.sh /path/to/beacon_web.py
set -eu
SRC=${1:?usage: setup-beacon-web.sh /path/to/beacon_web.py}
BIND=${BIND:-192.168.56.130}
PORT=${PORT:-80}
LOG=${LOG:-/var/log/rasd-web/access.log}
LURES=
for path in ${DECOYS:-}; do
  case $path in
    /*) LURES="$LURES --decoy $path" ;;
    *) echo "DECOYS: $path does not start with /" >&2; exit 2 ;;
  esac
done
install -d /opt/rasd-beacon "$(dirname "$LOG")"
install -m 0755 "$SRC" /opt/rasd-beacon/beacon_web.py
touch "$LOG"
cat > /etc/systemd/system/rasd-beacon.service <<EOF
[Unit]
Description=RASD lab beacon web server
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/rasd-beacon/beacon_web.py --bind $BIND --port $PORT --log $LOG$LURES
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now rasd-beacon.service >/dev/null 2>&1
systemctl restart rasd-beacon.service
L=/opt/splunkforwarder/etc/system/local
if ! grep -q "monitor://$LOG" "$L/inputs.conf" 2>/dev/null; then
  printf '\n[monitor://%s]\nindex = web\nsourcetype = access_combined\n' "$LOG" >> "$L/inputs.conf"
fi
/opt/splunkforwarder/bin/splunk restart >/dev/null
sleep 2
echo "beacon: $(systemctl is-active rasd-beacon.service) on $BIND:$PORT"
echo "self-check: $(curl -s -o /dev/null -w '%{http_code}' "http://$BIND:$PORT/")"
for path in ${DECOYS:-}; do
  echo "decoy path $path: $(curl -s -o /dev/null -w '%{http_code}' "http://$BIND:$PORT$path") (401 expected)"
done
echo "forwarder: $(/opt/splunkforwarder/bin/splunk status | head -1)"
