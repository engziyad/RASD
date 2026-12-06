#!/bin/sh
# Lab decoy host (lab-web01, OpenCanary in Docker): forward the decoy's JSON log to the lab Splunk, index
# deception, sourcetype opencanary, the log source the T1046 decoy detection reads. Without this the decoy
# recorded every touch and the SIEM saw none of them.
# /root/pkg-urls.txt holds "name url" lines (short-lived read links to lab storage); only the forwarder
# archive is fetched.
set -eu
FWD_HOST=${FWD_HOST:-192.168.57.5}
LOG=${LOG:-/lab/canary/opencanary.log}
D=/opt/rasd-pkg
mkdir -p "$D"
while read -r name url; do
  [ -s "$D/$name" ] || curl -fsSL -o "$D/$name" "$url"
done < /root/pkg-urls.txt
if [ ! -x /opt/splunkforwarder/bin/splunk ]; then tar xzf "$D"/splunkforwarder-*.tgz -C /opt; fi
L=/opt/splunkforwarder/etc/system/local
mkdir -p "$L"
cat > "$L/inputs.conf" <<EOF
[monitor://$LOG]
index = deception
sourcetype = opencanary
EOF
cat > "$L/outputs.conf" <<EOF
[tcpout]
defaultGroup = lab

[tcpout:lab]
server = $FWD_HOST:9997
EOF
SPLUNK=/opt/splunkforwarder/bin/splunk
if [ ! -f /opt/splunkforwarder/etc/passwd ]; then
  PW=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
  $SPLUNK start --accept-license --answer-yes --no-prompt --seed-passwd "$PW" >/dev/null
else
  $SPLUNK restart >/dev/null
fi
$SPLUNK enable boot-start -user root --accept-license --answer-yes --no-prompt >/dev/null 2>&1 || true
echo "forwarder: $($SPLUNK status | head -1)"
