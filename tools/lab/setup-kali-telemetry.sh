#!/bin/sh
# Lab Kali host: Sysmon for Linux and a Universal Forwarder that sends it, and the system journal, to the lab
# Splunk's linux index. Before this the Linux half of RASD had no telemetry in the lab at all.
# The host has no internet: /root/pkg-urls.txt holds one "name url" line per package (short-lived read links to
# lab storage) and this script fetches only those.
set -eu
FWD_HOST=${FWD_HOST:-192.168.57.5}
D=/opt/rasd-pkg
mkdir -p "$D"
while read -r name url; do
  [ -s "$D/$name" ] || curl -fsSL -o "$D/$name" "$url"
done < /root/pkg-urls.txt
dpkg -i "$D"/sysinternalsebpf_*.deb "$D"/sysmonforlinux_*.deb
if systemctl is-active --quiet sysmon; then sysmon -c "$D/sysmon-rasd-linux.xml"; else sysmon -accepteula -i "$D/sysmon-rasd-linux.xml"; fi
if [ ! -x /opt/splunkforwarder/bin/splunk ]; then tar xzf "$D"/splunkforwarder-*.tgz -C /opt; fi
L=/opt/splunkforwarder/etc/system/local
mkdir -p "$L"
cat > "$L/inputs.conf" <<'EOF'
[journald://sysmon]
index = linux
sourcetype = sysmon:linux
journalctl-filter = SYSLOG_IDENTIFIER=sysmon

[journald://rasd-system]
index = linux
sourcetype = syslog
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
echo "sysmon: $(systemctl is-active sysmon)  forwarder: $($SPLUNK status | head -1)"
$SPLUNK list forward-server -auth admin:none 2>/dev/null | head -3 || true
