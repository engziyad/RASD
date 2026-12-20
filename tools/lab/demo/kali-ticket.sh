#!/bin/bash
# kali-ticket.sh '<c.harris password>' - put c.harris's Kerberos ticket in kali's ticket cache (lab only).
#
# The scenario's intruder reuses the ticket a domain user left on the Linux host (T1550.003): this
# requests that ticket once, before the recording, so the password never appears on screen or in a
# shell history. The cache is /tmp/krb5cc_<kali's uid>, the place a Linux host keeps a user's ticket.
set -euo pipefail
test -f /etc/rasd-lab-host || { echo "not a RASD lab host"; exit 1; }
SECRET="${1:?the password}"
uid=$(id -u kali)
cd /tmp
rm -f c.harris.ccache
impacket-getTGT "lab.local/c.harris:${SECRET}" -dc-ip 192.168.56.129 >/dev/null
mv c.harris.ccache "/tmp/krb5cc_${uid}"
chown kali:kali "/tmp/krb5cc_${uid}"; chmod 600 "/tmp/krb5cc_${uid}"
echo "ticket cache /tmp/krb5cc_${uid}: $(stat -c %s "/tmp/krb5cc_${uid}") bytes"
