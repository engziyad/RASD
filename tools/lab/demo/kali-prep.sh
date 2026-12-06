#!/bin/bash
# kali-prep.sh '<station public key>' - the attacker console of RASD's live demonstration (lab only).
#
# Run as root on lab-kali (it has no internet; the RASD checkout arrives from the station over SSH).
# Lets the recording station open an SSH session as kali, gives kali's zsh the prompt signal the
# station waits for, names the lab's domain controller and file server, and makes the operator's
# working folder with the word list the crackable decoy is tested with (lab synthetic, see
# docs/DECEPTION.md 2.1). Changes nothing on any other host.
set -euo pipefail
test -f /etc/rasd-lab-host || { echo "not a RASD lab host (/etc/rasd-lab-host missing)"; exit 1; }
KEY="${1:?the station public key}"
K=/home/kali

install -d -m 700 -o kali -g kali "$K/.ssh"
touch "$K/.ssh/authorized_keys"
grep -qF "$KEY" "$K/.ssh/authorized_keys" || echo "$KEY" >> "$K/.ssh/authorized_keys"
chown kali:kali "$K/.ssh/authorized_keys"; chmod 600 "$K/.ssh/authorized_keys"

grep -q 'lab-dc01.lab.local' /etc/hosts || echo '192.168.56.129 lab-dc01.lab.local lab-dc01' >> /etc/hosts
grep -q 'lab-fs01.lab.local' /etc/hosts || echo '192.168.56.132 lab-fs01.lab.local lab-fs01' >> /etc/hosts

cat > "$K/.rasd-demo.zsh" <<'EOF'
# tells the recording station a command is done (lab demo only)
rasd_ready() { printf '\033]2;READY:%s\007' $((++__rasd_n)) }
precmd_functions+=(rasd_ready)
EOF
grep -q rasd-demo.zsh "$K/.zshrc" || echo '[ -f ~/.rasd-demo.zsh ] && source ~/.rasd-demo.zsh' >> "$K/.zshrc"
chown kali:kali "$K/.rasd-demo.zsh"

install -d -o kali -g kali "$K/op"
list=$(find /home/kali /root /opt -name 'nouns*.txt' -size -64k 2>/dev/null | head -1 || true)
if [ -n "$list" ] && [ ! -f "$K/op/nouns.txt" ]; then cp "$list" "$K/op/nouns.txt"; chown kali:kali "$K/op/nouns.txt"; fi
echo "kali ready: $(wc -l < "$K/op/nouns.txt" 2>/dev/null || echo 0) words in ~/op/nouns.txt (from ${list:-nowhere})"
echo "tools: $(command -v impacket-GetUserSPNs impacket-smbclient hashcat | tr '\n' ' ')"
date -u +"clock %H:%M:%SZ"
