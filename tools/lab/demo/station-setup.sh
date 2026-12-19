#!/bin/bash
# station-setup.sh - make the lab's Splunk host the recording station of RASD's live demonstration.
#
#   sudo bash tools/lab/demo/station-setup.sh
#
# Installs an X display without a screen (Xvfb), a terminal (xterm), tmux, ffmpeg, xdotool, the
# JetBrains Mono and Inter fonts and Google Chrome (for RASD's HTML reports), creates the analyst's
# account and shell profile (RASD and the Splunk helpers of siem-profile.sh, a prompt that tells the
# station when a command is done) and the analyst's SSH key for the attacker console on lab-kali.
# Prints the public key last: kali-prep.sh takes it. Lab use only.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
test -f /etc/rasd-lab-host || test -d /opt/rasd || { echo "not a RASD lab host"; exit 1; }

apt-get update -qq
for p in xvfb xterm tmux ffmpeg xdotool x11-utils x11-xserver-utils fonts-jetbrains-mono fonts-inter python3-pil jq; do
    apt-get install -y -qq "$p" >/dev/null 2>&1 || echo "package $p not installed"
done
if ! command -v google-chrome >/dev/null; then
    curl -fsSL -o /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
    apt-get install -y -qq /tmp/chrome.deb >/dev/null && rm -f /tmp/chrome.deb
fi

id analyst >/dev/null 2>&1 || useradd -m -s /bin/bash -c "SOC analyst (lab)" analyst
usermod -aG docker analyst
install -d -o analyst -g analyst -m 755 /var/lib/rasd-demo /var/lib/rasd-demo/rec /home/analyst/case

cat > /home/analyst/.demo-bashrc <<'EOF'
# the analyst's shell on the recording station
[ -f /etc/bash.bashrc ] && . /etc/bash.bashrc
. /opt/rasd/tools/lab/siem-profile.sh >/dev/null 2>&1          # rasd, spl, SPLUNK_URL, SPLUNK_PASSWORD
export PYTHONDONTWRITEBYTECODE=1 LESS=-R
alias ls='ls --color=auto' grep='grep --color=auto'
PS1='\[\e[38;5;245m\]\u@\h\[\e[0m\]:\[\e[38;5;75m\]\w\[\e[0m\]\$ '
PROMPT_COMMAND='printf "\033]2;READY:%s\007" "$((++__n))"'      # tells stage.py the command is done
HISTFILE=~/.demo_history
EOF
chown analyst:analyst /home/analyst/.demo-bashrc

sudo -u analyst bash -c 'test -f ~/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519 -C analyst@lab-splunk'
git config --global --add safe.directory /opt/rasd || true
echo "station ready: $(xterm -version 2>/dev/null | head -1) · $(tmux -V) · $(ffmpeg -version | head -1 | cut -d' ' -f1-3) · $(google-chrome --version 2>/dev/null)"
fc-list | grep -qi "JetBrains Mono" && echo "font: JetBrains Mono" || echo "font: JetBrains Mono missing"
cat /home/analyst/.ssh/id_ed25519.pub
