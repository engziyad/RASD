#!/bin/bash
# lab-shell.sh - a prompt on a lab VM through the Azure VM agent, for a lab with no SSH path.
#
#   source tools/lab/lab-shell.sh
#   lab kali     each line runs on lab-kali under bash and prints what it printed there
#   lab fs01     each line runs on lab-fs01 under PowerShell, from C:\RASD
#   lab dc01     the same on lab-dc01
#   lab siem     each line runs on lab-splunk from /opt/rasd, with tools/lab/siem-profile.sh loaded
#   exit         back to this shell
#
# Every line is one `az vm run-command invoke`: it takes the VM agent half a minute, the VM runs one
# line at a time, and nothing carries from one line to the next but the files it wrote. The line is sent
# as a file, so its quoting reaches the host untouched. Output is the last 4 KB the agent returns.
# LAB_RG names the resource group (default rasd-lab). Lab use only.

LAB_RG=${LAB_RG:-rasd-lab}

_lab_trim() { sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'; }

_lab_linux() {  # vm, preamble, line
    local f; f=$(mktemp)
    printf "bash 2>&1 <<'RASD_LAB_EOF'\n%s\n%s\nRASD_LAB_EOF\n" "$2" "$3" > "$f"
    az vm run-command invoke -g "$LAB_RG" -n "$1" --command-id RunShellScript --scripts @"$f" \
        --query "value[0].message" -o tsv 2>/dev/null \
        | awk '/^\[stdout\]$/{o=1;next} /^\[stderr\]$/{o=0} o' | _lab_trim
    rm -f "$f"
}

_lab_windows() {  # vm, preamble, line
    local f; f=$(mktemp)
    printf '%s\n%s\n' "$2" "$3" > "$f"
    az vm run-command invoke -g "$LAB_RG" -n "$1" --command-id RunPowerShellScript --scripts @"$f" \
        --query "value[].message" -o tsv 2>/dev/null | _lab_trim
    rm -f "$f"
}

lab() {
    local vm kind prompt pre line tag=$'\001\e[38;5;108m\002' off=$'\001\e[0m\002'
    case "$1" in
        kali) vm=lab-kali; kind=linux; prompt="${tag}attacker@kali${off}:~/op\$ "
              pre='mkdir -p /root/op && cd /root/op' ;;
        fs01) vm=lab-fs01; kind=windows; prompt="${tag}FS01${off} PS C:\\RASD> "
              pre='Set-Location C:\RASD' ;;
        dc01) vm=lab-dc01; kind=windows; prompt="${tag}DC01${off} PS C:\\RASD> "
              pre='Set-Location C:\RASD' ;;
        siem) vm=lab-splunk; kind=linux; prompt="${tag}analyst@siem${off}:/opt/rasd\$ "
              pre='cd /opt/rasd && . tools/lab/siem-profile.sh' ;;
        *) echo "lab: kali | fs01 | dc01 | siem"; return 2 ;;
    esac
    while IFS= read -e -r -p "$prompt" line; do
        case "$line" in
            exit) break ;;
            "") continue ;;
            clear) clear; continue ;;
        esac
        history -s "$line"
        if [ "$kind" = windows ]; then _lab_windows "$vm" "$pre" "$line"; else _lab_linux "$vm" "$pre" "$line"; fi
    done
}
