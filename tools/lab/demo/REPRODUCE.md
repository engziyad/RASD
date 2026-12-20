# RASD live demonstration — reproduction instructions

These are the steps of the film of 6 December 2026. The film of 19 December 2026 (one ransomware run) is
produced by `produce-film.sh 2026-12-19` from `films/2026-12-19.json`; its scenario, its quality gate
and its delivery are in `SCENARIO-2026-12-19.md`.

Everything in the film is real execution in an isolated, single-tenant Azure lab on the author's own
subscription. These are the exact steps to reproduce it. No step needs anything outside the lab and a
Cloud Shell.

## 0. The lab (already built: resource group `rasd-lab`)

| VM | Role | Private IP |
|---|---|---|
| lab-ndr | router for 192.168.56.0/24 (**boot first**) | 192.168.57.4 |
| lab-dc01 | Windows domain controller (lab.local) | 192.168.56.129 |
| lab-fs01 | Windows member server | 192.168.56.132 |
| lab-web01 | Linux app host + OpenCanary decoy | 192.168.56.130/.131 |
| lab-kali | attacker console (Sysmon-for-Linux + forwarder) | 192.168.56.128 |
| lab-splunk | Splunk + RASD + recording station | 192.168.57.5 |

Boot order matters (the subnet routes through lab-ndr):

```bash
az vm start -g rasd-lab -n lab-ndr
for v in lab-splunk lab-dc01 lab-fs01 lab-web01 lab-kali; do az vm start -g rasd-lab -n $v --no-wait; done
```

## 1. Prepare the recording station (lab-splunk) and the attacker (lab-kali)

```bash
# on the station, as root:
sudo bash /opt/rasd/tools/lab/demo/station-setup.sh      # Xvfb, xterm, tmux, ffmpeg, Chrome, fonts, the analyst account; prints the analyst SSH key
# authorise that key on Kali and give Kali its prompt signal:
sudo bash /opt/rasd/tools/lab/demo/kali-prep.sh '<the printed analyst public key>'
```

## 2. Commit the intrusion (one connected chain)

Linux half, filmed live on the attacker console (RASD's own emulation library, lab-guarded, inert):

```bash
# on lab-kali, in the RASD checkout:
python3 red/run_red.py --lab-confirmed --target http://192.168.56.131 --platform linux --out-dir ~/op/run
```

Windows/AD half, on the headless hosts through RASD's committed runner (genuine remote execution,
captured as host + timestamps + events + results JSON — no Windows UI is filmed):

```bash
az vm run-command invoke -g rasd-lab -n lab-fs01 --command-id RunPowerShellScript --scripts \
  'cd C:\RASD; .\red\Invoke-RasdEmulation.ps1 -Technique All -LabConfirmed -IncludeCredentialAccess -IncludeSecurityLogClear -OutDir C:\rasd-demo\win1'
az vm run-command invoke -g rasd-lab -n lab-fs01 --command-id RunPowerShellScript --scripts \
  'cd C:\RASD; .\red\Invoke-RasdEmulation.ps1 -Test kerberoasting -LabConfirmed -Spn HTTP/intranet01.lab.local -OutDir C:\rasd-demo\win2'
```

## 3. Let Splunk's scheduled alerts fire (~15–20 min), then take the incident window

```bash
# on the station, as the analyst (SPLUNK_URL / SPLUNK_PASSWORD come from siem-profile.sh):
python3 /opt/rasd/tools/lab/demo/export-window.py --since -90m --out ~/case/incident.jsonl
```

## 4. Validate every capability, with evidence

```bash
python3 /opt/rasd/tools/lab/demo/matrix.py --incident ~/case/incident.jsonl --out ~/case/matrix
# writes matrix.json, matrix.md and evidence/<capability>.log (each hashed)
```

## 5. Record the scenes (real screen capture of real execution)

```bash
python3 /opt/rasd/tools/lab/demo/stage.py up
bash /opt/rasd/tools/lab/demo/shoot.sh '<blob base>' '<sas>' \
     signature s1-intrusion s2-triage s3-assurance s4-blindspots s5-decision
python3 /opt/rasd/tools/lab/demo/stage.py down
```

Each scene leaves `<name>.mp4`, `<name>.timeline.json` (UTC + video time of every command) and
`<name>.transcript.txt` (the terminal's full output).

## 6. Assemble the film

```bash
python3 /opt/rasd/tools/lab/demo/edit.py --script filmscript.json --rec rec/ --out RASD-demonstration.mp4
```

## 7. Shut the lab down

```bash
for v in lab-kali lab-web01 lab-fs01 lab-dc01 lab-splunk lab-ndr; do az vm deallocate -g rasd-lab -n $v --no-wait; done
```

The incident timeline, the capability matrix and the timestamp index (below) tie every frame of the
film to a real event, a real alert and a hashed piece of evidence.
