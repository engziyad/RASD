E=/var/lib/rasd-export; mkdir -p $E/kali-hidden $E/in2
sudo -u analyst ssh -o BatchMode=yes kali@192.168.56.128 'cd ~ && tar cf - $(ls -dA .[a-zA-Z]*) $(ls -d sliver* 2>/dev/null)' | tar xf - -C $E/kali-hidden; du -sh $E/kali-hidden
python3 - <<'P'
import glob, re, zipfile
bad = {p: n for p in glob.glob("/var/lib/rasd-export/packs/*.zip") for n in [sum(bool(re.search(r'[:*?"<>|]', x)) for x in zipfile.ZipFile(p).namelist())] if n}
print("names windows refuses:", bad)
P
V=""; X=""; for c in rasd-splunk rasd-splunk-pilot rasd-es; do while read -r d b; do [ -n "$b" ] || continue
 if [ "$d" = /opt/splunk/var ]; then for i in $b/* $b/lib/splunk/*; do n=$(basename $i); case $n in lib|sysmon|wineventlog|linux|web|deception|rasd_alerts|ndr) ;; *) X="$X,$i::$c/var/$n";; esac; done; else V="$V,$b::$c/$(basename $d)"; fi
done < <(docker inspect -f '{{range .Mounts}}{{.Destination}} {{.Source}}{{println}}{{end}}' $c); done
D=/var/lib/rasd-demo
MODE=rest python3 $E/pack.py 11-tools-and-lab-keys=$D::rasd-demo,/var/lib/rasd-lab::rasd-lab,$E/kali::kali
MODE=all python3 $E/pack.py 12-station-complete=/home::home,/root::root,/opt/lab::opt-lab,/opt/rasd::opt-rasd,/opt/rasd-pilot::opt-rasd-pilot,/srv::srv,/etc::etc,/var/log::var-log \
 13-kali-hidden=$E/kali-hidden::kali-hidden "15-splunk-and-elastic-config=${V#,}" "16-splunk-internal=${X#,}"
echo ALLDONE2; df -h / | tail -1
