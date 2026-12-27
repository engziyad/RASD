E=/var/lib/rasd-export; mkdir -p $E/in $E/kali $E/packs; chown analyst $E/kali
sudo -u analyst rsync -a --exclude .ssh --exclude .loot --exclude '.sliver*' --exclude .cache --exclude .mozilla --exclude '.[a-z]*' kali@192.168.56.128:/home/kali/ $E/kali/ ; echo "rsync $?"
P=""; for c in rasd-splunk rasd-splunk-pilot; do b=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/opt/splunk/var"}}{{.Source}}{{end}}{{end}}' $c); for i in $b/lib/splunk/*; do n=$(basename $i); case $n in _*|audit|fishbucket|persistentstorage|kvstore|authDb|hashDb|summarydb|historydb|defaultdb|blockSignature|*.dat|modinputs|appserver) ;; ndr) N="$N,$i::$c/$n";; *) P="$P,$i::$c/$n";; esac; done; done
D=/var/lib/rasd-demo
python3 $E/pack.py 01-final-films=$D/corvane/out::corvane 02-film-recordings=$D::rasd-demo 03-pilot-and-lab-evidence=/var/lib/rasd-lab::rasd-lab \
 "04-cases=/home/analyst/case::case,/home/analyst/case3::case3,/home/analyst/Desktop::Desktop,/home/analyst/Downloads::Downloads,/root/lab::root-lab,/root/runs::root-runs,/root/v::root-v,/root/pilot-final-report.txt::pilot-final-report.txt,/root/splunk-lab-apps::splunk-lab-apps,/root/rasd-pilot-cron-off::rasd-pilot-cron-off" \
 05-kali-recordings=$E/kali::kali "08-splunk-indexes=${P#,}" "09-splunk-network-index=${N#,}"
echo ALLDONE; df -h / | tail -1
