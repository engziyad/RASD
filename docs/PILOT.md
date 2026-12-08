# The lab pilot

**This is a lab pilot, not production.** Every machine in it exists for testing, the users are accounts made for the pilot, and the activity is generated. Nothing on this page is a production reading, and nothing here lifts a detection to "watched where it runs" in the [status record](../status/README.md).

## Why it exists

A lab run shows the Delivered link held once: the record reached the SIEM in time for the alert, on the day of the run ([the model](MODEL.md)). It says nothing about whether the link keeps holding. The pilot leaves the lab running for a week under ordinary activity and reads it every hour, so that each detection has a record of hours fed and hours not.

## What runs

| Machine | Role in the pilot |
|---|---|
| the lab router | started first: the lab subnet routes through it |
| the domain controller | the pilot users' logons, tickets and directory reads |
| the file server | the pilot users' sessions: files opened, everyday programs, pages fetched |
| the web server | the pages they fetch; the decoy service and the beacon server |
| the SIEM host | Splunk, the deployed searches, and the hourly reading |

The attacker machine is not part of the pilot, so the two Linux detections it feeds are expected to read as not fed. That is a statement about the pilot's size, not about those detections.

**Activity.** [`Install-RasdPilotActivity.ps1`](../tools/lab/pilot/Install-RasdPilotActivity.ps1) creates three domain users with no rights and registers one scheduled task for each on the file server. Every seven to eleven minutes a task logs its user on, reads one to three ordinary documents, runs `whoami`, `ipconfig`, `tasklist` and `findstr`, lists the logon share on the domain controller and fetches one to three pages from the lab web server. It touches nothing outside its own folder and none of the decoys. It is a small, regular noise, far short of an estate's, and the page says so wherever a number from the pilot is quoted.

**Reading.** [`rasd-pilot-hourly.sh`](../tools/lab/pilot/rasd-pilot-hourly.sh) runs from cron at seven minutes past each hour on the SIEM host. `rasd pilot export` takes the last closed hour of every index the library reads; `rasd pilot read` keeps the hour and appends one reading. During the first 24 hours the reading is what `rasd doctor` says of the hour, and at the end of them the baseline is saved from those hours. From then on each reading is `rasd health` against that baseline.

## Standing, in the pilot

A detection reaches **standing in the pilot** when all four hold:

1. hourly health readings cover seven days after the baseline day;
2. at least 95% of those hours were read;
3. it was healthy in at least 95% of the hours read;
4. it was healthy in every one of the last 24.

Until then it is "watched, day N of 7". `rasd pilot report` prints the count for each detection. The word standing is always written with "in the pilot" beside it: the [glossary](GLOSSARY.md) keeps plain standing for a detection watched where it runs.

## Cost and the end date

The pilot's machines are stopped by the SIEM host itself: [`rasd-pilot-stop.sh`](../tools/lab/pilot/rasd-pilot-stop.sh) runs hourly, and on the end date it deallocates every pilot machine through the host's managed identity, itself last. The nightly auto-shutdown is off for the pilot's duration.

[`pilot.sh`](../tools/lab/pilot/pilot.sh) is the whole procedure from a cloud shell: `up`, `activity`, `hourly`, `first`, `stop-on DATE`, `status`, `down`.
