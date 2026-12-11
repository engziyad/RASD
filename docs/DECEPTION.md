# RASD-Deceive: Deception as First-Class Detection

## Why decoys belong in a detection framework

Every rule in `detect/` answers one question: can this attacker behaviour be told apart from everyone else's? The answer costs tests, mutation proofs, fuzzing, exact automata, behaviour specs and tuning, because the behaviour is shared - administrators run PowerShell, services request Kerberos tickets, people open spreadsheets. A decoy changes the question. It is an account, a file, a service principal name or a host that nobody legitimate has any reason to touch, so the behaviour that matters is not *suspicious*, it is *any*. The first touch is the alert.

That makes a decoy the cheapest high-confidence detection a SOC can own, and the easiest one to get wrong: decoys drift (a helpful administrator cleans up the "unused" account), lose their audit entries, fall out of step with the rule that reads them, or are so obviously planted that nobody touches them. Deception products hide those failure modes behind a console. RASD puts them under the same proofs as every other rule.

RASD-Deceive therefore adds nothing new to the pipeline. It adds one new *source*, the inventory [`deceive/decoys.yml`](../deceive/decoys.yml), and one tool, `rasd deceive`, that proves the inventory and everything built on it agree. The deception rules are ordinary Sigma rules in `detect/detections/`: they pass `rasd lint`, `test`, `mutate`, `fuzz`, `prove`, `parity` and `certify`, carry contracts, tuning guides and behaviour specs, generate KQL and SPL, triage, response and closure cards, are touched by red tests whose expected events are their own true positives, and have DFIR playbooks and purple scenarios. Their maturity is computed like everyone else's ([model](RASD_MATURITY_MODEL.md)): **SIEM-Ready** until a lab run of the red kit is committed, **Verified** or **Reference** after it. Today four are Reference, one is Verified and the two newest are SIEM-Ready.

## The decoys

| Decoy | Kind | What the attacker sees | Telemetry | Detection |
|---|---|---|---|---|
| `svc_backup_adm` | honey account | A backup service account whose description says its temporary password is in `\\LAB-FS01\IT\Passwords\service_accounts.xlsx` | Security 4624 / 4625 / 4768 / 4771 / 4776 | [T1078.002_honey_account_authentication](../detect/detections/T1078.002_honey_account_authentication/) |
| `adm_helpdesk_tier2` | honey account | A legacy helpdesk administrator with Kerberos pre-authentication disabled: AS-REP roasting tools select it | Security 4768 (`PreAuthType` 0), 4624 / 4625 / 4771 / 4776 | [T1078.002_honey_account_authentication](../detect/detections/T1078.002_honey_account_authentication/) |
| `svc_sqlreport` | honey SPN account | A reporting SQL Server's service account with a registered SPN whose host resolves to the decoy host: Kerberoasting tools request its ticket with every other SPN | Security 4769, any encryption type, any status | [T1558.003_honey_spn_ticket_request](../detect/detections/T1558.003_honey_spn_ticket_request/) |
| `svc_intranet_app` | honey SPN account and crackable decoy | An intranet portal's service account with a registered SPN. Its password is weak on purpose, so the roasted ticket cracks; its logon hours are closed, so the password opens nothing | Security 4769 for the request; 4776 `0xC000006F` and 4625 sub status `0xC000006F` for the right password | [T1558.003_honey_spn_ticket_request](../detect/detections/T1558.003_honey_spn_ticket_request/) · [T1110.002_crackable_decoy_correct_password](../detect/detections/T1110.002_crackable_decoy_correct_password/) |
| `\IT\Passwords\service_accounts.xlsx`, `\IT\Tools\credentials_backup.kdbx`, `\Public\Onboarding\vpn_and_wifi_codes.txt` | honey files | A spreadsheet of service accounts and passwords, a password-manager database, an onboarding note with VPN and Wi-Fi codes, each with an audit entry | Security 4663 (ReadData, WriteData, AppendData, Delete) on the file server | [T1552.001_honey_file_access](../detect/detections/T1552.001_honey_file_access/) |
| `lab-canary-01` | decoy host | A NAS and SQL Server host (OpenCanary): NAS login page, SSH, FTP, Telnet, a Backups share, SQL Server, RDP, VNC, on an address nothing uses | OpenCanary JSON records (`logtype`, `node_id`, `src_host`) | [T1046_decoy_service_interaction](../detect/detections/T1046_decoy_service_interaction/) |
| `\IT\Passwords\firewall_admin_access.htm` | document beacon | The firewall team's access notes beside the service-accounts spreadsheet; its letterhead image is a path on the beacon server that only this document names | The beacon server's access log (`cs-uri-stem`, `c-ip`), the `webserver` log source | [T1039_decoy_document_beacon](../detect/detections/T1039_decoy_document_beacon/) |
| `/api/v1/backup` | decoy web path | A backup endpoint the site's `/robots.txt` asks crawlers to stay out of and nothing links to; it answers 401, so there is nothing to take and every request for it is someone reading that file or guessing names | The web server's access log (`cs-uri-stem`, `c-ip`), the `webserver` log source | [T1595.003_decoy_web_path_request](../detect/detections/T1595.003_decoy_web_path_request/) |

Each class maps to a MITRE D3FEND decoy technique (D3FEND 1.6, under Decoy Object D3-DO): the accounts and the SPN account are Decoy User Credentials (D3-DUC), the files and the document are Decoy Files (D3-DF), the host and the web path are Decoy Network Resources (D3-DNR). The catalogue in [`deceive/README.md`](../deceive/README.md) is generated from the inventory and carries both mappings.

### The chain of lures

The decoys point at each other. The description of `svc_backup_adm` names the spreadsheet; the spreadsheet lists the honey accounts, the honey SPN account and the decoy host's portal; the onboarding note names the helpdesk decoy and the portal; the SPN's host name resolves to the decoy host, whose SQL Server decoy answers on 1433. An intruder who reads one lure and acts on it produces a second alert within minutes, from a different log source, on a different rule - the DFIR playbooks ([honey_account_use](../dfir/playbooks/honey_account_use.md), [honey_file_access](../dfir/playbooks/honey_file_access.md), [decoy_service_interaction](../dfir/playbooks/decoy_service_interaction.md)) follow that chain, and the inventory records it (`credentials_for`), so `rasd deceive --check` fails when a lure points at a decoy that does not exist.

### Decoys never grant anything

The passwords written in the lures are plausible and wrong. Every decoy account's real password is written nowhere, and no decoy belongs to any group. All but one of those passwords are 40 random characters; the exception is the crackable decoy below, whose password is weak and whose logon hours are closed. A credential taken from a lure fails every time it is tried, and every attempt is logged on the domain controller as the alert. A decoy account that *succeeds* in logging on (a 4624) therefore means its real password leaked some other way, and the playbooks treat it as the most serious case. The honey SPN account allows RC4 only, so tools that skip AES-enabled accounts to avoid the RC4 signature still select it; its 40-character password makes the ticket worthless to crack. The password-manager decoy carries the KDBX signature and random content: it cannot be opened, which does not matter, because taking it is a read.

### The crackable decoy: a password that reports its own use

Password cracking ([T1110.002](https://attack.mitre.org/techniques/T1110/002/)) is done on the attacker's own hardware, outside the network. It writes no event, and a honey SPN account with a 40-character password only ever shows the request for its ticket. Whether the tickets taken in the same run were cracked, and how fast, stays unknown until a real service account is used from the wrong place.

`svc_intranet_app` answers that question with three properties that only work together:

| Property | What it does |
|---|---|
| A service principal name, RC4 only | The ticket is requested with every other one, and that request fires the honey SPN rule |
| A password that is weak on purpose and written nowhere | The offline work succeeds. Outside the directory database, the cracked ticket is the only source of the password |
| No permitted logon hours | No logon of any type is granted, with any password. The lock is set before the account is enabled |

A domain controller validating an NTLM logon checks the password before the logon hours. It refuses a wrong password with `0xC000006A` and the right one with `0xC000006F`, and creates no session in either case. The second code, on 4776, is therefore a statement by the domain controller that somebody holds the decoy's password. The rule [T1110.002_crackable_decoy_correct_password](../detect/detections/T1110.002_crackable_decoy_correct_password/) reads it, together with the 4625 of the host that was logged on to.

What the second code proves is exactly this: the correct password of an account nobody uses was presented. It does not prove how the password was obtained. A cracked ticket is the expected way and the 4769 before the alert supports it; a read of the directory database, or a password handed over by whoever set it, writes the same event. In the lab run of 1 December the operator supplied the password and nothing was cracked: the run verifies the detection of the password's use, not a crack.

When a ticket request precedes it, two alerts bracket the offline work. The 4769 names the account and address that took the ticket. The 4776 names the workstation the password came back from. The time between them is the longest the cracking can have taken, measured on the organisation's own domain against a password of known strength. Every real service account requested in the same run, with a password no stronger than the decoy's, should be treated as cracked by the time the second alert fires.

The limits are part of the design and are proven with it:

- Over **Kerberos** the domain controller refuses the account by its logon hours (`0x12`) before it reads a password. A right and a wrong password write the same 4768, so the rule does not call it a crack; the honey account rule alerts on the request. The behaviour spec lists this as a known gap, with the event.
- The alert says the secret is known. A password read from the directory database (a replica dump, DCSync) passes the same check; the missing 4769 before the alert tells the two apart.
- The lock is one attribute. If someone reopens the logon hours, a weak password guards a live account. `Deploy-RasdDecoys.ps1` creates the account disabled, closes the hours, reads them back and only then enables it; `Test-RasdDecoys.ps1` reports the lock, and `rasd deceive --check` refuses an inventory entry that does not declare it.
- Online guessing cannot stay quiet. Every wrong guess at the decoy is a honey account alert, and where a lockout policy is set the default password (a dictionary word and four digits, about 600,000 candidates) is outside what it lets a guesser cover.
- A domain that refuses NTLM was not tested. Where NTLM is denied for domain accounts, the validation the rule reads may never take place, and only a simple bind would still reach the password check. The decoy then still raises the ticket request alert and can no longer show that the password is known.

The status codes were read from the Security log of the lab domain controller before the rule was written ([what was observed](../detect/detections/T1110.002_crackable_decoy_correct_password/README.md#observed-in-the-lab)). The published practice for honey SPN accounts is the opposite choice, a password too strong to crack, which detects the request and nothing after it. The closest published idea is honeywords (Juels and Rivest, *Honeywords: Making Password-Cracking Detectable*, ACM CCS 2013), which plants decoy passwords beside the real one in a password database so that the use of a cracked decoy is noticed; it needs a change to the authentication system. This decoy needs an account, an attribute and a status code the domain controller already writes.

## What `rasd deceive --check` proves, on every build

| Claim | Check |
|---|---|
| Every decoy is read by a rule that exists | `detection` names a folder in `detect/detections/` |
| The rule names the decoy exactly | the account name and its UPN form, the SPN account name and its realm form, the file path, the `node_id` are values of the rule's selections (case-insensitive) |
| A test holds the decoy in place | the identity appears in one of the rule's true positives - so `rasd prove` fails if the value is deleted from the rule, and `rasd test` fails if the event stops matching |
| The red test touches the decoy and the rule catches it | `red_test` names a test in `red/` whose steps trigger the detection; `rasd red --check` proves its sample event is a true positive that matches |
| The decoy host's rule and configuration agree with the inventory | the rule's `logtype` values are exactly the event codes (from `opencanary/logger.py`) of the modules the inventory enables; `deceive/opencanary/settings.json` enables exactly those modules under the inventory's `node_id` |
| Lures point at real decoys | every `credentials_for` entry is a decoy id |
| A crackable decoy can be roasted, opens nothing and is watched on every attempt | an SPN decoy of the same account names it under `credentials_for`; its attributes declare `logon_hours: none` and required pre-authentication; the rule named in `also_detected_by` lists the account and holds a true positive for it |
| A decoy web path is published, and its rule has the shadow for its other spellings | the decoy names the site (`host`) and the file that lists it (`published_in`); the rule holds the path under `cs-uri-stem\|startswith`; a shadow of the rule holds, under `cs-uri-stem\|re`, exactly the pattern `rasd shadow path` makes from the path |
| A document beacon's token is read under its other spellings too | a shadow of the rule holds, under `cs-uri-stem\|re`, exactly the pattern `rasd shadow path` makes from the rule's token prefix |
| The classes are honest | a `built` class has decoys, a `planned` class says what telemetry it needs, whether RASD maps it, whether a red test can produce it, what is missing and what comes next; each names its D3FEND technique |
| The catalogue is current | `deceive/README.md` equals what the inventory renders (drift check, like every generated page) |

The rules themselves are proven by the rest of the pipeline. For the seven deception rules today: every rule mutant killed or accepted as equivalent with its reason (`rasd prove`), every behaviour variant proven for every possible event, proven quiet or listed as a known gap with its event (`rasd certify`, 50 variants: 19 ways of touching a decoy caught, 19 exclusions quiet, 12 known gaps: two on the crackable decoy, and five spellings each of the web path and of the beacon's token prefix, four of each read by the rule's shadow), KQL and SPL identical to the engine on every test event and variant (`rasd parity`), Engineering Score 100.

## Adopting your own decoys

The identities in the repository are examples of the *shape* a decoy should have; they are public, and an attacker who read this repository knows them. `rasd deceive --rename OLD NEW` rewrites an identity in the inventory, the rule, its tests, mutations and behaviour spec, the red test and its scripts, the deployment and health-check scripts, the playbooks, the scenarios and the docs, in one pass (case variants in the tests follow the new name; JSON-escaped forms of file paths are handled). It refuses a name that already occurs anywhere those files are read - a decoy identity must be unique, or a real account would turn into a decoy - and a name a Sigma wildcard could misread. Then `rasd build` regenerates the queries and pages, and `rasd ci` re-proves everything: the automata, the parity verdicts and the behaviour proofs are now about *your* decoys. A unit test performs a rename on a copy of the repository and checks that the rule still fires on every renamed true positive and that `--check` still passes.

Names are the easy part. A decoy is only as good as its fit: a service account whose description reads like the ones around it, a file among real files with a history, a host in the asset list with a DNS name. The deployment script gives the files plausible timestamps and the SPN a host that resolves; the rest is yours, and the planned classes below say where RASD goes next.

## Decoys you planted yourself

`--rename` changes the library to carry your names. `rasd deceive --mine` leaves the library alone and answers for decoys you already have:

```text
rasd deceive --mine account:svc_old_backup spn:svc_sql_legacy "file:\Finance\Budget\passwords.xlsx" --export logs.jsonl --out my-decoys/
```

For each kind (`account`, `spn`, `file`, `service`, `beacon`, `webpath`) it writes one rule: the library's rule for that kind with your identities in the place of the library's and nothing else changed. A web path gets a second one, the shadow that reads the same path under another spelling, made from the pattern of each of your paths and held to one request of each spelling. It proves that rule on the library's own test events with your identities written into them: every decoy of yours fires it, every event the library's rule stays quiet on leaves it quiet, and its KQL and SPL agree with the engine. The library's rules for a decoy host and for a beacon except the lab's own scanner; yours excepts nobody until you name your scanner with `--scanner`.

With `--export` it reads your own logs for two things a decoy owner cannot see from the decoy: whether the kind of record the rule reads is in the logs at all (`armed`), arrives without any record of that kind (`not shown`, which only a touch or a canary settles), or does not arrive (`dark`); and every touch the logs hold, by decoy, with who and when. A canary's own touch is counted apart. `--out` writes the rules and their queries.

It does not plant a decoy or judge how well one fits. A crackable decoy is left out, because the lock on its logon hours is part of the decoy.

The same decoys can be given to the scan: `rasd scan logs.jsonl --mine account:svc_old_backup service:canary-dmz-01 --scanner 10.20.0.9`. `deceive` then answers for them beside the library's, armed, not shown or dark for each kind and every touch by decoy, and the rule of each kind is read as a rule of yours by the other techniques chosen that read the export (`health`, `evidence`, `silence`, `blindpath`, `infer`), so each leaves with a decision. A touch made by a canary is counted apart and is what lets the rule leave with `deploy`: it was seen to fire on a record made for it. `certify` and `shadow` do not read these rules again: each is the library's rule, certified there, and a web path comes with its shadow.

For the library's own decoys the scan answers the same way: each touch in the export is given to the decoy its record names, with the first and last time and who. One rule reads every decoy of its kind, and the honey-account rule reads the crackable account too, so a rule's alerts do not say which decoy was touched; a record two rules read is one touch. The headline says how many decoys were seen to fire on a canary's touch. On the lab pilot's two days it reads 11 decoys armed, none touched, and the decoy service seen to fire on the pulse's touches (72 on the second day, 2 on the first); the pilot holds no touch of an account or a file, so the division between them is held by a test, not by a live reading.

## Deploying

In the lab, [`Deploy-RasdDecoys.ps1`](../deceive/Deploy-RasdDecoys.ps1) creates the accounts (with a lab domain admin), the files with their audit entries and the File System audit policy (elevated, on the lab file host), and the SMB shares; [`Test-RasdDecoys.ps1`](../deceive/Test-RasdDecoys.ps1) checks at any time that every decoy is still in place with its lure, its audit entry and its ports - the check deception products hide, made explicit, because a decoy that drifted stops alerting silently. The decoy host is a Linux VM running OpenCanary with [`deceive/opencanary/settings.json`](../deceive/opencanary/settings.json). Both scripts run only on machines their owner marked as a RASD lab ([lab guard](../red/lab/README.md#lab-guard)).

In production, the inventory is the specification and your change process is the tool: the same identities, the same lures, the same audit entries, created by whoever owns the directory and the file servers, then the same rules deployed from `queries/`, and `Test-RasdDecoys.ps1` on a schedule. RASD does not automate changes to a production directory.

The telemetry each decoy needs is listed in its contract and in [DATA_SOURCE_COVERAGE](DATA_SOURCE_COVERAGE.md): the Security log of domain controllers and member servers for the accounts, the Security log of the file servers with *Audit File System* and a SACL on each file, the OpenCanary log forwarded as the `opencanary/honeypot` log source ([mappings](../tools/mappings.yml)).

## What is pending

Lab evidence for the two newest rules. Five of the seven deception detections carry an `evidence.md`, written by `rasd evidence` from a run of the red kit that is kept in the repository ([lab runs](../purple/lab_runs/README.md)). The document beacon and the decoy web path do not: each was run on the lab and read by the lab's SIEM, as the sections below record, but neither of those runs was made by the kit and kept as one, so both rules stay **SIEM-Ready**. Their red tests ([decoy_document_open](../red/windows/decoy_document_open/), [decoy_web_path_probe](../red/web/decoy_web_path_probe/)) are the lab steps still to be run that way. Operational deception metrics - time from first touch to alert, decoys touched per intrusion, how far an intruder gets before the first decoy fires - come from such runs and from real incidents, and are never estimated.

## Planned decoy classes

`rasd deceive --gaps` ranks the classes in the inventory that are not built, the way [the detection backlog](../intel/outputs/detection_backlog.md) ranks techniques: first the ones whose telemetry RASD already maps and whose red test can produce today, then those that need a red test step, then those that need a new log source. Today: a honey account attribute read (Security 4662 through a SACL on the decoy accounts, the AD reconnaissance item of the [roadmap](RELEASE_ROADMAP.md), which turns the T1087.002 backlog entry into a detection), a honey credential in Windows Credential Manager (5379), a decoy SMB share (5140 / 5145), and a canary cloud access key once a cloud log source exists.

## Weekly rotation of decoy identities (2.3)

`rasd decoylab rotate --from accounts.csv [--week 2026-W50] [--ledger FILE] [--apply]`

A decoy whose name never changes is a decoy an attacker who read this repository, or an old export, already
knows. Once a week every decoy account gets a new name:

- drawn from the shape of the real directory (an account export), by family: `svc_` accounts get a service
  word, `adm_` accounts a person-shaped name, the rest the directory's own shapes (prefix, separator, digit
  suffix, length); never a name the directory, another decoy or an earlier rotation holds;
- seeded by the week and the old name: running it twice in a week gives the same plan;
- `--apply` rewrites the inventory, the detection rules, their tests and behaviour specs, the red tests and the
  deployment scripts (`rasd deceive --rename`, once per decoy) and then re-proves them (`rasd deceive --check`);
  it refuses a second rotation in the same week and writes nothing to the ledger when the proof fails;
- the ledger keeps SHA-256 of the old and new names, never the names, so it can sit next to the deployment
  and still not tell a reader which accounts are decoys. Keep it outside any public repository, with the
  rotated inventory: a public repository holding the live names defeats the decoys;
- the crackable decoy's password is new at every deployment already (`gen-password`); the plan marks it.

Run it from a weekly scheduled task on a management host, then run the deployment script. Proven in the
repository (tests: stability within a week, difference between weeks, the family kept, no spent name drawn
again) and by an `--apply` on a copy of the repository, after which `rasd deceive --check` and
`rasd decoylab --check` still pass. The shipped names are lab examples; a real deployment rotates from its
own directory export. Limit: the draw needs a directory big enough to learn from (a lab of 15 accounts
cannot give believable `adm_` names; it says so instead of inventing one).

## Breadcrumb carriers and the routes to a decoy (2.6)

A decoy nobody is led to is found only by enumeration, the route a hunter takes last. The inventory
(`deceive/decoys.yml`) now has a `carriers` section: files an attacker reads for a reason of their own that
name a decoy account and a plausible wrong password.

- `carrier_gpo_logon_script`: a logon script in SYSVOL with a `net use` line for the backup service account.
  Every authenticated user may read SYSVOL, and credentials in scripts are a documented first step (T1552.006).
- `carrier_config_backup`: a configuration backup on the IT share with the reporting connection string
  (T1552.001), leading to the reporting SPN account.
- the honey files that already led to accounts and the decoy host.

A carrier has no detection of its own: reading it is ordinary. The signal is the decoy account it names, whose
use the existing rules already alert on. `Deploy-RasdDecoys.ps1 -Carriers` creates them (the SYSVOL script on
a domain controller, the config backup under the decoy root), with an ordinary file history, and `-Remove`
takes them away.

`rasd decoylab paths` measures the routes: every route from a file or carrier to a decoy that alerts, the
longest, how many of the account, SPN and host decoys something leads to, and which are found by enumeration
alone. Today: 9 routes, longest 2, 5 of 6 decoys led to; `honey_spn_intranet` (the entry of the crackable
pair) is found by enumeration only. `rasd decoylab --check` fails a carrier that names no decoy or one that
does not exist.

### The route walked live (2.6, lab of 2026-12-05)

On the lab domain controller `Deploy-RasdDecoys.ps1 -Carriers` created the SYSVOL logon script and the config
backup. From the file server, as an ordinary reader of SYSVOL, the walk read the script, took the account and
password from its `net use` line and presented them to the domain controller: error 1326, the wrong password
the lure carries. The domain controller wrote 4771 for the decoy account at 18:43:24; the scheduled search
`T1078.002_honey_account_authentication` returned its hit at 18:50:08 and the alert reached `rasd_alerts`:
6 min 44 s from the use of the credential to the alert, inside the search's own five-minute delay and window.
Reading the script raised nothing, as designed.

The live run found a bug no test could: `USERDNSDOMAIN` is empty for a SYSTEM or service session, so the
script built a wrong SYSVOL path and skipped the carrier ("does not exist on this host"). The script now asks
the machine for its domain. Not done: the configuration backup was created on the domain controller's
`C:\Shares` (where an earlier lab run left the decoy root) and not walked.

## A lure that looks privileged and holds nothing (2.7)

Each honey account carries a lure of privilege in its description and claimed groups ("Backup service account",
"Helpdesk tier 2 - legacy admin"), so a hunter sorting accounts by what they might reach picks it, and holds
nothing: greed is caught with no risk.

`deceive/Export-RasdDecoyRights.ps1` (read-only) reads each decoy account from the directory: direct groups,
**token groups** (what a logon carries, nested groups included, read through ADSI because `tokenGroups` is a
constructed attribute `Get-ADUser` cannot return), adminCount, delegation, enabled, logon hours.
`rasd decoylab safety --from decoy-rights.csv` refuses a decoy that is in any group, carries anything beyond a
user's default token, has an admin count, is trusted for delegation, or (for the crackable decoy) lacks its
logon-hours lock, and reports a decoy of the inventory missing from the export.

Live, on the lab domain (2026-12-05): all four decoy accounts hold no direct group, their token carries only
`Users` and `Domain Users`, adminCount 0, no delegation, and the crackable decoy's logon hours are closed:
"every decoy account in the export holds no rights". The first attempt failed on the directory itself
("search operation is only supported for base searches": `tokenGroups` through `Get-ADUser`), which is why the
export now asks ADSI. What this does not prove: a right granted by an ACL on some object to the account itself
(a deny-all inventory of every ACL in the domain), only the rights a logon token carries.

## The five planned classes against the real events (2.10)

A draft that passes its own test events says it is well formed, not that Windows writes the event it reads.
`tools/draftlive.py` runs a draft's rule as a search on the live Splunk over a *touch* window and a *control*
window before it, and a class needs both: found in the first, quiet in the second.
`tools/lab/Probe-RasdDecoyClasses.ps1` (lab only; it adds and then removes a throwaway user) touches each decoy as an
ordinary domain user, since the rules ignore machine accounts and a touch by SYSTEM proves nothing.

Live, 2026-12-05 (`draft-evidence-2026-12-05.json`, sha256 `838accdb067571d0`):

| Class | Result | What the lab taught |
|---|---|---|
| share (5140/5145) | found, 8 events, control 0 | worked as drafted |
| directory object (4662) | found, 2 events, control 0 | **the draft never fired as written**: Windows writes the object as a GUID (`%{47b9cda8-...}`), not `CN=...`. The rule now names the decoy by its objectGUID, bound at deploy time |
| credential manager (5379) | found, 1 event, control 0 | **listing the vault writes 5379 with an empty TargetName**; only a read by name (as a saved RDP logon does) names the entry, so that is what the rule can catch |
| document beacon | found, 1 request, alert raised | built and proven end to end on 2026-12-06 (below): the class is now `built` |
| cloud token | built on Azure and alarmed (below) | an Azure Monitor alert fired on the token's first use; still no library rule, RASD maps no cloud audit log |

Both fixes would have shipped as silent decoys: the rule matched a field Windows does not fill. That is the reason a class
stays `planned` until this run, and why the three that passed carry a `live_evidence` line but are not yet `built`:
the share and the SACL are not created by `Deploy-RasdDecoys.ps1`, and the 4662/5379/5140 fields are not in
`tools/fields.yml`. Left for the next step: those deploy steps, then promote the classes.

## The document beacon, built and opened for real (2.10, lab of 2026-12-06)

The fourth class left `planned` only after the whole chain ran on the lab. What was built:

- **The beacon server and its log.** `tools/lab/beacon_web.py` on the lab web host (192.168.56.130:80, a
  systemd service installed by `tools/lab/setup-beacon-web.sh`) answers every path under `/assets/t/` with a
  1x1 image and writes each request in the Apache combined format; the host's forwarder sends that log to the lab
  Splunk as index `web`, sourcetype `access_combined`, the `webserver` log source RASD already mapped.
- **The decoy.** `deceive/decoys.yml` gains a `document_beacon` decoy: `\IT\Passwords\firewall_admin_access.htm`,
  the firewall team's access notes beside the service-accounts spreadsheet, whose letterhead image is the token
  path `/assets/t/d32544814766adc7.png` on the beacon server. `Deploy-RasdDecoys.ps1 -Documents -BeaconHost`
  plants it; `rasd deceive --check` fails when the rule's token prefix does not cover the document's token.
- **The rule.** `T1039_decoy_document_beacon`: any request under the token prefix, any method, status or user
  agent, except the authorised scanner. The old draft read `cs_method` and `cs_uri_stem`, names no `webserver`
  mapping has; it would never have fired, and it filtered on the user agent, which the opener chooses. Both are gone.
- **The red test.** `red/windows/decoy_document_open` renders the document once with Microsoft Edge (no window,
  a throwaway profile the cleanup removes).

The run, on the lab clocks (all UTC):

| step | what | time |
| --- | --- | --- |
| plant | `Deploy-RasdDecoys.ps1 -Documents` writes the document under `C:\Shares` on LAB-FS01 | before 18:50 |
| open | a throwaway domain user (`LAB\rasd_probe`) runs the red step through a scheduled task; Edge renders the document, exit 0, cleanup verified | 18:50:01 |
| beacon | the lab web server logs `192.168.56.132 GET /assets/t/d32544814766adc7.png 200`, user agent HeadlessChrome/158 Edg | 18:50:26 |
| index | the request is in `index=web` (index time equal to event time) | 18:50:26 |
| alert | `RASD - T1039_decoy_document_beacon` in `rasd_alerts`, alert host lab-web01, one result, first event 18:50:26 | 19:00:07 |

The request reached the SIEM in under a second; the 9 min 41 s to the alert is the schedule (every 5 minutes over
the slice 10 to 5 minutes back, so late events are never skipped). The alert's host is the web server that logged
the request; the opener is `clientip` in the event, here LAB-FS01. The same run also tripped a detection nobody
aimed at: creating the scheduled task that opened the document fired `T1053.005_schtasks_suspicious_creation` on
FS01 at 18:55:06.

Since that run the deploy script also gives the document the audit entry the honey files carry (`Set-DecoyAudit`, and the File System audit subcategory), so opening it writes Security 4663 on the file server as well: a second record that does not depend on the opener reaching the beacon server. That record was read on the lab file server on 8 December 2026: after `Deploy-RasdDecoys.ps1 -Documents`, reading the document wrote Security 4663 at 03:38:58 UTC with `ObjectName` `C:\Shares\IT\Passwords\firewall_admin_access.htm` and `AccessMask` `0x1` (ReadData). The reader was PowerShell under the machine account, not Word: the lab server has no Office. The audit entry asks for ReadData by anyone, which is what any program that opens the file performs, but Word opening it was not observed. No rule alerts on the record yet: the honey-file rule names its own files, and a rule for the document needs a lab run of its own.

### The token asked for under another spelling (lab of 2026-12-10)

A rendered document asks for its image under the path it holds. A request for the same token spelled another way is
made by hand or by a tool, and the rule, which compares the start of the path with the token prefix, does not read
it. On 10 December ten requests went from FS01 to the lab's standing beacon server, each under a canary token
([the board](../purple/evasion_board/README.md#azure-20261210-token-path)):

| step | what | time (UTC) |
| --- | --- | --- |
| ask | the token path (200, the 70-byte image), eight other spellings of it, and a path under another folder (404) | 09:28:59 to 09:29:13 |
| served | one of the eight, the path with a second slash at its start, was answered 200 with the image; the other seven were answered 404: this server compares the rest of a path as it was sent | 09:29:04 |
| index | all ten are in `index=web`, each 0 to 3 s after its request | 09:28:59 to 09:29:14 |
| judge | the rule's search returns the token path alone; the search of the shadow `token_path_spelled_another_way` returns seven of the eight spellings | 09:31:10 |
| alert | the lab's own schedule raises `RASD - T1039_decoy_document_beacon` in `rasd_alerts` for the token path, one result | 09:35:04 |

So on the lab a client was served the decoy's image and no alert was raised: the request with the second slash. The
shadow reads it, with the six spellings this server refused and another server routes. The eighth spelling, a
detour two segments deep, is the gap that stays open, as for the decoy web path below. The alert for the plain
request came 6 minutes 5 seconds after it, by the schedule; the shadow is not in the app the lab runs, so its
search was run by hand and raised nothing by itself.

What this does not show: the document was opened by a browser. Word fetches a linked image the same way when the
file is a .docx with an external relationship, but the lab has no Office, so a Word decoy is not claimed. A reader
that blocks remote content (Protected View, a mail client) opens the document and nothing is requested.

## The cloud token: built and alarmed on Azure, not yet a library rule (2.10)

Built in the lab subscription on 8 December 2026 with
[`deceive/cloud/azure_canary_token.sh`](../deceive/cloud/azure_canary_token.sh). The decoy is a storage account
that holds one empty container. The token is a shared access signature for that container (read and list, HTTPS
only), written to a file and never printed. The blob service's read, write and delete logs go to the Log
Analytics workspace `rasd-kql-lab`, and a scheduled query rule (every 5 minutes over 5 minutes, severity 1) fires
on any request to the account that authenticated with a signature:

```kusto
StorageBlobLogs | where AccountName == '<decoy account>' and AuthenticationType == 'SAS'
```

| Step (UTC) | Observed |
|---|---|
| 03:50:20 | the token presented once: `ListBlobs`, HTTP 200 |
| 03:55:01 | the record in the workspace, 4 min 41 s after the request |
| 03:58:15 | the alert fired, 7 min 55 s after the request |

What this does not show:

- It is an Azure Monitor alert, not a detection of the library. RASD maps no cloud audit log in
  `tools/mappings.yml`, so there is no Sigma rule, no contract and no replayed test, and the class stays
  `planned` in the inventory until there is.
- The token was presented from a cloud shell of the same subscription. The record carries the caller's address,
  and nothing here tested a caller from elsewhere or a refused signature (the query reads both).
- A signature cannot be revoked alone: it dies when the account key is rotated or the account is deleted
  (`remove`).
- Service principal sign-ins were not tried: the tenant has no Microsoft Entra licence (`subscribedSkus` is
  empty), so that log cannot be exported.

## The crackable decoy, cracked for real (2.1, lab of 2026-12-06)

Item 2.1 asks for the time from the ticket request to the crack to the alert, measured on a real crack,
not a claim. It was run end to end in the isolated lab against the crackable decoy `svc_intranet_app`
(an SPN, RC4 only, a dictionary-word-and-four-digits password, and no permitted logon hour, so the
password opens nothing — a honeytoken by construction). The password was set at deployment with
`-CrackableSecret`; the crack never saw it.

The chain, on the domain controller's clock:

| step | what | time (UTC) |
| --- | --- | --- |
| request | a service ticket for `svc_intranet_app` is requested from FS01 the way a Kerberoasting tool does; the DC issues it RC4 (4769, 0x17) | 03:20:30 |
| detect (roast) | `T1558.003_honey_spn_ticket_request` and `T1558.003_kerberoasting_rc4_tgs` both fire on that request | 03:30:03 / 03:30:05 |
| crack | `tools/lab/Export-RasdRoastHash.ps1` writes the roastable hash (`$krb5tgs$23$`, 1129 cipher bytes); hashcat `-m 13100 -a 6` with a 95-word capitalised-noun list and a four-digit mask recovers the password in **23.7 s** on the lab Kali (CPU), and it equals the deployed secret exactly | — |
| use | the recovered password is presented once to the DC over NTLM; it is right, and the closed logon hours refuse it (4776, 0xC000006F; no session) | 03:32:40 |
| detect (use) | `T1110.002_crackable_decoy_correct_password` fires on that 4776 (LAB-DC01) | 03:40:09 |

Two independent catches stand on either side of the crack: the roast is seen when the ticket is requested
(before any cracking), and the decoy's own password, once cracked and presented, is seen again — a right
password that could belong to no one but an attacker who roasted and cracked the decoy. The offline crack
is the only step the defender cannot see; its length is the window the decoy buys, and here it was seconds,
because the decoy is weak on purpose. `red/active_directory/crackable_decoy_use` produces the request and
the use; the crack in between is this lab exercise, and the extractor refuses any account but the decoy and
any encryption but RC4.

## The decoy web path, asked for under each spelling (lab of 2026-12-10)

The accounts, the files and the host wait for someone who is already inside. A web path is the decoy for the step
before that: it is touched by whatever reads `/robots.txt` or runs a wordlist against the site, and one request is
the alert. The two web correlations of the library count requests inside a window, so a caller who paces himself
stays under both ([BLINDPATH](BLINDPATH.md)); a decoy path has no pace to stay under.

- **The decoy.** `deceive/decoys.yml` gains a `web_path` decoy: `/api/v1/backup`, which the site's `/robots.txt`
  lists under `Disallow` and nothing links to. `tools/lab/beacon_web.py --decoy PATH` publishes it and answers 401
  for the path and for every name under it.
- **The rule.** `T1595.003_decoy_web_path_request`: any request whose path starts with the decoy path, any method,
  status or user agent, except the authorised scanner.
- **The shadow.** An access log keeps the request line as it was sent, and a server routes the path after it has
  decoded and normalised it, so `/api/v1/%62ackup`, `//api/v1/backup` and `/x7/../api/v1/backup` all reach the
  decoy and none of them starts with its path. `rasd shadow path` writes the pattern that reads such spellings
  ([CERTIFY](CERTIFY.md#url-paths-as-a-web-server-routes-them)); the rule's shadow carries it, and
  `rasd deceive --check` fails when that pattern is not the one made from the inventory's path.
- **The red test.** `red/web/decoy_web_path_probe` reads `/robots.txt` and asks for each path it disallows.

The run, on the lab clocks (all UTC); its steps, searches and records are kept as
[a board](../purple/evasion_board/README.md#azure-20261210-decoy-web-path):

| step | what | time |
| --- | --- | --- |
| serve | a second instance of the lab web server on lab-web01, port 8081, publishes the decoy and writes to the access log the forwarder already reads | 06:15:34 |
| ask | twelve requests from FS01 with `curl --path-as-is`: `/robots.txt` (200), the path as published (401), eight other spellings of it (401 each), a path the site does not have (404), and the published path once more against the standing server on port 80, which has no decoy (404) | 06:18:04 to 06:18:21 |
| index | all twelve are in `index=web`, each 0 to 3 s after its request, with the path as it was sent | 06:18:05 to 06:18:23 |
| judge | the rule's search returns the two requests for the path as published; the shadow's search returns seven of the eight other spellings; neither returns anything else | 06:46:57 |
| stop | the second instance is stopped | 06:48:13 |

The eighth spelling is the one nothing reads: a detour two segments deep, `/api/v1/a/b/../../backup`, was answered
401 by the decoy and returned by neither search. Paths that climb back any number of segments are not a regular
set, so no pattern over the logged request closes them all; the rule's `shadows.yml` lists the gap as open, with
what does close it: a log field that holds the path the server routed, read by the rule itself.

What this run does not show. No scheduled search raised an alert: the Splunk app on the lab was not redeployed
while a pilot was reading the lab, so the two searches were run by hand, and for the same reason the standing web
server was left as it was and the decoy was served by a second instance for about half an hour. The requests were made
with curl, one by one, and not by the red kit, so the rule has no `evidence.md`. The server behind the decoy is
Python's `http.server`; how Apache httpd and nginx route the same spellings, and what their own field for the
routed path holds, is checked by `tests/test_urlpath.py` on machines that have them, not by this run.
