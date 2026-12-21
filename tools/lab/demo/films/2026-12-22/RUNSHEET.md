# Corvane Financial — the duel (run-sheet and validation matrix)

One intrusion at a simulated bank, filmed as a duel between an attacker (red) and the
defender who runs RASD (blue). Every chapter is a real attacker move against one detection
and RASD's answer to it, with the engineering shown. Nothing is narrated over stored output.

Stack in use: Splunk (SPL), Microsoft Defender (EDR/AV), Suricata + Zeek (NDR), Sysmon,
Windows and domain-controller logs, Sigma compiled to SPL and KQL, ATT&CK mapping.
Attacker tooling: Sliver (C2), Atomic Red Team, and the lab's own emulation harness.

## Open — the framework
RASD starts; the signature banner; the map Foundation -> Assurance -> Decision and the eight
techniques as a menu. Show selecting one technique (`rasd deceive`) and running the whole
framework (`rasd scan`), so it reads as a framework a team can run whole or a single
technique a person can run alone.

## The eight chapters (each: question | attacker move + tool | defender + RASD | engineering panel | proof)

1. Deceive — Are the decoys real tripwires, all wired?
   Red: recon from Kali, lands on a decoy web path, a decoy service, a decoy document.
   Blue: RASD Deceive lists every decoy with the rule that reads it and the red test that proves it.
   Panel: decoy -> rule -> test alignment. Proof: the decoy alerts fire from the probe.

2. Evidence — Did the detections actually fire on the real attack?
   Red: foothold on FS01, a credential-access reach for LSASS (Atomic Red Team T1003.001).
   Blue: Defender blocks the LSASS dump (real AV); RASD Evidence binds each step to the SIEM alert on its own events.
   Panel: evidence binding by host + time + marker. Proof: steps FIRED; the blocked step shown honestly.

3. Certify — Can this rule be walked around?
   Red: throws the documented evasion variants of the shadow-copy rule at it.
   Blue: RASD Certify compiles the rule to an automaton, replays 10 variants, marks which slip past.
   Panel: rule -> automaton, the variant catalogue. Proof: 5 caught, 3 gaps, 2 exclusions quiet.

4. Shadow — The evasion defeats the base rule — can RASD still catch it?
   Red: removes a shadow copy with the command words broken by quotes; the base rule stays quiet.
   Blue: RASD Shadow writes the rule that fires only where the base is blind; SPL and KQL agree; deploy; repeat; caught.
   Panel: base-blind vs shadow-catch, SPL/KQL parity. Proof: 3 of 3 gaps closed; the alert fires.

5. Blindpath — Can the attacker reach the crown jewel unseen?
   Red: moves toward the domain controller along a route.
   Blue: RASD Blindpath walks every route over the export and the asset list, finds the unseen legs and the fewest fixes.
   Panel: the route graph, per-leg sensor coverage. Proof: an unseen route walked live (no alert), then the fix closes it.

6. Silence — The logs are quiet — proof, or a dead sensor?
   Red: stops Sysmon on a host to go dark (defence evasion).
   Blue: RASD Silence separates attested quiet from unattested; flags the outage as not-proof.
   Panel: the attestation model over detection-host pairs. Proof: the real sensor outage is caught.

7. Infer — Only the late alert fired — what came before it?
   Red: the ransomware impact alert fires; the earlier steps were quiet.
   Blue: RASD Infer reasons backward — the implied earlier steps, each seen, passed unseen, or record-broken.
   Panel: the implication chain over the route. Proof: the implied steps and their status.

8. Health — A feed dies silently — does anyone notice?
   Red: disables a log forwarder on a host.
   Blue: RASD Health compares today's feed with a baseline and marks those detections blind.
   Panel: the baseline diff. Proof: the dead feed flagged.

## Close — the decision
The full framework run: one decision per detection (ready or open), the Decide layer, and the
block loop (RASD's decision becomes an indicator sent to the intel platform). Summary board:
what each technique did, and the framework as a whole.

## Validation matrix (filled from real runs before recording)
| # | Technique | Attacker move / tool | Expected | Actual | Evidence source | Chapter time |
|---|-----------|----------------------|----------|--------|-----------------|--------------|
| 1 | Deceive   | decoy probes (Kali)  | decoys fire | (run) | rasd_alerts, Deceive | |
| 2 | Evidence  | LSASS (Atomic T1003.001) | Defender blocks; steps FIRED | (run) | Defender, Evidence | |
| 3 | Certify   | shadow-copy evasions | 5 caught, 3 gaps | (run) | Certify | |
| 4 | Shadow    | quoted vssadmin      | base misses, shadow catches | (run) | Sysmon, Splunk | |
| 5 | Blindpath | route to DC          | unseen routes + fix | (run) | Blindpath export | |
| 6 | Silence   | stop Sysmon          | outage flagged | (run) | Silence | |
| 7 | Infer     | late ransomware alert | implied steps seen | (run) | Infer | |
| 8 | Health    | disable forwarder    | feed blind vs baseline | (run) | Health | |
