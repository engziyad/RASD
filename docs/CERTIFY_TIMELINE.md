# The library through time

Every commit that changed a rule, certified again with today's engine and judged against today's behaviour specs (`rasd certifyplus timeline --write`). A variant is *caught* when the automaton proves the rule fires on every spelling of it, and *missed* when certify builds an event of that variant the rule does not fire on. A rule that did not exist yet adds nothing, so the bars grow as the library does.

17 detections have a behaviour spec today.

| Commit | Date | Rules | Caught | Missed | Exclusions broken | |
|---|---|---|---|---|---|---|
| 4d243cfa96 | 2026-10-13 | 13 | 4 | 28 | 5 | `█░░░░░░░░` |
| cdb1e6ff61 | 2026-10-14 | 18 | 7 | 28 | 5 | `██░░░░░░░░` |
| 69a22c1463 | 2026-10-14 | 18 | 13 | 34 | 5 | `████░░░░░░░░░░` |
| d9d4894ac4 | 2026-10-15 | 18 | 31 | 18 | 2 | `█████████░░░░░` |
| 0fc5b9b9a1 | 2026-10-18 | 18 | 31 | 18 | 2 | `█████████░░░░░` |
| c16a827e5d | 2026-10-26 | 18 | 31 | 18 | 2 | `█████████░░░░░` |
| 9b59631620 | 2026-10-26 | 18 | 31 | 18 | 2 | `█████████░░░░░` |
| 2a6c8ac9f8 | 2026-10-28 | 22 | 35 | 26 | 2 | `██████████░░░░░░░░` |
| afd75394a1 | 2026-11-20 | 22 | 35 | 26 | 2 | `██████████░░░░░░░░` |
| 372bd017ae | 2026-11-21 | 22 | 35 | 26 | 2 | `██████████░░░░░░░░` |
| 16275eb5cf | 2026-11-21 | 22 | 35 | 26 | 2 | `██████████░░░░░░░░` |
| c78412b720 | 2026-11-22 | 22 | 35 | 26 | 2 | `██████████░░░░░░░░` |
| 67174aa61d | 2026-11-24 | 22 | 35 | 26 | 1 | `██████████░░░░░░░░` |
| 8eb7cb21cf | 2026-11-24 | 22 | 35 | 26 | 1 | `██████████░░░░░░░░` |
| 85df12783c | 2026-12-01 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| 60c441bd22 | 2026-12-01 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| 9e4f941908 | 2026-12-02 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| 0bdab0c93a | 2026-12-02 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| 0a2624fafe | 2026-12-02 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| c3e1fc5f73 | 2026-12-02 | 23 | 48 | 20 | 1 | `██████████████░░░░░░` |
| 35d20aaf36 | 2026-12-02 | 23 | 48 | 20 | 0 | `██████████████░░░░░░` |
| ba15c226fd | 2026-12-02 | 23 | 48 | 20 | 0 | `██████████████░░░░░░` |
| abab44cd6d | 2026-12-04 | 23 | 48 | 20 | 0 | `██████████████░░░░░░` |
| working tree | now | 23 | 48 | 20 | 0 | `██████████████░░░░░░` |

The filled part of a bar is what was caught, the shaded part what was missed.
