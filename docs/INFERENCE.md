# RASD-Infer: the steps an alert implies

An alert is handled as one event: a rule fired, an analyst looks at the host. It is also a statement about the past. Someone who is erasing a host's record ran code on that host first. Someone who runs code on a file server got in somewhere, took a credential and moved there. If the rule set claims to detect those earlier steps and none of them raised an alert, then each one passed unseen, and that is a finding in its own right: the alert that is not there.

`rasd infer` makes that finding explicit, and answers it with proof instead of a hunch.

```bash
rasd infer my-export.jsonl --assets assets.csv            # every alert of the export and what it implies
rasd infer my-export.jsonl --rule T1685.005 --host WS03   # one alert
rasd infer my-export.jsonl --hours 72 --json answer.json  # a longer look back, and the answer as JSON
rasd infer my-export.jsonl --from 2026-12-08T02:00:00Z    # the watch starts here, not at the export's first record
rasd infer my-export.jsonl --strict                       # exit 1 when an implied step was not seen
rasd infer --check                                        # the model against the route (in CI)
```

The results for the sample fleet of this build are in [purple/inference](../purple/inference/README.md).

## The claim

One sentence, written in [`purple/inference/model.yml`](../purple/inference/model.yml) and printed with every answer:

> An alert for one step of an intrusion means the steps the route puts before it were taken too. For each of those that raised no alert in the export, on every host it could have been taken from, the answer states what is proven about it there: a break in that host's record, a sensor the export does not hold, a documented variant whose replayed witness raises no alert, or that no way past the rules is known.

## How an answer is built

Nothing in an answer is new evidence. Every part is taken from a tool that already proves it, and `rasd infer` joins them at the moment an alert fires.

| Part | Taken from | What it contributes |
|---|---|---|
| The alerts of the export | the engine, as [`rasd silence`](SILENCE.md) replays it | which rule fired, when, on which host |
| The steps before an alert | the route of [`rasd blindpath`](BLINDPATH.md): run code on the origin, take credentials from the origin, move into the target, run code on the target | the legs that precede the alert's own; a stage off the route (stay, erase the record) is tied to the leg it cannot happen without in `model.yml` |
| Was a step seen | the alerts again | an alert for a step of that stage, on that host, in the hours before (24 by default) |
| A break in the record | `rasd silence` | a channel cleared, a host whose log stopped, record numbers missing, on that host inside the window |
| A sensor that is dark | `rasd blindpath` | the export holds no record of what the watching rule reads from that host |
| A way past the rules | `rasd blindpath`, from the known gaps `rasd certify` proves | a documented variant that every rule there stays quiet on, with its replayed witness |
| Whether that way was used | [`rasd shadow`](SHADOWS.md) | the shadow rule that closes the variant, replayed over the export's own records of that host in the window: it fires, or it is quiet |
| No way known | `rasd blindpath` | every documented variant is caught there and the sensor records, so the step should have raised an alert |

The order of the list in an answer is the order of that table: a break in the record explains most and is said first; a way past the rules is a hypothesis until its shadow fires; "no way known" is the case to worry about, because it means an undocumented way, another route, or a record that was removed without a trace.

Which host a step was taken on follows the record. A rule that reads the host's own log names that host. A rule that reads what a domain controller or a decoy writes about others names the client in the record. When the alert is on a target, the origin is not known from the alert, so a step taken on the origin is looked for on every origin of the export.

## What it is for

- **Triage.** The first question after "is this alert real" is "what else happened". The answer is a short list, each item with the query that would show it: the shadow rules are in [`queries/shadows/`](../queries/shadows/).
- **Hunting.** A shadow that fires in the window turns a hypothesis into a record. An answer with no break, no dark sensor and no known way is a lead that the rule set itself says should not exist.
- **Honest silence.** "Nothing else fired" is written into incident reports as if it were evidence. This states what that silence is worth on each host, step by step.

## Limits

- Everything here is conditional on the alert being a real step of an intrusion. A false positive implies nothing, and the answer does not judge the alert.
- The route is a model. A step may have been taken before the window, from a host outside the export, or by a technique no rule of this set watches; the last is listed as unwatched, the first two are not known.
- Seen means an alert for a step of that stage fired on that host inside the window. It is not shown to be the same intruder.
- A way listed is proven able to pass unseen there. It is not shown to have been used.
- No way known is not proof that the record was tampered with, and not proof that no way exists.
- A shadow is replayed over the records the export holds. A record that was cleared, or a sensor that is dark, leaves it quiet for that reason alone.
- A shadow's hit on a record that carries a canary's token is a test's and not a trace of a step: it is counted beside the answer and not shown as a hit.
- The answer has been produced on the sample fleet and on unit-test exports. It has not been run against a lab intrusion; that is part of the next lab run.

## Related work

Reasoning about the attacks an intrusion detection system did not report is an established idea. Ning and Xu (*Hypothesizing and Reasoning about Attacks Missed by Intrusion Detection Systems*, ACM Transactions on Information and System Security, 2004) hypothesise missed attacks from the prerequisites and consequences of the alerts that were raised, and prune the hypotheses against the raw audit data. RASD-Infer is narrower. Its hypotheses are limited to the ways its own tools have already proven to pass unseen, each with a replayed witness, and where a shadow rule exists the pruning step is a rule any SIEM can run.
