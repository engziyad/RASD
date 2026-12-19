# Live differential test (items 7.1 and 7.2)

`parity.py` proves the generated SPL with RASD's own model of Splunk. A model is an opinion.
`tools/livediff.py` sends the same corpus to a real Splunk and compares verdicts.

## What was measured (lab, 2026-12-05, Splunk 10.6.2.5 build b07ce3b48d58)

| Test | Scope | Result |
|---|---|---|
| 7.1 corpus | every sample of every log source, SPL `where` evaluated by Splunk | 0 divergent |
| 7.1 witnesses | 17519 certificate witnesses (automata) per detection | 0 divergent |
| 7.2 regex | 109 patterns, 39049 strings (variants: case, whitespace, newline, accents, look-alike characters) | 0 divergent after the model fix |

Sensitivity is proven by a control: with `--control always` a deliberately wrong `where` is flagged.

## What the live test found (7.2)

The first run: 523 of 39049 strings disagreed. Python `re` was the wrong dialect:

1. PCRE `\w`, `\b` classes are ASCII only, Python's are Unicode (33 strings).
2. PCRE `$` also matches before a trailing `\r\n` (179 strings).
3. PCRE caseless matching folds `ſ` (U+017F) to s and the Kelvin sign (U+212A) to k, also inside ranges such as `[A-Za-z]` (the rest).

`parity.pcre_compile` now models all three. Re-run live: 523 → 302 → 11 → 0. Each step was a
measurement, not a guess. Evidence report sha256 prefix: `4584294c17db559f`.

## The same test on a live Kusto engine (2026-12-06)

`rasd kqllive run` sends the same corpus through the `where` clause of the generated KQL to a real Log
Analytics workspace, the store and query engine Microsoft Sentinel runs on. Nothing is ingested: each batch
travels inside the query as a `datatable`, with every value base64-encoded and decoded in the query, so no
escaping can change what Kusto sees. Result on the workspace `rasd-kql-lab`: **17,519 of 17,519 event
verdicts compared, 0 divergent, 0 errors** (and 0 divergent against parity.py's own KQL model, which proves
the harness before a workspace is involved). `--control always|never` replaces every where clause with one
that keeps every event or none, the same negative controls as on Splunk.

## The same test on a live Elasticsearch (2026-12-06)

RASD had no Elastic query until this run. `rasd convert --backend esql` now writes each rule as an ES|QL filter over
the rule's own field names: case-insensitive text through `TO_LOWER`, `contains`, `startswith`, `endswith` and
wildcards through `LIKE`, numbers as numbers, every predicate wrapped in `COALESCE(..., false)` so a missing field
reads as no match also under `NOT`, and `|re` translated to a Lucene regular expression for `RLIKE`. Lucene matches
the whole value and has no word boundary, no lookaround and no anchor inside a pattern: a rule that needs one is
refused with the reason, never approximated.

`rasd elasticlive run` indexes each detection's corpus into a throwaway index (one mapping per rule: a field
compared with a number as a double, every other field as a keyword holding the value's text), runs the generated
filter through `POST /_query`, compares each verdict with the engine's and deletes the index. Elasticsearch 8.17.0,
single node in Docker on the lab Splunk host, bound to 127.0.0.1 only.

| Run | Result |
|---|---|
| corpus, 15 of 19 detections | 14,717 of 14,717 event verdicts compared, 0 divergent, 0 errors |
| not translatable | 4 detections whose patterns use `\b` (T1059.004, T1218.011, T1547.001, T1569.002): 2,802 events not compared |
| `--control always` / `--control never` | 10,917 and 3,800 divergent: exactly the events the engine rejects and accepts (10,917 + 3,800 = 14,717), so the harness sees a wrong filter |

### Repeated with every rule, and on Elastic Common Schema (2026-12-08)

The four refused rules now translate, and the run was repeated on the same node (Elasticsearch 8.17.0, build
`2b6a7fed44fa`) with [`red/lab/elasticlive_all.sh`](../red/lab/elasticlive_all.sh), which runs both schemas and
their controls. [`red/lab/start_elasticsearch.sh`](../red/lab/start_elasticsearch.sh) starts the node, so the
run can be repeated by anyone.

| Run | Result |
|---|---|
| native field names, 20 of 20 detections | 17,586 of 17,586 event verdicts compared, 0 divergent, 0 errors |
| its controls | 12,921 and 4,665 divergent (12,921 + 4,665 = 17,586) |
| Elastic Common Schema, 19 of 20 detections | 17,307 of 17,307 event verdicts compared, 0 divergent, 0 errors |
| its controls | 12,751 and 4,556 divergent (12,751 + 4,556 = 17,307) |
| no ECS query | `T1046_decoy_service_interaction`: OpenCanary has no Elastic integration |

- **Word boundaries.** A `\b` whose neighbours are decidable is rewritten into a character class
  (`tools/wordboundary.py`): after a word character the next one is not a word character or the value ends; before
  a word character the previous one is not one or the value starts. Anything it cannot decide is still refused
  with the reason. The unit tests hold the rewrite against the original pattern on generated strings, and Lucene
  agreed with the engine on every event of the four rules (T1059.004, T1218.011, T1547.001, T1569.002). One limit
  remains: the rewrite is under ASCII word characters, the set the Lucene form gives `\w`, while the engine's `\b`
  is Unicode, so a non-ASCII letter beside a boundary can read differently. The corpus holds no such event.
- **ES|QL on Elastic Common Schema.** `rasd convert --backend esql-ecs` writes the same filters over the data streams
  of the Elastic Agent integrations, with field names from [`profiles/elastic-ecs.yml`](../profiles/elastic-ecs.yml)
  (`process.command_line`, `winlog.event_data.*`, `event.code` compared as text, `source.ip` through `TO_STRING`).
  `rasd elasticlive run --schema ecs` indexes each event under those columns and compares the same way. What it
  proves is the query against documents shaped as the profile says. It does not prove an Elastic Agent writes
  those columns on a given estate: no agent ran here. ES|QL also fails a query that names a column no index maps,
  so on a cluster where an integration never wrote a `winlog.event_data` field a rule reads, that rule's query
  errors until the field exists.

What the live run found in the new backend, each fixed before the result above:

1. ES|QL's triple-quoted strings refuse a line break, and `\s` expands to a class that contains one. Six detections
   failed to parse on the first run. A literal with a line break now travels as an escaped double-quoted string.
2. Lucene reads a `-` at the end of a class as the start of a range (`[/-]` is an error). A literal dash at either
   end of a class is now escaped.
3. A field mapped as `ip` refuses a value that is no address. On the first ECS run nine decoy-beacon events with an
   empty client address were rejected at indexing and never compared. An integration writes no `source.ip` in that
   case, and the harness now does the same; the repeated run compared all 67.

The four refused rules are a portability finding, not a test gap: as written, their word boundaries have no
Lucene form, so an Elastic deployment needs those patterns rewritten (or a runtime field with a Painless regex),
and RASD says so instead of shipping a query that would match differently.

## Elastic EQL (2026-12-12)

`rasd convert --backend eql` writes each rule as EQL (`any where ...`). EQL has no lower-case function and its
case-insensitive operators (`:`, `like~`, `regex~`, `in~`) fold ASCII only, so a case-insensitive comparison cannot be
handed to them without changing what matches: the Kelvin sign is a `k` to the engine and not to an ASCII fold. Every
text comparison is therefore a case-sensitive `regex` whose classes list each character the engine's own folding
accepts, computed over every Unicode character (for k: k, K and the Kelvin sign U+212A), and the one character whose lower case is two
characters (U+0130) is placed where it can stand. `\w` and `\d` are read as ASCII, as the word-boundary rewrite and the
ES|QL form read them, so the queries do not change with the Unicode version of the Python that writes them. Each
predicate is guarded with `field != null`: whether Elasticsearch runs a condition as a query (where a missing field
matches nothing) or as a script (where it is null), a missing field is then no match, and NOT reads it as Sigma does.

`rasd parity` holds every rule's EQL against the engine on the rule's whole corpus, on the native field names and on
ECS: 18,216 verdicts per form with the certificate witnesses, 0 divergent; `T1046_decoy_service_interaction` has no ECS form (OpenCanary has no
Elastic integration). The model is held to fail: the same queries with their guards removed diverge.

`rasd elasticlive run --lang eql` sends the same corpus through `POST /<index>/_eql/search`, and the `Elasticsearch
8.17.0` job of the CI workflow runs ES|QL and EQL, native and ECS, with both controls, on every push; `rasd elasticlive
summary` holds each run to 0 divergent with every event compared and each control to exactly the events the engine
rejects or accepts.

### First live run (CI, 2026-12-12, commit 5796146, Elasticsearch 8.17.0 build 2b6a7fed44fa)

| Run | Result |
|---|---|
| ES\|QL, native field names, 21 detections | 18,184 of 18,184 verdicts compared, 1 divergent, 0 errors |
| ES\|QL, ECS, 20 detections | 17,905 of 17,905 compared, 1 divergent, 0 errors |
| EQL, native field names | 17,070 of 18,184 compared, 1 divergent, 1 error |
| EQL, ECS | 16,791 of 17,905 compared, 1 divergent, 1 error |
| the controls of all four | exact: each diverged on precisely the events the engine rejects or accepts |

Two findings, each fixed after the run:

1. The same verdict diverged in all four: a certificate witness of `T1569.002_suspicious_service_installation`, a
   quoted `cmd.exe` with arguments. The Lucene form of a pattern that ends in an alternation, `("|\s|$)`, was written
   without its group, so the quote had to end the value. The alternation at either end of a pattern is now grouped.
   `rasd parity` had not seen it because its corpus held no certificate witness; it now holds them (18,216 verdicts
   per form), and its EQL model gives the same miss on the old form.
2. Elasticsearch refused the EQL query of `T1003.001_lsass_memory_access` (1,114 events not compared). Its folded
   `CallTrace` pattern is the only one longer than `index.max_regex_length` (1,000 characters by default): 1,077. A
   pattern that long once folded is now sent as itself with `regex~`, which folds ASCII letters only; the parity
   model reads `regex~` that way.

### Second live run (CI, 2026-12-12, commit 06ed4c6, the same node)

| Run | Result |
|---|---|
| ES\|QL, native field names, 21 detections | 18,216 of 18,216 verdicts compared, 0 divergent, 0 errors |
| ES\|QL, ECS, 20 detections | 17,905 of 17,905, 0 divergent, 0 errors |
| EQL, native field names, 21 detections | 18,216 of 18,216, 0 divergent, 0 errors |
| EQL, ECS, 20 detections | 17,905 of 17,905, 0 divergent, 0 errors |
| the controls of all four | exact |

Both fixes held: the grouped alternation gives the engine's verdict on the T1569.002 witness, and the EQL query of
T1003.001, its long pattern sent with `regex~`, ran and agreed with the engine on all 1,114 events; the length was the
cause. The job runs on every push, so a converter change that moves a verdict fails it.

## Limits

Splunk, Kusto (Log Analytics) and Elasticsearch (ES|QL and EQL) were tested. The regex-dialect differential was run on
Splunk's PCRE only; Kusto's RE2 and Lucene were exercised through the rules' own `matches regex` and `RLIKE` clauses,
not through the 109 generated pattern strings. Four rules had no Elastic form in that run and have one since (above), not yet run live. Run `red/lab/live_diff.sh
regex` after every Splunk upgrade.
