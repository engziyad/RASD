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

## Limits

Splunk and Kusto (Log Analytics) were tested. The regex-dialect differential was run on Splunk's PCRE only;
Kusto's RE2 was exercised through the rules' own `matches regex` clauses, not through the generated pattern
strings. Elastic needs a cluster and is not covered. Run `red/lab/live_diff.sh regex` after every Splunk
upgrade.
