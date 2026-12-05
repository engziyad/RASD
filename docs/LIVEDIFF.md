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

## Limits

Only Splunk was tested. KQL (Sentinel/Defender) and Elastic need a workspace and are not covered;
their regex engines (RE2 / .NET) differ again. Run `red/lab/live_diff.sh regex` after every Splunk upgrade.
