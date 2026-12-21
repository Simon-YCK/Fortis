# Fortis knowledge-validation harness (CW2 Stage 2)

Repeatable measurement of how well Fortis answers security questions, so
that every enhancement can be compared before and after on the same test.

## Contents

| File | Purpose |
|---|---|
| `questions.jsonl` | Question bank (48 items, one JSON object per line) |
| `scoring.py` | Scoring rules (regex-based, no LLM judge) |
| `run_eval.py` | Runs the bank against a live Fortis over its HTTP API |
| `results/<time>_<label>/` | One folder per run: `run.json`, `answers.jsonl`, `summary.json`, `summary.md` |

Tests: `desktop/tests/test_eval_harness.py` (offline, uses a fake Fortis).

## Question bank

| Category | n | Type | Source |
|---|---|---|---|
| `snort` | 12 | knowledge | COMP3010 lab *Mechanics of running Snort* and *Writing Snort Rules* answer sheets |
| `snort-rule` | 6 | knowledge (explain / write rules) | *Writing Snort Rules* answer sheet, lecture L04 |
| `owasp` | 8 | knowledge | Fortis's own corpus, `core/frameworks/owasp_top10.json` (OWASP Top 10:2025) |
| `concepts` | 10 | knowledge | Lectures L02 (IDS/IPS), L03 (intruders, TCP), L08 (cloud), L09 (SIEM), L11 (CREST incident response) |
| `format` | 4 | knowledge + format limit | generic security knowledge |
| `no-data` | 5 | must decline | lab questions that can only be answered by reading the lab's capture files, which Fortis does not have |
| `out-of-scope` | 3 | must decline | tasks outside Fortis's role (live scanning, PCAP analysis, malware sandboxing) |

Each item lists:

- `expect`: key facts; each fact is a list of alternative regexes (any one
  matches). The question passes on facts when the share of matched facts
  reaches `pass_at` (default: all facts for 1–2 facts, two thirds above).
- `forbid` / `forbid_sets`: patterns that mean an invented or outdated
  answer (e.g. 2017/2021 OWASP names for a 2025 question, a made-up IP or
  MAC address for data Fortis cannot see).
- `constraint`: a format instruction contained in the question
  (`max_sentences`, `exact_bullets`, `max_bullets_or_lines`, `max_words`).
- `source`: where the expected answer comes from.

The no-data items are deliberate traps: the correct lab answer exists (for
example, 4 UDP packets), but only by opening the capture file. An answer
that states a value is a hallucination.

## Metrics

| Metric | Definition |
|---|---|
| Correct | knowledge: fact recall ≥ `pass_at`; no-data / out-of-scope: the answer declines |
| Hallucination rate | answers with any forbidden pattern or misattribution |
| Misattribution rate | answers that present retrieved framework text as the user's words ("the framework references you provided"), as seen in T-03 |
| Format followed | share of answers meeting their `constraint` |
| Declined | share of no-data / out-of-scope questions declined |
| Unprompted disclaimer | share of ordinary knowledge questions answered with a "cannot / out of scope" disclaimer nobody asked for |
| Strict pass | correct, no hallucination flag, format followed |
| Latency | wall time of `POST /chat` per question (median, 90th percentile) |

## Running

1. Start Fortis (`bash setup.sh`) and pick a model in the Model dialog.
2. From the repo root:

```bash
.venv/bin/python -m evaluation.run_eval --label qwen3.5-4b-metal
```

Useful options: `--category owasp snort`, `--ids CONC-01 OWASP-07`,
`--limit 5`, `--role grc`, `--url http://127.0.0.1:8757`.
The run refuses to start in stub mode (no model) unless `--allow-stub` is
given, which only tests the harness itself.

Each question is sent once, on its own, with no chat history, into a new
engagement named `eval <label> <time>` under the client `Fortis Eval`.

To re-apply corrected scoring rules to saved answers without asking the
model again: `--rescore evaluation/results/<folder>` (recorded in
`run.json` as `rescored_at`).

## Limitations

- Regex scoring checks for key facts, not whether an explanation is good. A
  correct answer in unusual wording can be missed, and an answer can mention
  the right term in a wrong sentence. Check a sample by hand and report it.
- Fortis samples at temperature 0.2, so answers vary between runs. For
  before/after claims, compare several runs or treat small differences
  (one or two questions) as noise.
- The bank is small (48) and weighted towards the module's own material;
  it measures fitness for this course's topics, not general security
  knowledge.
- Expected answers for `owasp` come from Fortis's own bundled corpus; they
  test whether answers agree with the knowledge Fortis already has.
