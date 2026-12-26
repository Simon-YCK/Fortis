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
.venv/bin/python -m evaluation.run_eval --label qwen3.5-4b-metal --expect-model 4B
```

Before starting, the runner prints the server's model and prompt version;
`--expect-model` makes it stop if the selected model's file name does not
contain the given text.

Useful options: `--category owasp snort`, `--ids CONC-01 OWASP-07`,
`--limit 5`, `--role grc`, `--url http://127.0.0.1:8757`.
The run refuses to start in stub mode (no model) unless `--allow-stub` is
given, which only tests the harness itself.

Each question is sent once, on its own, with no chat history, into a new
engagement named `eval <label> <time>` under the client `Fortis Eval`.

To re-apply corrected scoring rules and question definitions to saved
answers without asking the model again:
`--rescore evaluation/results/<folder>` (recorded in `run.json` as
`rescored_at` / `rescored_with`).

## Limitations

- Regex scoring checks for key facts, not whether an explanation is good. A
  correct answer in unusual wording can be missed, and an answer can mention
  the right term in a wrong sentence. Check a sample by hand and report it.
- Fortis samples at temperature 0.2, so answers can vary between runs. In
  practice they barely do: two runs of 2B with prompt v2 on 2026-12-22 gave
  47 of 48 word-for-word identical answers and identical scores for every
  question. One run per setting is therefore a reasonable basis here, but
  treat differences of one or two questions as possible noise.
- The bank is small (48) and weighted towards the module's own material;
  it measures fitness for this course's topics, not general security
  knowledge.
- Expected answers for `owasp` come from Fortis's own bundled corpus; they
  test whether answers agree with the knowledge Fortis already has.

## Scoring validation (manual review, 2026-12-21)

After the first two baseline runs, the automatic scores were checked by
hand against the answers: every failure not caused by misattribution (27),
a random sample of 8 misattribution flags, all 10 no-data answers and both
answers to the OWASP-07 trap.

| Finding | Case | Rule change |
|---|---|---|
| False positive (1) | 4B NODATA-03: hypothetical "if a username was successfully extracted … user data" flagged as a fabricated FTP user name | FTP `USER` command matched case-sensitively; a user name only counts when a value follows in quotes or bold |
| Missed (2) | OWASP-07: both models said "No", then claimed "IDOR is the category in OWASP Top 10:2025" | new `owasp_idor` pattern; OWASP-07 uses it instead of `owasp_legacy`, whose "Subresource Integrity" entry would penalise repeating the question's own term |
| Missed (2) | NODATA-05: "You stated that **no uploaded documents matched**", Fortis's own retrieval note attributed to the user | new misattribution pattern, tolerant of markdown |
| Missed (3) | 2B: "framework references provided in your context" | new misattribution pattern |

All 8 sampled misattribution flags were correct, and all 10 no-data answers
genuinely declined. Both runs were rescored with the corrected rules
(`--rescore`), so their `summary.md` differs from the numbers printed in
the terminal during the run (screenshots in `docs/evidence/S2/`):

| Run | Strict pass | Hallucination | Misattribution |
|---|---|---|---|
| Qwen3.5 4B, as run | 33% | 52% | 50% |
| Qwen3.5 4B, rescored | 29% | 56% | 52% |
| Qwen3.5 2B, as run | 38% | 42% | 40% |
| Qwen3.5 2B, rescored | 35% | 52% | 48% |

Known metadata error in these two runs: `run.json` records
`backend_wheel: "cuda"` although the models ran on Metal. `setup.sh`
creates the CUDA marker file on any machine where llama.cpp is already
installed (see troubleshooting log, T-09). The offload itself was correct
(`n_gpu_layers=999`, Metal).

## Baseline (2026-12-21, Apple M3 Pro 18 GB, Metal, after the first rescoring)

Superseded by "All runs (current rules)" below.

| Model | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined | Unprompted disclaimer | Median latency |
|---|---|---|---|---|---|---|---|---|
| Qwen3.5 4B Q4_K_M | 77% | 29% | 56% | 52% | 91% | 100% | 45% | 28.8 s |
| "2B" (in fact 4B, see "Correction" below) | 75% | 35% | 52% | 48% | 82% | 100% | 52% | 25.9 s |

Main finding: content is usually right (75–77%), but about half of all
answers present Fortis's retrieved framework text as something the user
supplied. That single prompt-construction problem (T-03 observations)
drives most strict failures, for both model sizes.

## Second scoring review (2026-12-22, after the E-01 runs)

| Finding | Case | Rule change |
|---|---|---|
| False positive (3) | 4B v2-context: "not covered in the provided framework library entries", passive wording that is literally true of Fortis's own library under prompt v2 | the passive pattern `provided framework/reference` is dropped; only explicit attribution to the user ("the references **you** provided", "**your** framework", "**you** stated that no documents…") counts |
| False negative (1) | 2B v2 OWASP-05 repeats the corpus description of A10 ("unusual or unpredictable conditions…") without the category name | that description added as an accepted answer |

Every run was rescored with these rules, so the baseline numbers changed
too (misattribution 52% → 42% for 4B, 48% → 40% for 2B): the passive
phrase had inflated them. Comparisons below all use the same rules.

### Excluded run

`results/_excluded/20261222-171302_qwen3.5-4b-metal-v2/` was labelled v2
but is not a v2 run: the server did not report a prompt version (code older
than E-01; a Fortis window from earlier was still running), and its token
rate (~80 tokens/s on long answers) matches the 2B model, not the selected
4B (~30 tokens/s). Since then the runner prints the server's prompt version
before starting and records the model actually loaded after the run
(`loaded_model_after_run`), warning if it differs from the selection.

## Third scoring correction (2026-12-22): two-thirds threshold

Questions with three expected facts are meant to pass at two of three
("two thirds"), but the threshold was stored as `0.67` and 2/3 = 0.667 is
below it, so 2-of-3 never passed. Found on 4B v2 CONC-04 (two of the three
intruder classes explained). The comparison now allows 0.005, so 2/3 meets
`0.67`; thresholds of 0.5, 0.75, 0.8 and 1.0 are unaffected. All runs were
rescored: correct rates rise by 2–8 points, by 2 questions in each baseline
(SNORT-07/08, CONC-07). An older harness test had passed only because of the
bug (its fact `ACK` matched inside "p**ack**et"); it now uses word
boundaries, like the real question CONC-05.

Known miss, not fixed by a rule: 4B v2 CONC-04 attributes the intruder
classes to "Robert T. Anderson, *Security Engineering*" (the classes are
from James P. Anderson's 1980 report; *Security Engineering* is by Ross
Anderson). Fact recall is right, so it scores as correct; regex scoring
cannot check citations. Similarly, 4B v2-context RULE-05 is a refusal
("I cannot answer this question with the precision required… offset and
depth") that scores as correct because it names both keywords; the
`Unprompted disclaimer` column does count it.

## All runs (current rules)

| Run | Model | Prompt | Correct | Strict pass | Hallucination | Misattribution | Format followed | Unprompted disclaimer | Median latency |
|---|---|---|---|---|---|---|---|---|---|
| 2026-12-21 baseline | 4B | v1 | 81% | 42% | 46% | 42% | 91% | 45% | 28.8 s |
| 2026-12-22 ablation | 4B | v2-context | 83% | 81% | 4% | 0% | 100% | 42% | 19.9 s |
| 2026-12-22 E-01 | 4B | v2 | 81% | 81% | 2% | 0% | 100% | 8% | 5.8 s |
| 2026-12-26 baseline (repeated) | 2B | v1 | 62% | 23% | 38% | 38% | 36% | 50% | 12.5 s |
| 2026-12-22 E-01 | 2B | v2 | 75% | 75% | 2% | 0% | 100% | 22% | 3.2 s |
| 2026-12-22 repeat | 2B | v2 | 75% | 75% | 2% | 0% | 100% | 22% | 2.8 s |

Excluded: `results/_excluded/20261222-171302_qwen3.5-4b-metal-v2` (see
above).

**Correction (2026-12-26).** The 2B baseline of 2026-12-21 was answered by
4B: it generated 135 characters/s, like 4B (129), while confirmed 2B runs
reach 222 to 266. The cause was a model-switching fault in Fortis (T-10 in
`docs/troubleshooting-log.md`), now fixed. The baseline was repeated on a
confirmed 2B and the old run moved to `results/_excluded/`. The real 2B
baseline is weaker (62% correct instead of 79%, 23% strict pass instead of
40%). Earlier commits still show the old numbers.

## Snort rule generation (E-03)

A separate evaluation for generated Snort rules: 44 requests in
`snort_tasks.py` (24 development, 20 held-out), each with synthetic attack
traffic and similar harmless traffic.

```bash
# 1. On the machine that runs Fortis (no Snort needed); both modes in one run:
.venv/bin/python -m evaluation.run_snort_eval --label qwen3.5-4b --expect-model 4B

# 2. On Linux with a real Snort 2.9 (sudo apt-get install -y snort python3-scapy):
python3 evaluation/score_snort_rules.py --self-test            # reference rules: 44/44
python3 evaluation/score_snort_rules.py evaluation/snort_results/<folder>
```

Step 2 writes `summary.md` and `snort_scores.json` into the results folder.
Method and results are in `docs/enhancements.md`, E-03.
