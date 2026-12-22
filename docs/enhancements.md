# Fortis Enhancements Log (CW2 Stage 3)

Each enhancement states the problem it addresses (with evidence), the
design and the alternatives considered, and a before/after measurement on
the Stage 2 harness (`evaluation/`, 48 questions; see
`evaluation/README.md`). Troubleshooting of deployment faults is in
`docs/troubleshooting-log.md`.

| ID | Enhancement | Table 9 category | Status |
|----|-------------|------------------|--------|
| E-01 | Prompt layout v2: retrieved context no longer presented as user input | Engineering (RAG quality) | Implemented; 4B v2 evaluation pending |

---

## E-01: Prompt layout v2 (retrieved context attribution)

**Date:** 2026-12-22

### Problem

Stage 2 baseline (Qwen3.5 4B / 2B on Metal, after rescoring): content was
usually right (77% / 75% correct), but only 29% / 35% of answers passed
strictly. The largest single cause:

| Failure | 4B | 2B |
|---|---|---|
| Misattribution: retrieved framework text presented as the user's ("the framework references you provided", "You stated that no uploaded documents matched") | 52% | 48% |
| Unprompted scope disclaimer on ordinary knowledge questions | 45% | 52% |
| Format instruction not followed | 9% | 18% |

Cause, in `core/rag.py` `build_chat_messages()` (v1):

1. The retrieved framework entries and the line "=== No uploaded documents
   matched this query ===" were placed **inside the user turn**, which ended
   "Answer as the consultant, using the framework references above". From
   the model's side, the user had sent those references.
2. The persona told the model to "always tie advice to a named control or
   framework", which pushed unrelated retrieved controls (NIST SI-10, AC-3,
   ATT&CK T1087) into answers about IDS/IPS or Snort options (T-03).
3. The persona's scope rule ("Do not perform, or advise on performing, …
   packet capture analysis: explain that this deployment is a
   document/config-review advisor") had no condition, so Snort questions
   (a course topic) opened with a disclaimer.

### Design

`settings.prompt_version` (`FORTIS_PROMPT_VERSION`) selects the layout:

| Version | Retrieved material | Persona |
|---|---|---|
| `v1` | inside the user turn (original) | original |
| `v2-context` | in the system message, labelled as Fortis's own retrieval | original |
| `v2` (default) | in the system message, labelled as Fortis's own retrieval | revised |

- **Placement.** v2 appends a reference block to the single system message
  and sends the user's words unchanged as the user turn. One system message
  at index 0 is kept because Qwen-style chat templates accept only that.
- **Labelling.** The block opens "Reference material retrieved
  automatically by Fortis (NOT written or sent by the user)", tells the
  model never to say the user provided it, and to cite framework entries by
  name. Uploaded-document excerpts are labelled as the user's files, since
  they are. "No uploaded documents matched" becomes a neutral statement in
  that block.
- **Persona (v2 only).** Cite a control only when it genuinely applies;
  severity ratings only for findings; follow requested length and format
  exactly; never state values that would come from a file Fortis has not
  been given; the scope disclaimer only when the user asks for an excluded
  task, with explaining tools such as Snort stated to be in scope.
- `/api/model/status` reports `prompt_version`; the harness records it in
  each run's `run.json` and `summary.md`.

`v2-context` exists to separate the effect of moving the material from the
effect of the persona changes (ablation).

Alternatives considered:

- *Post-filter answers* (strip "you provided" phrases). Rejected: hides the
  symptom; the model would still reason as if the user had sent the text.
- *Drop framework retrieval for general questions.* Rejected: removes
  grounding that is correct for framework questions (OWASP answers used the
  2025 corpus).
- *Only change the persona.* Rejected as the sole fix: the user turn would
  still contain the references; tested separately via `v2-context`.
- *A second system message for the context.* Rejected: Qwen chat templates
  raise an error unless the system message is first and only.

Tests: `desktop/tests/test_prompt_v2.py` (13): user turn is exactly the
user's text; reference block in the system message and labelled; neutral
no-upload line; uploads still attributed to the user; single system message
for every version, with history; `v1` unchanged; unknown version → `v2`;
role presets still applied; status endpoint reports the version. Three
existing tests that assert the v1 layout are pinned to `v1`. Suite: 301
passed.

### Evaluation

Same harness, same 48 questions, same machine (Apple M3 Pro, Metal). All
runs scored with the same rules (second review of 2026-12-22 in
`evaluation/README.md`, which also lowered the baseline misattribution
figures).

| Run | Model | Prompt | Correct | Strict pass | Hallucination | Misattribution | Format followed | Unprompted disclaimer | Median latency |
|---|---|---|---|---|---|---|---|---|---|
| Baseline | 4B | v1 | 77% | 38% | 46% | 42% | 91% | 45% | 28.8 s |
| Ablation | 4B | v2-context | 75% | 73% | 4% | 0% | 100% | 42% | 19.9 s |
| E-01 | 4B | v2 | pending rerun | | | | | | |
| Baseline | 2B | v1 | 75% | 40% | 46% | 40% | 82% | 52% | 25.9 s |
| E-01 | 2B | v2 | 69% | 69% | 2% | 0% | 100% | 22% | 3.2 s |
| Repeat | 2B | v2 | 69% | 69% | 2% | 0% | 100% | 22% | 2.8 s |

A first "4B v2" run was excluded: it was served by a Fortis process started
before E-01 (no prompt version reported) and ran at the 2B model's speed
(see `evaluation/README.md`, Excluded run).

Findings so far:

- **Moving the retrieved material alone removes misattribution** (4B:
  42% → 0%) and almost doubles strict passes (38% → 73%) with the original
  persona (`v2-context`). Format compliance also reaches 100%, because the
  user's instruction is no longer buried under several thousand tokens of
  context.
- **The unprompted disclaimer comes from the persona**, not the layout:
  unchanged by `v2-context` (45% → 42%), halved by the revised persona
  (2B: 52% → 22%).
- **New failure mode under `v2-context`:** labelled as a library, the
  retrieved entries made the original persona ("Answer with verified
  framework details") refuse questions the library does not cover (4B
  RULE-05, RULE-06, SNORT-06: "not covered in the provided framework library
  entries"). The v2 persona states that tools like Snort are in scope.
- **Correctness did not improve** and dropped for 2B (75% → 69%): 6
  regressions against 3 fixes. Some are genuine over-refusals (CONC-04:
  "Anderson" treated as a fictional character; SNORT-12: "cannot access your
  snort.conf"), others are wrong option letters (SNORT-06 `-L`). With one run
  per setting, 3 questions (6 points) is at the edge of run-to-run noise;
  the 4B v2 run will show whether it holds for the larger model.
- **Run-to-run variation is small.** A second 2B v2 run (made while
  intending 4B; the runner recorded the real model) produced 47 of 48
  word-for-word identical answers and the same score on every question, so
  the large changes above are not sampling noise.
- Answers are much shorter (2B median 3,495 → 626 characters), which is
  most of the latency drop (25.9 s → 3.2 s).

### Limitations

- Fortis samples at temperature 0.2; one run per setting, so differences
  of one or two questions (2–4 points) are within noise.
- The harness detects misattribution by phrase patterns; a model could
  misattribute in wording the patterns miss. Check a sample by hand.
