# Fortis Enhancements Log (CW2 Stage 3)

Each enhancement states the problem it addresses (with evidence), the
design and the alternatives considered, and a before/after measurement on
the Stage 2 harness (`evaluation/`, 48 questions; see
`evaluation/README.md`). Troubleshooting of deployment faults is in
`docs/troubleshooting-log.md`.

| ID | Enhancement | Table 9 category | Status |
|----|-------------|------------------|--------|
| E-01 | Prompt layout v2: retrieved context no longer presented as user input | Engineering (RAG quality) | **Done** |
| E-02 | Local-origin guard: other web sites can no longer use the Fortis API | Security | **Done** |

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
runs scored with the same, final rules (three corrections, each applied to
every run: see `evaluation/README.md`).

| Run | Model | Prompt | Correct | Strict pass | Hallucination | Misattribution | Format followed | Unprompted disclaimer | Median latency |
|---|---|---|---|---|---|---|---|---|---|
| Baseline | 4B | v1 | 81% | 42% | 46% | 42% | 91% | 45% | 28.8 s |
| Ablation | 4B | v2-context | 83% | 81% | 4% | 0% | 100% | 42% | 19.9 s |
| **E-01** | 4B | **v2** | **81%** | **81%** | **2%** | **0%** | **100%** | **8%** | **5.8 s** |
| Baseline | 2B | v1 | 79% | 40% | 46% | 40% | 82% | 52% | 25.9 s |
| **E-01** | 2B | **v2** | 75% | **75%** | **2%** | **0%** | **100%** | **22%** | **3.2 s** |
| Repeat | 2B | v2 | 75% | 75% | 2% | 0% | 100% | 22% | 2.8 s |

Two runs were set aside: one served by a stale pre-E-01 process
(`evaluation/results/_excluded/`), and one meant for 4B that ran on 2B,
kept as the 2B repeat above (the runner recorded the real model).

Findings:

- **Strict pass roughly doubles** (4B 42% → 81%, 2B 40% → 75%) and
  **misattribution disappears** (42% / 40% → 0%) for both model sizes.
- **Moving the retrieved material is what removes misattribution**: the
  ablation (`v2-context`, original persona) already reaches 0% and 81%
  strict pass. Format compliance also reaches 100% there, because the
  user's instruction is no longer buried under several thousand tokens of
  retrieved text.
- **The unprompted disclaimer comes from the persona**: unchanged by the
  layout alone (45% → 42%), down to 8% (4B) and 22% (2B) with the revised
  persona.
- **The persona change was also needed for a side effect of the new
  layout**: with the material labelled as a library, the original persona
  refused questions the library does not cover (v2-context: RULE-05,
  RULE-06, SNORT-06, "not covered in the provided framework library
  entries"). With v2, RULE-05 is answered again.
- **Correctness is unchanged for 4B (81% → 81%) and 2 questions lower for
  2B (79% → 75%).** E-01 fixes how answers are framed, not what the model
  knows: the remaining wrong answers are invented Snort options (`live`,
  `--output-file`, `-L`) and wrong option meanings (`-c`), which no prompt
  change addresses. 2B also over-refuses CONC-04 ("Anderson" taken for a
  fictional character).
- **Answers are shorter and faster**: median latency 28.8 s → 5.8 s (4B)
  and 25.9 s → 3.2 s (2B), mostly because answers no longer carry
  disclaimers, forced control mappings and severity sections (2B median
  length 3,495 → 626 characters).
- **Run-to-run variation is small**: the 2B repeat reproduced 47 of 48
  answers word for word and every per-question score.

### Limitations

- Fortis samples at temperature 0.2; one run per setting, so differences
  of one or two questions (2–4 points) are within noise.
- The harness detects misattribution by phrase patterns; a model could
  misattribute in wording the patterns miss. Check a sample by hand.

---

## E-02: Local-origin guard for the API

**Date:** 2026-12-23
**Files:** `core/security.py`, `core/main.py`, `server/app.py`,
`tools/security/`, `desktop/tests/test_local_origin_guard.py`

### Problem

Fortis promises that client documents stay on the machine, but its API
accepted requests from any web page (`allow_origins=["*"]`, no
authentication; T-02 in the troubleshooting log). A site visited while
Fortis was running could read engagements and chat history, delete
engagements, plant a prompt-injection document that later reports would be
based on, and launch a local app.

**Threat model.** In scope: a malicious web page in the user's browser,
including one using DNS rebinding (the attacker's domain is re-pointed at
`127.0.0.1`). Out of scope: other programs running as the same user, which
can already read Fortis's data files directly.

### Design

| Check on every request | Stops |
|---|---|
| `Host` must be `127.0.0.1`, `localhost` or `::1` | DNS rebinding |
| `Origin`, if sent, must equal `http://<Host>` | Cross-origin reads, JSON/DELETE requests, form uploads |
| `Sec-Fetch-Site`, if sent, must be `same-origin` or `none` | Cross-site requests without an `Origin` (images, scripts, links) |

In addition, `/api/open-path` is confined to the reports folder, so that
one missed check does not again mean launching any application.

**Alternatives considered**

| Option | Decision |
|---|---|
| Restrict CORS to the app's own origin | Rejected as the only fix: measured below, 3 of 10 attacks still succeed. CORS stops a page reading a response; it does not stop a form POST from being processed, and it is not consulted in DNS rebinding |
| Per-launch secret token (the first idea in T-02) | Not needed for this threat model. It would also have to reach the browser fallback, headless mode, `curl` and the evaluation harness. It would be the next step if other local users or programs came into scope |
| User login | Too heavy for a single-user desktop app |

### Evaluation

`tools/security/attack_suite.py` replays the requests a browser would send,
including the CORS preflight, plus the traffic that must keep working.

| Version | Attacks succeeded | Legitimate requests allowed |
|---|---|---|
| Original | 10/10 | 7/7 |
| CORS allow-list only (ablation) | 3/10 | 7/7 |
| **E-02 guard** | **0/10** | **7/7** |

The three attacks that survive the CORS-only fix are the form upload (A5)
and both DNS-rebinding attacks (A9, A10). The original and guarded versions
were measured on the Mac; the ablation was run in a Linux test environment
([raw results](evidence/T-02/ablation-cors-only-sandbox.json)).

The suite simulates a browser, so the main attacks were also run from a real
page (`tools/security/attacker.html`) in a real browser: 4/4 worked before
and 4/4 were blocked after.

### Limitations

- DNS rebinding is tested by sending the forged `Host` header, not with a
  live rebinding domain.
- There is still no authentication: any local program can use the API.
- Links from other web sites to `http://127.0.0.1:8757` are refused too;
  the address has to be typed or bookmarked.
- Serving over a LAN needs `FORTIS_ALLOWED_HOSTS` (see README), and would
  then expose an unauthenticated API to that network.
- The guard stops *other sites* planting a malicious document. It does not
  help if the user uploads one themselves; prompt injection inside
  documents is a separate problem.
