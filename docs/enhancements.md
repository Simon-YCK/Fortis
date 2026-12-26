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
| E-03 | Snort rule assistant: rules are checked and corrected before they are shown | Innovation | **Done** |

---

## E-01: Prompt layout v2 (retrieved context attribution)

**Date:** 2026-12-22

### Problem

Stage 2 baseline (Qwen3.5 4B / 2B on Metal, final scoring rules): 81% / 62%
of answers were correct, but only 42% / 23% passed strictly. The main
causes:

| Failure | 4B | 2B |
|---|---|---|
| Misattribution: retrieved framework text presented as the user's ("the framework references you provided", "You stated that no uploaded documents matched") | 42% | 38% |
| Unprompted scope disclaimer on ordinary knowledge questions | 45% | 50% |
| Format instruction not followed | 9% | 64% |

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
| Baseline | 2B | v1 | 62% | 23% | 38% | 38% | 36% | 50% | 12.5 s |
| **E-01** | 2B | **v2** | 75% | **75%** | **2%** | **0%** | **100%** | **22%** | **3.2 s** |
| Repeat | 2B | v2 | 75% | 75% | 2% | 0% | 100% | 22% | 2.8 s |

**Correction (2026-12-26):** the first 2B baseline had been answered by 4B
because of a model-switching fault (T-10 in the troubleshooting log). The 2B
baseline above is a repeat on a confirmed 2B, and the figures below use it.
The 4B rows are not affected.

Other runs set aside: one served by a stale pre-E-01 process
(`evaluation/results/_excluded/`), and one meant for 4B that ran on 2B,
kept as the 2B repeat above (the runner recorded the real model).

Findings:

- **Strict pass rises sharply** (4B 42% → 81%, 2B 23% → 75%) and
  **misattribution disappears** (42% / 38% → 0%) for both model sizes.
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
- **Correctness is unchanged for 4B (81% → 81%) and higher for 2B (62% →
  75%).** For 4B, E-01 fixes how answers are framed, not what the model
  knows: the remaining wrong answers are invented Snort options (`live`,
  `--output-file`, `-L`) and wrong option meanings (`-c`), which no prompt
  change addresses. The smaller model also gains correct answers and follows
  format instructions (36% → 100%), probably because it no longer has to
  find the question inside several thousand tokens of retrieved text. 2B
  over-refuses CONC-04 ("Anderson" taken for a fictional character).
- **Answers are shorter and faster**: median latency 28.8 s → 5.8 s (4B)
  and 12.5 s → 3.2 s (2B), mostly because answers no longer carry
  disclaimers, forced control mappings and severity sections (2B median
  length 3,193 → 626 characters).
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

---

## E-03: Snort rule assistant (draft, check, correct)

**Date:** 2026-12-26
**Files:** `core/snort_rules.py` (checker), `core/snort_fix.py` (request
checks and repairs), `core/snort_assist.py` (loop),
`core/routers/chat.py`, `tools/snort/`, `evaluation/snort_tasks.py`,
`evaluation/run_snort_eval.py`, `evaluation/score_snort_rules.py`,
`desktop/tests/test_snort_assistant.py`

### Problem

After E-01, the main remaining errors on Snort questions were invented
options and wrong option meanings, and no prompt change removed them. For an
analyst this is worse than no answer: a rule with one invented option stops
Snort from starting, and a rule that loads but never matches gives a false
sense of coverage.

### Design

Whether a rule is well formed can be decided by a program, so Fortis no
longer relies on the model for that:

1. **Draft.** A request for a Snort rule goes to a short, rule-only prompt.
2. **Check the syntax.** `core/snort_rules.py` parses the draft as Snort 2.9
   does and lists what Snort would refuse, each with a hint.
3. **Check against the request.** `core/snort_fix.py` compares the rule with
   facts stated in the request: ports, sid, bytes, quoted text, TCP flags,
   payload size, rates, DNS names, ICMP type. It also knows a few
   combinations that load but never match, such as `flags:S` with
   `flow:established`.
4. **Repair or ask again.** Unambiguous mistakes are repaired by the program.
   Anything else goes back to the model with the reason, for at most three
   drafts.
5. **Answer honestly.** The best draft is shown with its status and with
   everything that was changed. If it still has errors, the answer says not
   to use it. The "What it matches" text is produced from the parsed rule,
   not by the model.

Pasting a rule with "check this rule" runs the same checker without the
model, unless the rule needs correcting.

**Alternatives considered**

| Option | Decision |
|---|---|
| Put more Snort syntax into the prompt | Kept as step 1, but not sufficient alone; measured separately as "first draft only" |
| Call a real Snort to validate | Most accurate, but Snort 2.9 would have to be installed on every analyst's laptop. Used instead as the independent judge in the evaluation |
| Grammar-constrained decoding | Guarantees the shape of the output, but not semantic limits such as `depth` shorter than its `content`, and gives no reasons to the user |
| Fine-tune the model | Needs a large labelled rule set and GPU time; the result still needs checking |

### Is the checker right?

The checker was compared with a real Snort 2.9.20
(`tools/snort/compare_with_snort.py`). It was developed on one half of the
rules shipped with Snort's Ubuntu package, then measured on the other half.

| Held-out rules | Agreement | False alarms | Missed errors |
|---|---|---|---|
| 2,040 real rules | 100% | 0 of 2,022 | 0 of 18 |
| 3,180 edited rules, most of them broken by the edit | 99.97% | 0 of 857 | 1 of 2,323 |

([raw results](evidence/E-03/checker-vs-snort-heldout.json)). The edits
were of 53 kinds, and the same kinds were used on the development half, so this shows that the checker carries over to other rules, not to
kinds of mistake that nobody thought of.

The comparison also corrected assumptions made while writing the checker:
Snort accepts a missing final `;` and curly quotes in `msg`, but refuses a
space inside `[80, 443]` and curly quotes in `content`. The CVS rule in the
lab answer sheet, pasted from the PDF, is therefore refused until its quotes
are replaced, which Fortis now does automatically.

### Evaluation method

Rule-writing requests (`evaluation/snort_tasks.py`), two of them from the
module lab. Each has synthetic traffic that the rule must alert on and
similar traffic that it must not. All 44 reference rules pass, so every task
can be solved. A real Snort, not Fortis's own checker, is the judge:

- **loads:** Snort accepts the rule;
- **detects:** it also alerts on the attack traffic;
- **correct:** it also stays silent on the similar harmless traffic.

The tasks come in two sets. The 24 development tasks were fixed before the
first run (commit 4903b51). The assistant was then improved by studying
those answers, so a later score on them proves little. 20 **held-out** tasks
were written after the assistant was frozen, and before any model had
answered them; they give the result.

### First version: valid is not the same as correct

First run, 24 tasks, Qwen3.5 4B, judged by Snort 2.9.20:

| Variant | Gave a rule | Loads | Detects | Correct |
|---|---|---|---|---|
| Assistant off | 58% | 17% | 8% | 4% |
| First draft only | 100% | 71% | 21% | 21% |
| Assistant, first version | 100% | 88% | 33% | **29%** |

- Snort accepted all 21 rules that Fortis had labelled valid, so the syntax
  check did its job. But only 7 of the 24 rules were correct. Judged by
  Fortis's own checker alone, this version would have looked like a success.
- With the assistant off, the model declined 10 of 24 requests for reasons
  that do not hold ("I do not have the specific IP addresses"). Much of the
  first gain came from the rule-only prompt, not from the checking.
- Most rules that loaded but missed the attack shared a few causes: requiring
  an established session for SYN packets (7 tasks), hex bytes written so that
  half of them are read as text, and stated conditions left out.
- Told about an error, the model often repeated the same draft three times.

This led to step 3 and to repairs by the program in step 4. Applied to the
same saved drafts, the new version gets 24 of 24 correct (22 of 24 on a
second run of the same model). These are the answers it was built from, so
this is a check of the repairs, not a result.

To see whether the repairs damage good rules, they were applied to 4,056
valid rules shipped with Snort: 8 were changed, all of them rules whose flow
direction contradicts their ports.

Two tasks were corrected after the first run: ST-20 and ST-24 say "connects
to", but their traffic was a lone SYN packet, which was stricter than the
wording. They now use a complete session.

### Results on the held-out tasks

20 tasks, one run per model, judged by Snort 2.9.20
([4B](../evaluation/snort_results/20261226-214225_qwen3.5-4b-v2/summary.md),
[2B](../evaluation/snort_results/20261226-221028_qwen3.5-2b-v2/summary.md)):

| Model | Variant | Gave a rule | Loads | Detects | **Correct** | Median time |
|---|---|---|---|---|---|---|
| 4B | Assistant off | 40% | 10% | 10% | **5%** (1/20) | 10.4 s |
| 4B | First draft only | 100% | 75% | 40% | **30%** (6/20) | – |
| 4B | **Assistant on** | 100% | 90% | 80% | **75%** (15/20) | 3.2 s |
| 2B | Assistant off | 35% | 0% | 0% | **0%** (0/20) | 7.6 s |
| 2B | First draft only | 100% | 75% | 25% | **10%** (2/20) | – |
| 2B | **Assistant on** | 100% | 85% | 50% | **25%** (5/20) | 1.4 s |

- **4B: 1 of 20 correct without the assistant, 15 of 20 with it.** No task got
  worse (14 gained, 0 lost; exact McNemar test p = 0.0001).
- **The checking and repairs matter, not only the new prompt.** Of the 4B gain,
  the rule-only prompt accounts for 1 → 6 correct and the checks and repairs
  for 6 → 15 (9 gained, 0 lost; p = 0.004).
- **2B remains too weak for this task.** It improves from 0 to 5 of 20, which
  is not significant at this size (p = 0.06). Use 4B to write rules.
- **On held-out tasks the score is lower than on the development tasks** (4B
  75% against 96%, 2B 25% against 54%), which shows why the development score
  could not be reported as the result.
- The answers are also faster, because the model writes a rule instead of an
  essay.
- Fortis labelled 75 rules as valid syntax over both models and both sets;
  Snort refused none of them.

With the assistant off, SH-13 failed for a different reason: Fortis took
"Write … downloads a PDF file" for a request to export a PDF report and
returned an error.

**What still goes wrong (4B):**

| Task | Problem | Told the user? |
|---|---|---|
| SH-07, SH-11 | Broken `content` that the model could not correct in the drafts allowed | Yes: "Do not use this rule yet" |
| SH-02 | Wrong hex: `5C 28` is `\(`, but the request says `${` | **No** |
| SH-06 | Added `depth:6`, which the request did not ask for, so "public" is missed | **No** |
| SH-19 | Left out "starts with", so it also matches later in the payload | **No** |

So 3 of the 18 held-out rules labelled as valid syntax by 4B, and 12 of 17 by
2B, were wrong without a warning. "Valid syntax" must not be read as "works";
the answer says so and tells the user to replay a capture first.

The failures were not used to change the assistant, so that these figures
remain a held-out result.

Evidence: [4B run, off](evidence/E-03/E-03-03-4b-terminal_1.png) and
[on](evidence/E-03/E-03-03-4b-terminal_2.png) ·
[2B run, off](evidence/E-03/E-03-04-2b-terminal_1.png) and
[on](evidence/E-03/E-03-04-2b-terminal_2.png) ·
SSH rule from the [first version](evidence/E-03/E-03-02-first-version-ssh-rule.png)
and the [final version](evidence/E-03/E-03-05-ui-write-rule.png)

### Limitations

- The same person wrote the tasks and the request checks, so the held-out
  tasks may still resemble what the checks expect. Requests are in clear
  English and state the needed facts.
- The checker covers syntax and a few known pitfalls. A rule can pass and
  still be too broad, too narrow or easy to evade, so the answer tells the
  user to test it on a capture.
- Snort 2.9 only. Snort 3 and Suricata use different syntax.
- Options that belong to optional preprocessors (`ssl_state`, `sip_method`,
  `dce_iface` and similar) are accepted without checking their values.
- The assistant also answers question RULE-04 of the Stage 2 set. Use
  `FORTIS_SNORT_ASSISTANT=off` when repeating E-01 runs.
