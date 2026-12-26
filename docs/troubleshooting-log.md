# Fortis Troubleshooting Log

Running record of deployment faults found while making Fortis operational
(CW2 Stage 1), how each was diagnosed, and how it was resolved. Newest
entries are added at the bottom. Each entry links to the commit that fixes it.

**Baseline:** upstream `kenobicjj/Fortis` @ `20dfe52`
("Fix UnboundLocalError crash in every llama-backend chat call").

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| T-01 | Setup aborts on a fresh clone: self-test depends on a downloaded model | Critical (blocks deployment) | **Fixed** |
| T-02 | Local API has no auth and allows any CORS origin | High (security) | **Fixed** (E-02) |
| T-03 | Qwen3.5 GGUFs may not load with the prebuilt llama-cpp-python wheel | High (blocks inference) | **Verified OK** (macOS, 2B tier) |
| T-04 | Stale / inconsistent docs and config | Low | Open |
| T-05 | Thin MITRE ATT&CK seed corpus | Medium (answer quality) | Open, candidate enhancement |
| T-06 | First launch shows "Server Failed to Start" (HTTP 503) | High (blocks first launch) | **Fixed** |
| T-07 | Model dialog: "Chat & analysis" lists no models on any machine | Medium (UX, hides main role) | **Fixed** |
| T-08 | macOS hardware detection: RAM always 8 GB, NVIDIA-only VRAM, GPU unused | High (wrong tier, slow) | **Fixed** |
| T-09 | Setup re-runs create the CUDA marker on any machine (Macs report "cuda") | Low (wrong status; could mislead CUDA offload) | **Fixed** |
| T-10 | Switching between the 2B and 4B models has no effect until Fortis is restarted | High (wrong model answers; invalidates evaluation runs) | **Fixed** |

---

## T-01: Setup aborts on a fresh clone

**Date found / fixed:** 2026-12-06
**Status:** Fixed

### Symptom

On a fresh clone with no model downloaded, `bash setup.sh` (and
`setup.ps1` on Windows) installs dependencies, then stops at step 5:

```
  [..] Running offline sanity tests...
  ...
  10 failed, 229 passed
  [X] Self-test failed - see output above
```

The app is never launched. Fortis is therefore not deployable by following
the README.

### Reproduction

Environment: Linux, Python 3.13.18, fresh venv, `pip install -r requirements-dev.txt`.

```bash
EMBEDDING_BACKEND=hash-stub python -m pytest desktop/tests/ -q
# 10 failed, 229 passed
```

Failing tests (all in the report-generation path):

- `test_chat_history.py::test_report_turns_are_persisted_too`
- `test_chat_report_export.py::test_stream_report_request_writes_file_to_report_dir[docx|pptx|pdf]`
- `test_chat_report_export.py::test_stream_report_request_format_selection`
- `test_chat_report_export.py::test_chat_report_request_writes_file`
- `test_chat_report_export.py::test_report_slash_command_generates_and_downloads`
- `test_chat_report_export.py::test_stream_report_without_documents_is_friendly_error`
- `test_integration.py::test_report_generation_invalid_format`
- `test_integration.py::test_report_generation_engagement_not_found`

Typical assertion:

```
assert 'Security report generated' in '⚠️ No model is loaded, so this report
would contain placeholder (stub) data and must not be delivered to a client. ...'
```

### Diagnosis

1. The failure message is the **placeholder-report gate** added in upstream
   commit `c5aa9df` ("stub-mode placeholder report gate"). Reports are
   blocked when `core.report_intent.is_stub_backend()` is `True`.
2. `is_stub_backend()` calls `engine._resolve()`. In the default `auto` mode
   it returns `"llama"` only if `engine.llama_engine.current_model_path()`
   finds a GGUF recorded in `<models_dir>/active_model.json`, otherwise `"stub"`.
3. `desktop/tests/conftest.py` isolated the DB, Chroma, uploads and reports
   into a temp dir, but **not** `FORTIS_MODELS_DIR` / `FORTIS_DATA_DIR`. The
   suite therefore read the developer's real models folder
   (`~/.local/share/Fortis/models` or `%APPDATA%\Fortis\models`).
4. The result therefore changes per machine. Reproduced both ways with the
   original conftest: with a (dummy) model recorded in the real user models
   folder the engine resolves to `llama` and all 239 tests pass; with no
   model, or with `FORTIS_LLM_BACKEND=stub` exported, it resolves to `stub`
   and the same 10 tests fail.
5. Confirmation: forcing the backend with `FORTIS_LLM_BACKEND=llama` made all
   239 tests pass, so the tests themselves are correct; only the
   environment they run in is non-deterministic.
6. **The suite masks its own failure.** On a fresh Mac the setup run
   reported `10 failed, 229 passed`, yet running pytest again a minute later
   reported `239 passed`. Cause: `engine/model_manager.py` computes
   `_STATE_FILE` (`<models_dir>/active_model.json`) at import time, and
   `test_tiers_roles.py` (`set_selection()` and `POST /api/model/select`)
   writes it into the **real** user models folder, pointing at a fake
   13-byte GGUF in a temp directory that is never deleted. From the second
   run on, the engine "finds" a model and the gate no longer fires.
   Reproduced on Linux with the original code: run 1 → 10 failed; the real
   `~/.local/share/Fortis/models/active_model.json` then contains
   `{"path": "/tmp/fortis-test-select-…/Llama-3.1-8B-Q3_K_M-GGUF.gguf"}`;
   run 2 → 239 passed. Side effect on the real app: it is left "selecting"
   a fake Llama 3.1 8B file and will try to load it. The failure comes back
   whenever the OS clears its temp directory (e.g. after a reboot), so the
   bug looks intermittent.
7. Both setup scripts treat any test failure as fatal (`set -o pipefail` in
   `setup.sh`; `$LASTEXITCODE` check in `setup.ps1`), turning a test-isolation
   bug into a deployment blocker.

### Root cause

Non-hermetic test environment: test outcome depended on machine state
(whether a model was downloaded, and whether `FORTIS_LLM_BACKEND` was
exported globally), and the suite itself wrote into the real user data
folder, changing that state for later runs and for the real app.

### Fix

`desktop/tests/conftest.py`:

- Point `FORTIS_DATA_DIR` and `FORTIS_MODELS_DIR` at the per-run temp dir
  before anything is imported, so the real user data folder is never read
  or written (this also moves `model_manager._STATE_FILE` into the temp dir).
- Force `FORTIS_LLM_BACKEND=auto`, so a globally exported
  `FORTIS_LLM_BACKEND=stub` cannot leak in.
- Add an autouse fixture `simulated_loaded_model` that pins the `auto`
  backend to `"llama"`. The suite then tests the app as it behaves with a
  model loaded (LLM calls are already monkeypatched per test). Tests of the
  placeholder gate still opt into stub mode explicitly, and an explicit
  `engine.set_backend(...)` in a test still wins.

`desktop/tests/test_hermetic_env.py` (new): 5 regression tests asserting
that all data paths and the model-selection state file live in the temp
dir, that the default backend is deterministic, and that an explicit stub
backend is still respected.

Clean-up on machines that already ran the original suite: delete the stale
`active_model.json` in the real models folder if it points at a
`fortis-test-…` path.

Alternatives considered:

- *Set `FORTIS_LLM_BACKEND=llama` in conftest.* Simpler, but it would also
  override tests that call `engine.set_backend()` and hides the intent.
- *Make setup ignore test failures.* Rejected: the self-test is a useful
  deployment gate; the bug was in the tests' isolation, not in the gate.
- *Change the stub gate in application code.* Rejected: the gate is
  correct product behaviour (stops placeholder reports reaching a client).

### Verification

| Condition | Before | After |
|-----------|--------|-------|
| Fresh machine, no model downloaded | 10 failed, 229 passed | 244 passed |
| Second run on the same machine | 239 passed (masked by stale `active_model.json`) | 244 passed |
| Real user data folder after the run | `active_model.json` → fake GGUF | untouched (folder not created) |
| `FORTIS_LLM_BACKEND=stub` exported globally | 10 failed, 229 passed | 244 passed |
| Model present in the real user data dir | 239 passed | 244 passed |
| Test files run in reverse order | n/a | 244 passed |
| `setup.sh` step 5 run verbatim (`pipefail`) | aborts | passes, app launch continues |
| New regression tests against the old conftest | n/a | fail (as intended) |

Observation (2026-12-06, macOS, Python 3.13.9): immediately after re-applying
the patch, one run reported `55 failed, 189 passed`. The output was filtered
at the time, so the failures could not be inspected. The next 8 consecutive
runs (2 + 2 + a 5-run loop) all reported `244 passed`, and the 5 regression
tests pass. Treated as a one-off; if it recurs, capture the full log
(`pytest ... > run.log 2>&1`) and open a new entry.

Evidence (macOS, 2026-12-06):

| Before (upstream 20dfe52) | After (this fix) |
|---|---|
| ![](evidence/T-01/02-before-setup-aborts.png) | ![](evidence/T-01/08-after-setup-launches.png) |
| ![](evidence/T-01/03b-before-masked-second-run.png) | ![](evidence/T-01/06-after-244-twice-folder-clean.png) |

Further: [no model present](evidence/T-01/01-before-no-model.png) ·
[polluted state file](evidence/T-01/03a-before-polluted-state.png) ·
[root cause](evidence/T-01/04-before-root-cause.png) ·
[patch applied](evidence/T-01/05-after-patch-applied_1.png) ·
[regression tests](evidence/T-01/07-after-regression-tests.png) ·
[5 consecutive runs](evidence/T-01/07-after-regression-tests.png)

---

## T-02: Local API has no auth and allows any CORS origin

**Date found / fixed:** 2026-12-06 / 2026-12-23
**Status:** Fixed. Design, alternatives and measurements are in
[enhancements.md, E-02](enhancements.md).

### Symptom

A request carrying `Origin: https://evil.example` to `GET /engagements`
returned `200` with `access-control-allow-origin: *`. While Fortis was
running, any web page open in the user's browser could use its API.

### Reproduction

With Fortis running:

```bash
.venv/bin/python tools/security/attack_suite.py        # 10 attacks + 7 legitimate requests
cd tools/security && python3 -m http.server 9999 --bind 127.0.0.1
# then open http://localhost:9999/attacker.html and click "Run all attacks"
```

On the original code 10/10 attacks succeeded on the Mac. From a normal web
page (Safari) it was possible to list the engagements, plant a fake one,
upload a prompt-injection document into it and launch Calculator.app.

### Root cause

1. `core/main.py` set `CORSMiddleware(allow_origins=["*"])`, and no route
   checks who is calling. Binding to `127.0.0.1` keeps other *machines* out,
   but not web pages running in a browser on the same machine.
2. `POST /api/open-path` passed any existing path to the OS (`open` on
   macOS), and opening an `.app` launches it. The UI never calls this route.

### Fix

- `core/security.py`: every request must have a loopback `Host`, a
  same-origin `Origin` (if sent) and a same-origin `Sec-Fetch-Site` (if
  sent). Otherwise it gets `403` before reaching a route.
- `core/main.py`: the wildcard CORS middleware is removed. The UI is served
  from the same origin as the API, so it needs no CORS.
- `server/app.py`: `/api/open-path` only opens paths inside the reports folder.

### Verification

Attack suite after the fix: 0/10 attacks succeed, 7/7 legitimate requests
still work. `test_local_origin_guard.py` adds 32 tests; 7 of them fail on
the original code. Full suite: 338 passed.

Evidence, before: [attack suite](evidence/T-02/T-02-01-attack-suite-before.png) ·
[attacks from a web page](evidence/T-02/T-02-02-browser-attack-before.png) ·
[planted engagement in Fortis](evidence/T-02/T-02-03-fortis-planted-engagement.png) ·
[raw results](evidence/T-02/attack-before.json).
After: [attack suite](evidence/T-02/T-02-04-attack-suite-after.png) ·
[attacks from a web page](evidence/T-02/T-02-05-browser-attack-after.png) ·
[raw results](evidence/T-02/attack-after.json)

---

## T-03: Qwen3.5 GGUFs may not load with the prebuilt llama-cpp-python wheel

**Date tested:** 2026-12-12
**Status:** Verified, works on the test machine (no fix needed)

### Concern

The default tiers use Qwen3.5 GGUFs (architecture `qwen35`). llama.cpp
builds older than its Qwen3.5 support fail with
`unknown model architecture: 'qwen35'`, and the setup scripts install
whichever prebuilt llama-cpp-python wheel the index offers, whose bundled
llama.cpp could predate that support.

### Test

Environment: Apple M3 Pro, 18 GB RAM, macOS, Python 3.13.9,
llama-cpp-python `0.3.38` from the CPU wheel index (installed by
`setup.sh`).

1. The 4B tier could not be selected in the Model dialog (see T-07, T-08),
   so the **Qwen3.5 2B** tier (`Qwen3.5-2B-Q4_K_M.gguf`, same `qwen35`
   architecture) was downloaded instead.
2. New engagement, first message:
   `Explain the OWASP Top 10 in 5 short bullet points.`
3. Second message in the same engagement:
   `What is the difference between IDS and IPS? Answer in 3 sentences.`

### Result

```
INFO:engine.llama_engine:Loading GGUF: Qwen3.5-2B-Q4_K_M.gguf (n_gpu_layers=0, n_ctx=8192, n_threads=12, n_batch=512)
INFO:engine.llama_engine:Model ready in 5.7s (n_gpu_layers=0)
```

| Measure | Value |
|---|---|
| Architecture `qwen35` loads | Yes, no error |
| Model load time | 5.7 s |
| First answer (includes load) | ~16 s |
| Second answer (model already loaded) | ~4 s |
| GPU layers offloaded | 0 (CPU only, see T-08) |

The prebuilt wheel supports Qwen3.5, so Fortis is operational with a real
local model on this machine. Not yet tested: the 4B tier (blocked by
T-07/T-08) and Windows/NVIDIA machines.

Evidence: [environment](evidence/T-03/T03-01-environment.png) ·
[installed versions](evidence/T-03/T03-01-environment.txt) ·
[model dialog](evidence/T-03/T03-02-model-dialog.png) ·
[download done](evidence/T-03/T03-03-download-done.png) ·
[first answer](evidence/T-03/T03-04-first-answer.png) ·
[second answer](evidence/T-03/T03-05-second-answer.png)

### Answer-quality observations (input to Stage 2)

Both answers were produced, but their content has problems that Stage 2
should measure:

- **Outdated or invented categories.** Fortis's own corpus
  (`core/frameworks/owasp_top10.json`) holds the OWASP Top 10:2025 list,
  but the answer used older names ("Broken Authentication") and an
  invented category ("Insecure Subresource Integrity (SRI)").
- **Retrieved context presented as the user's words.** Both answers say
  "the controls/framework references you provided", although the user gave
  none. `core/rag.py` `build_chat_messages()` puts the retrieved framework
  text inside the **user** message and ends it with "using the framework
  references above", so the model treats retrieval output as user input.
- **Irrelevant control mappings.** The retrieved controls (NIST 800-53
  SI-10 Information Input Validation, AC-3, MITRE ATT&CK T1087 Account
  Discovery) were mapped onto unrelated topics (authentication, IDS/IPS).
  The persona tells the model to "always tie advice to a named control",
  which pushes it to use whatever was retrieved.
- **Instructions not followed.** "5 short bullet points" and "3
  sentences" both produced long multi-section answers, each opening with
  an unrequested scope disclaimer (from the persona's "explain that this
  deployment is a document/config-review advisor" rule).

Candidate causes to separate in Stage 2: model size (2B), retrieval
quality (top-k framework hits for the query), and prompt construction.

## T-04: Stale / inconsistent docs and config

**Status:** Open

- README repo layout lists an `openwebui/` folder that no longer exists.
- `.env.example` still documents `OLLAMA_*` variables; `core/config.py`
  says they are no longer used.
- `requirements.txt` pins no versions, so builds are not reproducible.
- `setup.sh` accepts any Python 3; `setup.ps1` and the setup guide require
  3.10+, and the guide claims 3.10–3.14 although no 3.14 llama-cpp wheels
  are offered.
- FastAPI `on_event("startup")` is deprecated (warning on every test run).

## T-05: Thin MITRE ATT&CK seed corpus

**Status:** Open, candidate enhancement

- `core/frameworks/mitre_attack.json` holds 11 tactics (ATT&CK Enterprise
  has 14) and 28 techniques (Enterprise has a few hundred techniques and
  sub-techniques), which limits ATT&CK-mapping answers.

---

## T-06: First launch shows "Server Failed to Start" (HTTP 503)

**Date found / fixed:** 2026-12-06
**Status:** Fixed

### Symptom

After T-01 was fixed, `bash setup.sh` passed the self-test and printed
`Starting Fortis...`, but the window showed **"Fortis Server Failed to
Start ... Health check failed after retries. Last error: HTTP Error 503:
Service Unavailable"**. Running `bash setup.sh` again a few minutes later
opened the app normally.

### Reproduction

macOS, Python 3.13.9, first launch on a machine that had never run Fortis
(console: `evidence/T-06/T06-first-launch-console.txt`):

```
Seeding framework reference corpus: [...]
Fortis server failed to start at http://127.0.0.1:8757: HTTP Error 503
... GET https://huggingface.co/api/models/BAAI/bge-small-en-v1.5 ...
model.safetensors: ... 133MB / 133MB
WARNING:core.main:Using built-in stub responses (no model loaded).
```

The failure is logged *before* the embedding-model download; startup only
completes after it.

### Diagnosis

1. **Startup does slow work on first launch.** The FastAPI startup hook
   (`core/main.py`) seeds the framework corpus, which needs the embedding
   model `BAAI/bge-small-en-v1.5` (~130 MB). On a first launch it is
   downloaded from Hugging Face inside startup, so the server does not answer
   until the download finishes.
2. **The launcher gave up after about 10 seconds.** `desktop/app.py` polled
   `/health` 50 times with a 0.2 s sleep, then showed the error window. The
   server kept starting in the background, but the window had already failed.
   The second launch worked only because the model was then cached.
3. **Why 503 and not "connection refused"?** A server that is not listening
   yet should give "connection refused". The machine had a system HTTP/HTTPS
   proxy enabled (`scutil --proxy`: `HTTPProxy 127.0.0.1`, port 1082; a local
   proxy/VPN app), and its exception list did not include `127.0.0.1`.
   Python's `urllib` follows the macOS system proxy settings (and the
   `HTTP(S)_PROXY` variables on any OS) and has no built-in exception for
   loopback addresses, so the health check to `127.0.0.1:8757` was sent to the
   proxy, which answered 503 because it could not reach the server either.
   Besides making the error misleading, this means the check can fail even
   when the server is up (proxy app stalled or quit while the system setting
   stays on).
4. Reproduced on Linux with the original launcher, using a delayed startup
   in place of the download and a stand-in proxy that answers 503:
   - 30 s slow startup, no proxy → `failed to start ... Connection refused`
   - fast startup, proxy set → `failed to start ... HTTP Error 503`

### Root cause

A fixed ~10 s startup budget that is far shorter than a first launch needs,
combined with a health check that honoured proxy settings for a loopback
address.

### Fix

`desktop/app.py`:

- New `_wait_for_server()` polls `/health` through an opener with an empty
  `ProxyHandler`, so loopback checks never go through a proxy.
- It waits up to `STARTUP_TIMEOUT_S` (default 300 s, override with
  `FORTIS_STARTUP_TIMEOUT`) instead of a fixed ~10 s. It stops early if the
  server thread has died, so a real crash still fails fast.
- It prints progress every 10 s (`Still starting Fortis (20s). The first
  launch downloads the embedding model (~130 MB)...`) so a slow first launch
  does not look hung.

`desktop/tests/test_startup_health.py` (new, 6 tests): plain `urllib` to
127.0.0.1 goes through a proxy and gets 503 (documents the failure mode);
the new check bypasses the proxy; it waits for a slow startup; it gives up
after the timeout; it stops early when the server thread dies; the default
budget is at least 120 s.

Alternatives considered:

- *Only raise the retry count.* Rejected: still a guess at download speed,
  and does not fix the proxy routing.
- *Pre-download the embedding model in `setup.sh` / `setup.ps1`.* Useful,
  but does not help when the cache is cleared or the app is launched
  without setup; possible follow-up.
- *Move framework seeding out of startup into a background task.* Better
  long-term (window opens at once), but a larger change to `core/` with its
  own failure modes (queries before seeding finishes); possible follow-up.
- *Ask users to add 127.0.0.1 to their proxy exceptions.* Not something an
  app can rely on.

### Verification

Original vs fixed launcher, headless mode (Linux, stand-in 503 proxy,
startup delayed to simulate the model download):

| Scenario | Original | Fixed |
|----------|----------|-------|
| 30 s slow startup, no proxy | `failed ... Connection refused` | progress at 10/20/30 s, then `server running` |
| Fast startup, proxy answers 503 | `failed ... HTTP Error 503` | `server running` |
| 30 s slow startup + proxy answers 503 | n/a | progress at 10/20/30 s, then `server running` |
| Full test suite, run twice | 244 passed | 250 passed (244 + 6 new) |

Evidence (macOS):

| Before | After |
|---|---|
| ![](evidence/T-06/T06-first-launch-health-check-503.png) | ![](evidence/T-06/T06-after-first-launch-ok.png) |

Further: [first-launch console log](evidence/T-06/T06-first-launch-console.txt) ·
[urllib uses the system proxy for 127.0.0.1](evidence/T-06/T06-before-urllib-uses-proxy.png) ·
[tests after fix](evidence/T-06/T06-after-tests.png)

### Related note (privacy)

With a system proxy that does not exclude loopback, the app window's own
traffic to `127.0.0.1` (documents, chats, reports) may also pass through
the proxy app. Fortis says everything stays on the machine; users of a
proxy/VPN app should add `127.0.0.1` and `localhost` to its bypass list.
The T-02 fix does not change this.

---

## T-07: Model dialog shows no models for "Chat & analysis"

**Date found / fixed:** 2026-12-12
**Status:** Fixed

### Symptom

The Model dialog shows **"No tiers available for this role."** under
CHAT & ANALYSIS, the main role, on every machine.

### Diagnosis

- The dialog groups tiers by role name (`server/static/index.html`,
  `roleGroups`). The chat group used `roles: ['general']`.
- The tier catalogue (`engine/model_manager.py`, `TIERS`) tags chat tiers
  with `"chat"`; no tier carries `"general"`, so the group was always empty.
- `general` is a different thing: the name of the chat **persona** preset
  (the "General" drop-down next to the message box, `ROLE_PRESETS` in
  `core/rag.py`). The two role vocabularies were mixed up.
- Only one model is active at a time, so picking a chat-capable tier under
  another group (e.g. OSINT / CTI) still worked, which hid the bug.

### Fix

- `server/static/index.html`: the chat group uses `roles: ['chat']`.
- `desktop/tests/test_model_dialog_roles.py` (new, 3 tests) parses
  `roleGroups` from `index.html` and checks it against `TIERS` both ways:
  every dialog group lists at least one tier, the chat group shows the 2B
  and 4B chat tiers, and every role used by a tier appears in some group.

Alternative considered: add `"general"` to the chat tiers' roles. Rejected:
it would tie the model catalogue to the persona vocabulary and keep the two
meanings of "role" mixed.

### Verification

| Check | Before | After |
|---|---|---|
| New tests against the original `index.html` | 3 failed (`dialog groups with no tiers: ['chat']`) | 3 passed |
| Full test suite | 250 passed | 253 passed |
| Model dialog, CHAT & ANALYSIS | "No tiers available for this role." | lists the chat tiers |

Evidence: [before](evidence/T-03/T03-02-model-dialog.png) ·
[after](evidence/T-07/T07-after-model-dialog.png)

## T-08: macOS hardware detection is wrong, and the GPU is never used

**Date found / fixed:** 2026-12-12
**Status:** Fixed

### Symptom

Test machine: Apple M3 Pro, **18 GB** RAM, llama-cpp-python 0.3.38. The
Model dialog reported "Detected: no NVIDIA GPU · **8 GB RAM** → suggested:
2B", the default 4B tier was greyed out ("This tier may not fit this
machine"), and models loaded with `n_gpu_layers=0`.

### Diagnosis

1. **RAM is always 8 GB on macOS.** `engine/hardware.py` `_ram_gb()` reads
   `/proc/meminfo`, which exists only on Linux. On macOS the read fails and
   the function returns its hard-coded fallback, `8.0`.
2. **GPU memory is NVIDIA-only.** `_vram_gb()` only queries NVIDIA, so Apple
   Silicon reports 0 GB, although its GPU shares unified memory. The dialog
   (in the browser) disabled any tier with `min_vram_gb > 0` when VRAM was
   0, so 4B could not be picked, even for CPU use, where RAM is what limits.
3. **The GPU is never used on a Mac.** `engine/llama_engine.py`
   `_auto_gpu_layers()` returned 0 unless CUDA was usable, so llama.cpp ran
   CPU-only. The installed wheel does support Metal:
   `llama_cpp.llama_supports_gpu_offload()` is `True` and it reports
   `GPU name: MTL0 (Apple M3 Pro)`.

### Fix

`engine/hardware.py`:

- `_ram_gb()` reads `sysctl -n hw.memsize` on macOS, then falls back to
  `os.sysconf` before the 8 GB default.
- `Hardware` gains `metal` (Apple Silicon + Metal-capable llama.cpp build,
  `can_use_metal()`) and `gpu_mem_gb`: NVIDIA VRAM, else 66 % of unified
  memory on Apple Silicon (`METAL_GPU_MEM_FRACTION`), else 0.
- `tier_fits()` decides whether a tier can run: GPU memory covers
  `min_vram_gb`, or RAM covers model + KV cache (35 %) + 4 GB reserve for
  CPU-only use. `suggest_tiers()` uses `gpu_mem_gb`.

`engine/model_manager.py` / `server/app.py`: `tier_status()` returns a
server-side `fits` per tier; `server/static/index.html` uses it (older
servers fall back to the old rule) and shows "Apple GPU (Metal, ~N GB of
unified memory)" and "all layers offloaded (Metal)".

`engine/llama_engine.py`: `_auto_gpu_layers()` sizes offload from the
Metal budget when CUDA is absent; `_backend_wheel()` reports `metal`; a
failed Metal load steps down the existing ladder to CPU (Metal errors are
generic, e.g. "Failed to load model from file", not CUDA OOM text).

**Exit crash found while verifying.** With the model on Metal, closing the
app aborted (`evidence/T-08/T08-05-exit-abort-before.log`):

```
Exception ignored in: <function Llama.__del__ ...>
TypeError: 'NoneType' object is not callable
ggml-metal-device.m:1041: GGML_ASSERT([rsets->data count] == 0) failed
zsh: abort      bash setup.sh
```

The model was only freed by `Llama.__del__` during interpreter teardown,
when module globals were already gone, so its GPU buffers were never
released and llama.cpp's Metal backend asserted at exit. Fix: new
`llama_engine.close_model()` (idempotent, never raises, gives up on the
lock after 5 s) called from the launcher's `_shutdown_server()`, i.e. while
the interpreter is fully alive. Before T-08 the model never touched Metal,
so the crash could not happen; it is a consequence of enabling the GPU.

Tests: `desktop/tests/test_macos_hardware.py` (14) and
`test_shutdown_frees_model.py` (5). `conftest.py` pins `can_use_metal` to
False by default so the suite gives the same result on a Metal Mac as on
Linux (same principle as T-01); two contract tests were updated for the new
`metal` / `gpu_mem_gb` fields and the `metal` backend value. The new
hardware tests cannot even import against the original code (`tier_fits`
did not exist).

Alternatives considered:

- *Lower `min_vram_gb` for 4B.* Rejected: hides the problem and would let
  4B through on 8 GB machines without a GPU.
- *Use Metal's real `recommendedMaxWorkingSetSize`.* More accurate (llama.cpp
  reports 14302 MB = 78 % of 18 GB here), but it is only printed by
  llama.cpp's Metal init, not exposed through llama-cpp-python. The 66 %
  estimate is conservative.

### Verification

| Check | Before | After |
|---|---|---|
| Dialog hardware line | "no NVIDIA GPU · 8 GB RAM → suggested: 2b" | "Apple GPU (Metal, ~11.9 GB of unified memory) · 18 GB RAM" |
| 4B tier | greyed out | selectable (all tiers fit) |
| `n_gpu_layers` at load | 0 | 999 (all layers on Metal) |
| In-app load, 2B | `Model ready in 5.7s` | `Model ready in 0.7s` |
| In-app load, 4B | could not be selected | `Model ready in 0.4–0.6s` |
| Closing the app after a Metal chat | abort (`GGML_ASSERT`) | clean exit, no errors |
| Test suite | 253 passed | 272 passed (twice) |

Generation speed, `tools/bench_gpu_offload.py` (new): same prompt, 160 max
tokens, median of 3 runs after a warm-up, n_ctx 4096:

| Model | n_gpu_layers | Load (s) | Answer (s) | Tokens/s |
|---|---|---|---|---|
| Qwen3.5 2B Q4_K_M | 0 (CPU) | 1.6 | 1.25 | 62.4 |
| Qwen3.5 2B Q4_K_M | 999 (Metal) | 0.2 | 0.93 | 75.5 |
| Qwen3.5 4B Q4_K_M | 0 (CPU) | 3.9 | 4.23 | 24.6 |
| Qwen3.5 4B Q4_K_M | 999 (Metal) | 0.3 | 4.16 | 29.8 |

### Interpretation and limits

- The main user-facing gain is **access to the larger model**: before, an
  18 GB Mac was steered to 2B; now 4B (or larger) is usable, which matters
  for the answer-quality problems recorded under T-03.
- Load time drops 8–13x. Token generation is only **~1.2x faster** on
  Metal: the M3 Pro CPU is already fast for small models, and this
  benchmark uses a short prompt, so it mostly measures token-by-token
  generation. Real Fortis prompts include several thousand tokens of
  retrieved framework text, where GPU prompt processing should matter more;
  that is not measured yet (planned as a latency metric in Stage 2).
- With `gpu_mem_gb` ≈ 11.9 GB the suggestion matrix now recommends Llama
  3.1 8B for chat. That follows the existing ≥ 5.5 GB rule; the tier's
  label ("RTX 4050-class") reads oddly on a Mac.
- `n_threads=12` counts the M3 Pro's efficiency cores; tuning threads is a
  possible follow-up, not done here.

Evidence: [dialog, 4B selectable](evidence/T-08/T08-02-model-dialog.png) ·
[dialog header, 18 GB + Metal](evidence/T-08/T08-02b-model-dialog-header.png) ·
[chat on Metal](evidence/T-08/T08-03-chat-on-metal.png) ·
[bench 2B](evidence/T-08/T08-01-bench-2b.png) ·
[bench 4B](evidence/T-08/T08-04-bench-4b.png) ·
[exit abort, before](evidence/T-08/T08-05-exit-abort-before.log) ·
[clean exit, after (log)](evidence/T-08/T08-06-exit-clean-after.log) ·
[clean exit, after](evidence/T-08/T08-06-exit-clean-after.png) ·
before: [dialog](evidence/T-03/T03-02-model-dialog.png),
[CPU-only load](evidence/T-03/T03-04-first-answer.png)

## T-09: Setup re-runs mark every machine as "CUDA verified"

**Date found / fixed:** 2026-12-21 / 2026-12-22
**Status:** Fixed

### Symptom

Both Stage 2 baseline runs recorded `backend_wheel: "cuda"` in `run.json`
on the Apple M3 Pro, which has no NVIDIA GPU; the models actually ran on
Metal (`n_gpu_layers=999`). The repo folder contained `.llama-cuda-ok`,
created on 2026-12-06, the day of the first `setup.sh` run.

### Diagnosis

`.llama-cuda-ok` is meant to say "the installed llama.cpp wheel was verified
to offload to an NVIDIA GPU". `engine/llama_engine.py` `_backend_wheel()`
reports `cuda` whenever it exists, and `engine/hardware.py` `can_use_cuda()`
needs it (plus NVIDIA VRAM) before offloading with CUDA.

- First run (`llama_cpp` not yet installed): the marker is written only
  after an NVIDIA check, as intended.
- **Every later run** (`llama_cpp` already importable) took the other
  branch: `setup.sh` ran `[ -f "$MARKER" ] || touch "$MARKER"`, and
  `setup.ps1` the PowerShell equivalent, with no check at all.

So from the second run on, every machine claimed a verified CUDA wheel. On a
Mac this only mislabels the status (`can_use_cuda()` still needs NVIDIA
VRAM). On an NVIDIA machine where the CUDA wheel had failed and the CPU wheel
was installed, Fortis would believe it had CUDA and request GPU layers that
the CPU build ignores, while the UI reported "offloaded (CUDA)".

### Fix

- `setup.sh` / `setup.ps1`: the marker is decided on **every** run from the
  installed wheel. It is created only when an NVIDIA GPU is visible
  (`nvidia-smi -L`), and (Linux) `libcuda` loads, and
  `llama_cpp.llama_supports_gpu_offload()` is true; otherwise any stale
  marker is removed. The unconditional `touch` on re-runs is gone.
- `_backend_wheel()` reports `cuda` only if the marker exists **and** an
  NVIDIA GPU is present, so a stale marker can no longer mislabel a Mac.
  `test_hardware_offload.py::test_backend_wheel_variants` covers the stale
  marker case (falls back to `metal` / `cpu`).

### Verification

The `setup.sh` marker block was run in isolation with a fake `nvidia-smi`
and a fake interpreter:

| Situation | Marker before | Marker after |
|---|---|---|
| Mac re-run (no `nvidia-smi`), stale marker | yes | removed |
| NVIDIA GPU, CPU-only wheel, stale marker | yes | removed |
| NVIDIA GPU, CUDA wheel, no marker | no | created |
| NVIDIA GPU, CUDA wheel, marker present | yes | kept |

Full test suite: 288 passed. On the Mac, re-running `setup.sh` removed the
stale marker and `/api/model/status` reports `backend_wheel: "metal"`
(evidence below). `setup.ps1` was changed the same way but not run on
Windows.

Evidence: [marker removed, status metal](evidence/T-09/T09-after-status-metal.png)

---

## T-10: The old model keeps answering after another one is picked

**Date found / fixed:** 2026-12-26
**Status:** Fixed

### Symptom

An evaluation run started with 2B selected ended with "selected
Qwen3.5-2B-Q4_K_M.gguf but the engine had Qwen3.5-4B-Q4_K_M.gguf loaded".
The dialog showed 2B as the active model during the whole run.

### Diagnosis

- Generation speed identified the model that really answered: about 110
  characters/s in this run, the same as 4B. Confirmed 2B runs reach 210 to
  260.
- `tier_status()` in `engine/model_manager.py` decided whether a tier is
  downloaded with `all(m in name for m in info["match"])`. For 2B the
  patterns are `["-2b", "_2b"]`. These are alternatives, and no file name
  contains both, so 2B and 4B always counted as *not downloaded*.
- Picking such a tier therefore started a download. The file was already
  there, so this finished quickly and called `set_selection()`, but unlike
  the normal route it never unloaded the current model.
- `ensure_loaded()` only loads when no model is in memory, so the old model
  went on answering under the new name.

Reproduced without a real model by calling the same endpoints: selected 2B,
loaded 4B.

### Root cause

`all()` used where `any()` was meant (present in upstream `20dfe52`), and an
engine that trusted every caller to unload the model after a change.

### Fix

- `is_tier_file()` matches any of a tier's patterns; it is now used by the
  dialog status and by the "already downloaded" check, which was also case
  sensitive.
- `ensure_loaded()` compares the loaded file with the selected one before
  every answer and reloads if they differ, whichever route changed it.
- Both evaluation runners check the loaded model after the first answer and
  stop if it is not the selected one.

### Verification

`test_model_switch.py` adds 6 tests; 3 of them fail on the old code. Full
suite: 434 passed.

### Effect on earlier results

- The first E-03 run labelled 2B was a second 4B run and has been relabelled.
- The 2026-12-22 run meant for 4B that ran on 2B (T-10 in the other
  direction) had already been relabelled as a 2B repeat.
- The 2026-12-21 **2B baseline with prompt v1** ran at 135 characters/s,
  like 4B (129) and unlike 2B, so it was almost certainly answered by 4B. It
  predates the check of the loaded model. The repeat on a confirmed 2B ran at
  266 characters/s and scored lower (62% correct, not 79%), so the E-01
  tables were corrected.

On the Mac after the fix, 2B was picked while 4B was loaded, without a
restart, and 2B answered the whole run (`loaded_model_after_run` in
`evaluation/snort_results/20261226-221028_qwen3.5-2b-v2/run.json`; 196
characters/s, against 130 for 4B on the same tasks).

Evidence: [2B selected, 4B answered](evidence/T-10/T-10-01-2b-selected-4b-answered.png)

---

## Entry template

```
## T-NN: <title>
**Date found / fixed:**
**Status:** Open | Fixed (commit <sha>)

### Symptom
### Reproduction
### Diagnosis
### Root cause
### Fix (and alternatives considered)
### Verification
```
