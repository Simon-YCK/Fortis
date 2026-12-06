# Fortis Troubleshooting Log

Running record of deployment faults found while making Fortis operational
(CW2 Stage 1), how each was diagnosed, and how it was resolved. Newest
entries are added at the bottom. Each entry links to the commit that fixes it.

**Baseline:** upstream `kenobicjj/Fortis` @ `20dfe52`
("Fix UnboundLocalError crash in every llama-backend chat call").

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| T-01 | Setup aborts on a fresh clone: self-test depends on a downloaded model | Critical (blocks deployment) | **Fixed** |
| T-02 | Local API has no auth and allows any CORS origin | High (security) | Open |
| T-03 | Qwen3.5 GGUFs may not load with the prebuilt llama-cpp-python wheel | High (blocks inference) | Open, needs testing on target machine |
| T-04 | Stale / inconsistent docs and config | Low | Open |
| T-05 | Thin MITRE ATT&CK seed corpus | Medium (answer quality) | Open, candidate enhancement |
| T-06 | First launch shows "Server Failed to Start" (HTTP 503) | High (blocks first launch) | **Fixed** |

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
[5 consecutive runs](evidence/T-01/07c-after-5-consecutive-runs.png)

---

## T-02: Local API has no auth and allows any CORS origin

**Status:** Open

- `core/main.py` sets `CORSMiddleware(allow_origins=["*"])`; no route uses
  authentication. The server listens on a fixed port (`127.0.0.1:8757`).
- Verified: a request carrying `Origin: https://evil.example` to
  `GET /engagements` returns `200` with `access-control-allow-origin: *`.
- Impact: while Fortis is running, any web page open in the user's browser
  can read engagements and chat history and call the upload, chat and report
  endpoints, which is a confidentiality issue for client documents.
- Fix direction: restrict CORS to the app's own origin and add a per-launch
  token shared between the desktop shell and the API.

## T-03: Qwen3.5 GGUFs may not load with the prebuilt llama-cpp-python wheel

**Status:** Open, needs testing on the target machine

- The default tiers use Qwen3.5 GGUFs (architecture `qwen35`). Older
  llama.cpp builds fail with `unknown model architecture: 'qwen35'`.
- The setup scripts install whichever prebuilt wheel the llama-cpp-python
  index offers for the local Python version; its bundled llama.cpp may
  predate `qwen35` support.
- To test: download the 4B tier and send a first chat message. If it fails,
  record the exact error here, then try a newer wheel or a non-Qwen3.5 tier
  (e.g. `3b-llama`).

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
Tracked together with T-02.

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
