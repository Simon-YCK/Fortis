"""
Sets environment variables BEFORE the app package is imported anywhere, since
app/config.py reads them at module-import time. This lets the full backend
(FastAPI routes, SQLite store, Chroma vector store, ingestion, report
rendering) run in tests with no GPU, no Ollama, and no network access to
Hugging Face:

- EMBEDDING_BACKEND=hash-stub: deterministic offline pseudo-embeddings
  (see app/embeddings.py) instead of downloading sentence-transformers
  weights. Not semantically meaningful, but exercises the full Chroma
  add/query code path.
- RAG_LEVEL=standard / RERANK_BACKEND=none: the standard tier exercises the
  hybrid BM25 path (hash-stub embeddings are not semantically meaningful,
  but BM25 keyword scoring is) and RERANK_BACKEND=none keeps the
  cross-encoder reranker offline.
- HIERARCHICAL_THRESHOLD_TOKENS / MAP_BATCH_TOKENS are set low so tests can
  trigger the map-reduce analysis path with small fixtures instead of
  needing genuinely huge documents.
- The LLM itself (core.routers.chat.chat, core.analysis.chat, ...) is
  monkeypatched per-test, not stubbed here, since different tests need
  different canned responses.

Hermetic model state (fix for fresh-clone self-test failures):

- FORTIS_DATA_DIR / FORTIS_MODELS_DIR point at the temp dir, so the suite
  never reads the developer's real models folder (%APPDATA%\\Fortis or
  ~/.local/share/Fortis). Previously, whether a GGUF happened to be
  downloaded there decided if engine._resolve() returned "llama" or "stub",
  so 10 report tests passed on a machine with a model and failed on a fresh
  clone - which made setup.sh / setup.ps1 abort before launching the app.
  Worse, test_tiers_roles.py calls set_selection() / POST /api/model/select,
  which wrote active_model.json into that real folder pointing at a fake
  GGUF in a temp dir: the first run failed, every later run passed, and the
  real app was left "selecting" a fake model.
- FORTIS_LLM_BACKEND is forced to "auto" so a globally exported
  FORTIS_LLM_BACKEND=stub (as the README suggests for running without
  llama-cpp-python) cannot leak into the suite either.
- The autouse fixture `simulated_loaded_model` makes the engine resolve to
  "llama" by default: the suite tests the app as it behaves with a model
  loaded (LLM calls are monkeypatched per test). Tests of the placeholder
  report gate opt back into stub mode explicitly by monkeypatching
  core.report_intent.is_stub_backend / core.routers.report._is_stub_backend.
"""
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="fortis-test-")

os.environ["FORTIS_DATA_DIR"] = _tmp
os.environ["FORTIS_MODELS_DIR"] = os.path.join(_tmp, "models")
os.environ["FORTIS_LLM_BACKEND"] = "auto"
os.environ["EMBEDDING_BACKEND"] = "hash-stub"
os.environ["DB_PATH"] = os.path.join(_tmp, "engagements.sqlite3")
os.environ["CHROMA_PERSIST_DIR"] = os.path.join(_tmp, "chroma")
os.environ["UPLOAD_DIR"] = os.path.join(_tmp, "uploads")
os.environ["REPORT_DIR"] = os.path.join(_tmp, "reports")
# Starlette's TestClient sends "Host: testserver". The T-02 guard
# (core/security.py) only answers loopback hosts, so allow that one test
# host name here; test_local_origin_guard.py uses real 127.0.0.1 hosts.
os.environ["FORTIS_ALLOWED_HOSTS"] = "testserver"
os.environ["OLLAMA_BASE_URL"] = "http://127.0.0.1:1"  # deliberately unreachable
os.environ["HIERARCHICAL_THRESHOLD_TOKENS"] = "200"
os.environ["MAP_BATCH_TOKENS"] = "80"
os.environ["RAG_LEVEL"] = "standard"
os.environ["RERANK_BACKEND"] = "none"

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def simulated_loaded_model(monkeypatch):
    """Deterministic default: behave as if a model is loaded, independent of
    what is (or is not) downloaded on the machine running the tests."""
    import engine

    def _resolve_with_model_present() -> str:
        # An explicit engine.set_backend(...) in a test still wins; only the
        # "auto" path (which looks at the models folder) is pinned.
        active = engine.get_backend()
        return active if active != "auto" else "llama"

    monkeypatch.setattr(engine, "_resolve", _resolve_with_model_present)
    yield


@pytest.fixture(autouse=True)
def no_metal_by_default(monkeypatch):
    """Deterministic default: no Metal GPU, so GPU-offload and tier-fit tests
    give the same result on an Apple Silicon Mac as on Linux CI. Tests of the
    Metal path (test_macos_hardware.py) opt in explicitly."""
    monkeypatch.setattr("engine.hardware.can_use_metal", lambda: False)
    yield
