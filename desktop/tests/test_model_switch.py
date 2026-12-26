"""
T-10: picking another model must change the model that answers.

`tier_status` required *all* file-name patterns of a tier ("-2b" and "_2b")
instead of any, so 2B and 4B were always shown as "not downloaded". Picking
one went through the download path, which changed the selection but left the
old model loaded, and that model kept answering under the new name.
"""
import os

import pytest
from fastapi.testclient import TestClient

import engine.llama_engine as le
import engine.model_manager as mm
from core.config import settings
from server.app import app as server_app


@pytest.fixture
def two_models(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "models_dir", str(tmp_path))
    monkeypatch.setattr(mm, "_STATE_FILE", str(tmp_path / "active_model.json"))
    monkeypatch.delenv("FORTIS_MODEL_PATH", raising=False)
    paths = {}
    for tier in ("2B", "4B"):
        p = tmp_path / f"Qwen3.5-{tier}-Q4_K_M.gguf"
        p.write_bytes(b"x")
        paths[tier] = str(p)
    # A model "loads" instantly and remembers its file.
    monkeypatch.setattr(le, "_load_sync", lambda: le._STATE.update(model=object(), path=le.current_model_path()))
    saved = dict(le._STATE)
    le._STATE.update(model=None, path=None, error=None, offload_level=None)
    yield paths
    le._STATE.clear()
    le._STATE.update(saved)


def test_downloaded_tiers_are_recognised(two_models):
    status = mm.tier_status()
    assert status["2b"]["downloaded"] and status["4b"]["downloaded"]
    assert not status["0.8b"]["downloaded"] and not status["3b-llama"]["downloaded"]


def test_every_tier_recognises_its_own_file_only():
    names = {"0.8b": "Qwen3.5-0.8B-Q4_K_M.gguf", "2b": "Qwen3.5-2B-Q4_K_M.gguf", "4b": "Qwen3.5-4B-Q4_K_M.gguf",
             "3b-llama": "Llama-3.2-3B-Instruct-Q4_K_M.gguf", "8b-llama": "Llama-3.1-8B-Instruct-Q3_K_M.gguf"}
    for tier, name in names.items():
        assert [t for t in names if mm.is_tier_file(t, name)] == [tier]


@pytest.mark.parametrize("route", ["select", "download"])
def test_switching_changes_the_loaded_model(two_models, route):
    mm.set_selection(two_models["4B"])
    le.ensure_loaded()
    assert le._STATE["path"] == two_models["4B"]
    with TestClient(server_app) as c:
        if route == "select":
            assert c.post("/api/model/select", json={"tier": "2b"}).status_code == 200
        else:
            assert c.post("/api/model/download/2b").json()["status"] == "already_downloaded"
        le.ensure_loaded()
        body = c.get("/api/model/status").json()
    assert os.path.basename(body["active_model"]) == body["loaded_model"] == "Qwen3.5-2B-Q4_K_M.gguf"


def test_same_selection_does_not_reload(two_models):
    mm.set_selection(two_models["4B"])
    le.ensure_loaded()
    first = le._STATE["model"]
    le.ensure_loaded()
    assert le._STATE["model"] is first


def test_eval_runner_notices_the_wrong_model():
    from evaluation.run_eval import wrong_model

    class Client:
        def __init__(self, loaded):
            self.loaded = loaded

        def model_status(self):
            return {"loaded_model": self.loaded}

    assert wrong_model(Client("Qwen3.5-4B-Q4_K_M.gguf"), "Qwen3.5-2B-Q4_K_M.gguf") == "Qwen3.5-4B-Q4_K_M.gguf"
    assert wrong_model(Client("Qwen3.5-2B-Q4_K_M.gguf"), "Qwen3.5-2B-Q4_K_M.gguf") is None
