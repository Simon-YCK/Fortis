"""
Tests for E-01 (Stage 3): the v2 chat prompt layout.

Stage 2 baseline: ~50 % of answers presented Fortis's retrieved framework
entries as the user's own words ("the framework references you provided"),
because v1 put the retrieved text inside the user turn and ended it with
"using the framework references above". v2 moves retrieved material into the
system message, labelled as Fortis's own retrieval, and sends the user's
words unchanged.
"""
import pytest

from core import config, rag, vectorstore


@pytest.fixture
def version(monkeypatch):
    def _set(v):
        monkeypatch.setattr(config.settings, "prompt_version", v)
        monkeypatch.setattr(config.settings, "rag_level", "basic")
    return _set


def _fake_hits(monkeypatch, user=(), frameworks=()):
    monkeypatch.setattr(rag, "_retrieve", lambda eid, q: (list(user), list(frameworks)))


FW = [{"text": "Information Input Validation", "metadata": {
    "framework": "NIST_800-53", "control_id": "SI-10", "version": "rev5"}}]
DOC = [{"text": "PermitRootLogin yes", "metadata": {"filename": "sshd_config", "chunk_index": 0}}]


def test_v2_user_turn_is_exactly_what_the_user_wrote(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch, frameworks=FW)
    msgs = rag.build_chat_messages("e", "What is an IDS?", [])
    assert msgs[-1] == {"role": "user", "content": "What is an IDS?"}
    assert "SI-10" not in msgs[-1]["content"]


def test_v2_retrieved_material_is_in_system_and_labelled_as_fortis_own(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch, frameworks=FW)
    system = rag.build_chat_messages("e", "q", [])[0]["content"]
    assert "NOT written or sent by the user" in system
    assert "Never say the user provided" in system
    assert "[NIST_800-53 SI-10 (rev5)] Information Input Validation" in system
    assert "framework references above" not in system


def test_v2_no_matching_upload_is_neutral_not_a_user_statement(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch, frameworks=FW)
    system = rag.build_chat_messages("e", "q", [])[0]["content"]
    assert "No uploaded documents matched this query" not in system
    assert "no uploaded file in this engagement matches" in system


def test_v2_uploaded_documents_are_still_attributed_to_the_user(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch, user=DOC)
    system = rag.build_chat_messages("e", "q", [])[0]["content"]
    assert "documents the user uploaded" in system
    assert "[sshd_config — chunk 0]\nPermitRootLogin yes" in system


def test_only_one_system_message_at_the_start_even_with_history(version, monkeypatch):
    """Qwen-style chat templates accept a single system message at index 0."""
    _fake_hits(monkeypatch, frameworks=FW)
    history = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}]
    for v in rag.PROMPT_VERSIONS:
        version(v)
        msgs = rag.build_chat_messages("e", "q", history)
        assert [m["role"] for m in msgs] == ["system", "user", "assistant", "user"], v


def test_v2_context_moves_material_but_keeps_the_v1_persona(version, monkeypatch):
    version("v2-context")
    _fake_hits(monkeypatch, frameworks=FW)
    msgs = rag.build_chat_messages("e", "q", [])
    assert msgs[0]["content"].startswith(rag.SYSTEM_PERSONA)
    assert "NOT written or sent by the user" in msgs[0]["content"]
    assert msgs[-1]["content"] == "q"


def test_v1_is_unchanged(version, monkeypatch):
    version("v1")
    _fake_hits(monkeypatch, frameworks=FW)
    msgs = rag.build_chat_messages("e", "q", [])
    assert msgs[0]["content"] == rag.SYSTEM_PERSONA
    assert "=== Client question ===\nq" in msgs[-1]["content"]
    assert "using the framework references above" in msgs[-1]["content"]
    assert "=== No uploaded documents matched this query ===" in msgs[-1]["content"]


def test_unknown_version_falls_back_to_v2(version):
    version("v9")
    assert rag.prompt_version() == "v2"


def test_role_preset_still_applied_in_v2(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch)
    system = rag.build_chat_messages("e", "q", [], role="grc")[0]["content"]
    assert system.startswith(rag.SYSTEM_PERSONA_V2)
    assert rag.ROLE_PRESETS["grc"] in system


def test_v2_persona_targets_the_baseline_failures():
    p = rag.SYSTEM_PERSONA_V2
    assert "always tie advice to a named control" not in p
    assert "never force a mapping" in p
    assert "Follow the length and format the user asks for" in p
    assert "Only when the user asks you to do one of these" in p
    assert "Never state values that could only come from a file" in p


def test_retrieval_query_still_drives_retrieval_in_v2(version, monkeypatch):
    version("v2")
    vectorstore.add_user_document_chunks(
        "rq2-eng", "notes.txt", ["To debug standalone q flows, use zzretrqv2marker for tracing."])
    msgs = rag.build_chat_messages("rq2-eng", "msg", [], retrieval_query="standalone q")
    assert "zzretrqv2marker" in msgs[0]["content"]
    assert msgs[-1]["content"] == "msg"


def test_status_endpoint_reports_prompt_version(version):
    from fastapi.testclient import TestClient
    from server.app import app as server_app

    version("v2-context")
    body = TestClient(server_app).get("/api/model/status").json()
    assert body["prompt_version"] == "v2-context"
    assert "loaded_model" in body


def test_bogus_role_adds_no_preset_in_v2(version, monkeypatch):
    version("v2")
    _fake_hits(monkeypatch)
    system = rag.build_chat_messages("e", "q", [], role="bogus")[0]["content"]
    assert system.startswith(rag.SYSTEM_PERSONA_V2)
    assert not any(p in system for p in rag.ROLE_PRESETS.values())
