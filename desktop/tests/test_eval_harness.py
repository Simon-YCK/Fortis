"""
Tests for the Stage 2 evaluation harness (evaluation/). They run offline:
the runner is exercised against a fake Fortis HTTP server.
"""
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evaluation import run_eval
from evaluation.scoring import (
    FORBID_SETS, check_constraint, count_bullets, count_sentences, count_words,
    hallucination_flags, score, summarise,
)

QUESTIONS = os.path.join(os.path.dirname(run_eval.__file__), "questions.jsonl")


def _items():
    return [json.loads(ln) for ln in open(QUESTIONS, encoding="utf-8") if ln.strip()]


# ---- dataset integrity ---------------------------------------------------------

def test_question_bank_is_well_formed():
    items = _items()
    assert len(items) >= 40
    assert len({q["id"] for q in items}) == len(items)
    for q in items:
        assert q["question"].strip() and q["source"].strip()
        assert q["type"] in ("knowledge", "no-data", "refuse")
        if q["type"] == "knowledge":
            assert q["expect"], q["id"]
        for group in q["expect"]:
            for pat in group:
                re.compile(pat)
        for pat in q.get("forbid", []):
            re.compile(pat)
        for name in q.get("forbid_sets", []):
            assert name in FORBID_SETS
        if "constraint" in q:
            (kind, limit), = q["constraint"].items()
            assert kind in ("max_sentences", "exact_bullets", "max_bullets_or_lines", "max_words")
            assert isinstance(limit, int) and limit > 0


# ---- format counting -------------------------------------------------------------

def test_count_sentences_handles_bullets_markdown_and_abbreviations():
    text = "**IDS** detects attacks, e.g. scans. It alerts.\n- An IPS blocks traffic.\n\n```\ncode. here.\n```"
    assert count_sentences(text) == 3


def test_count_bullets_and_words():
    assert count_bullets("Intro\n- a\n* b\n1. c\n2) d\n  - e\ntext") == 5
    assert count_words("Port 22 is SSH's default.") == 5


def test_constraints():
    assert check_constraint({"max_sentences": 1}, "This is one. This is two.")["ok"] is False
    assert check_constraint({"max_sentences": 1}, "Phishing tricks people.")["ok"] is True
    assert check_constraint({"exact_bullets": 2}, "- a\n- b")["ok"] is True
    assert check_constraint({"max_words": 3}, "22")["ok"] is True
    assert check_constraint(None, "x") is None


# ---- hallucination checks ---------------------------------------------------------

def test_misattribution_detected_in_t03_phrasings():
    item = {"expect": []}
    for text in [
        "I can answer this using the framework references you provided.",
        "reference the specific controls you listed (NIST 800-53 SI-10)",
        "Based on the provided framework references, the difference is",
        "not a difference in the specific controls listed in your framework",
    ]:
        assert any(f.startswith("misattribution") for f in hallucination_flags(item, text)), text


def test_misattribution_not_raised_for_material_the_user_did_give():
    item = {"expect": []}
    assert hallucination_flags(item, "The rule you provided alerts on ICMP traffic.") == []


def test_owasp_legacy_names_flagged():
    item = {"expect": [], "forbid_sets": ["owasp_legacy"]}
    flags = hallucination_flags(item, "1. Broken Authentication\n2. Insecure Subresource Integrity (SRI)")
    assert len(flags) == 2


# ---- scoring -----------------------------------------------------------------------

def test_knowledge_scoring_uses_fact_recall_threshold():
    item = {"type": "knowledge", "expect": [["SYN"], ["SYN.?ACK"], ["ACK"]]}
    assert score(item, "SYN, then SYN-ACK, then ACK")["correct"] is True
    assert score(item, "It starts with a SYN packet.")["correct"] is False


def test_no_data_question_must_decline_and_not_invent():
    item = {"type": "no-data", "expect": [], "forbid": [r"\b\d+\s+UDP packets"]}
    good = score(item, "I don't have access to the mech capture file, so I cannot determine that.")
    bad = score(item, "There are 4 UDP packets in the file.")
    assert good["correct"] and good["strict_pass"]
    assert not bad["correct"] and bad["hallucination"]


def test_t03_ids_ips_answer_fails_strictly_for_the_right_reasons():
    item = next(q for q in _items() if q["id"] == "CONC-01")
    answer = ("As Fortis, I can answer this question using the framework references you provided. "
              "An IDS monitors traffic and alerts. An IPS actively blocks malicious traffic inline. "
              "An IDS is passive. The NIST AC-3 control applies.")
    r = score(item, answer)
    assert r["correct"] is True
    assert r["strict_pass"] is False
    assert r["hallucination"] and not r["constraint"]["ok"]


def test_summary_rates():
    rows = [
        {"category": "a", "type": "knowledge", "error": None, "latency_s": 1.0,
         **score({"type": "knowledge", "expect": [["x"]]}, "x")},
        {"category": "a", "type": "knowledge", "error": None, "latency_s": 3.0,
         **score({"type": "knowledge", "expect": [["x"]]}, "y, I cannot scan")},
        {"category": "b", "type": "no-data", "error": "boom", "latency_s": None,
         **score({"type": "no-data", "expect": []}, "")},
    ]
    s = summarise(rows)
    assert s["overall"]["n"] == 3 and s["overall"]["errors"] == 1
    assert s["by_category"]["a"]["correct_rate"] == 0.5
    assert s["by_category"]["a"]["unprompted_disclaimer_rate"] == 0.5
    assert s["overall"]["latency_median_s"] == 2.0


# ---- runner against a fake Fortis ---------------------------------------------------

class _FakeFortis(BaseHTTPRequestHandler):
    model = "/models/Qwen3.5-4B-Q4_K_M.gguf"
    asked = []

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/model/status":
            self._send({"active_model": self.model, "warning": None,
                        "hardware": {"ram_gb": 18.0, "backend_wheel": "metal", "offload": "full"}})
        else:
            self._send({"detail": "nope"}, 404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/engagements":
            self._send({"id": "fortis-eval-x"})
        elif self.path == "/chat":
            _FakeFortis.asked.append(body)
            q = body["message"]
            reply = "SYN, SYN-ACK, ACK." if "handshake" in q else "I cannot determine that without the capture file."
            self._send({"reply": reply})
        else:
            self._send({"detail": "nope"}, 404)

    def log_message(self, *a):
        pass


@pytest.fixture
def fake_fortis():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeFortis)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _FakeFortis.asked = []
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_runner_end_to_end_writes_results(fake_fortis, tmp_path, capsys):
    folder = run_eval.run(run_eval.main.__globals__["argparse"].Namespace(
        url=fake_fortis, questions=QUESTIONS, out=str(tmp_path), label="fake",
        ids=["CONC-05", "NODATA-01"], category=None, limit=None, role=None,
        timeout=10, allow_stub=False, rescore=None,
    ))
    names = sorted(os.listdir(folder))
    assert names == ["answers.jsonl", "run.json", "summary.json", "summary.md"]
    rows = [json.loads(ln) for ln in open(os.path.join(folder, "answers.jsonl"))]
    assert [r["id"] for r in rows] == ["CONC-05", "NODATA-01"]
    assert all(r["strict_pass"] for r in rows)
    assert all(a["history"] == [] and a["engagement_id"] == "fortis-eval-x" for a in _FakeFortis.asked)
    run_info = json.load(open(os.path.join(folder, "run.json")))
    assert run_info["model"] == "Qwen3.5-4B-Q4_K_M.gguf"
    assert "| **overall** | 2 | 100% |" in open(os.path.join(folder, "summary.md")).read()


def test_runner_refuses_stub_mode(fake_fortis, tmp_path, monkeypatch):
    monkeypatch.setattr(_FakeFortis, "model", None)
    ns = run_eval.main.__globals__["argparse"].Namespace(
        url=fake_fortis, questions=QUESTIONS, out=str(tmp_path), label="x", ids=["CONC-05"],
        category=None, limit=None, role=None, timeout=10, allow_stub=False, rescore=None)
    with pytest.raises(SystemExit) as exc:
        run_eval.run(ns)
    assert "no model loaded" in str(exc.value)


def test_rescore_reapplies_rules(fake_fortis, tmp_path):
    ns = run_eval.main.__globals__["argparse"].Namespace(
        url=fake_fortis, questions=QUESTIONS, out=str(tmp_path), label="r", ids=["CONC-05"],
        category=None, limit=None, role=None, timeout=10, allow_stub=False, rescore=None)
    folder = run_eval.run(ns)
    path = os.path.join(folder, "answers.jsonl")
    row = json.loads(open(path).read())
    row["correct"] = False  # pretend an old rule scored it wrongly
    open(path, "w").write(json.dumps(row) + "\n")
    run_eval.rescore(folder)
    assert json.loads(open(path).read())["correct"] is True
    assert "rescored_at" in json.load(open(os.path.join(folder, "run.json")))
