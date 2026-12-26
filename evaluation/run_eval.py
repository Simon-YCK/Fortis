"""
Fortis knowledge-validation harness (CW2 Stage 2).

Sends every question in evaluation/questions.jsonl to a running Fortis
through its HTTP API (POST /chat, one fresh question at a time, no history),
scores each answer with evaluation/scoring.py and writes a results folder:

    evaluation/results/<timestamp>_<label>/
        run.json        model, hardware, settings, timing
        answers.jsonl   one line per question: answer, latency, scores
        summary.json    rates overall and per category
        summary.md      the same as tables, plus every failure

Start Fortis first (bash setup.sh, or `python -m server.app` for headless),
pick the model in the Model dialog, then:

    .venv/bin/python -m evaluation.run_eval --label qwen3.5-4b-metal --expect-model 4B
    .venv/bin/python -m evaluation.run_eval --label quick --category owasp --limit 3
    .venv/bin/python -m evaluation.run_eval --rescore evaluation/results/<folder>

--rescore re-applies the current scoring rules and question definitions to
saved answers without asking the model again (use it after correcting a
rule, and say so in the report).
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation.scoring import score, summarise  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_QUESTIONS = os.path.join(HERE, "questions.jsonl")
DEFAULT_OUT = os.path.join(HERE, "results")

# Loopback calls must not go through a system/VPN proxy (see T-06).
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class FortisClient:
    def __init__(self, base_url: str, timeout: float = 600.0):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    def _req(self, method: str, path: str, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"} if data else {},
        )
        with _OPENER.open(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode() or "null")

    def model_status(self):
        return self._req("GET", "/api/model/status")

    def create_engagement(self, client: str, name: str) -> str:
        return self._req("POST", "/engagements", {"client_name": client, "engagement_name": name})["id"]

    def ask(self, engagement_id: str, question: str, role=None) -> str:
        body = {"engagement_id": engagement_id, "message": question, "history": []}
        if role:
            body["role"] = role
        return self._req("POST", "/chat", body)["reply"]


def wrong_model(client, selected: str):
    """After the first answer: the loaded file if it is not the selected one.
    Two runs were mislabelled because the selection alone was trusted (T-10)."""
    try:
        loaded = client.model_status().get("loaded_model")
    except Exception:
        return None
    return loaded if loaded and selected and loaded != selected else None


def load_questions(path: str, ids=None, categories=None, limit=None):
    items = [json.loads(ln) for ln in open(path, encoding="utf-8") if ln.strip()]
    if ids:
        items = [q for q in items if q["id"] in ids]
    if categories:
        items = [q for q in items if q["category"] in categories]
    return items[:limit] if limit else items


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")[:60] or "run"


def write_summary(folder: str, run: dict, rows: list) -> dict:
    summary = summarise(rows)
    with open(os.path.join(folder, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(folder, "summary.md"), "w") as f:
        f.write(render_markdown(run, summary, rows))
    return summary


def _pct(x):
    return "–" if x is None else f"{100 * x:.0f}%"


def render_markdown(run: dict, summary: dict, rows: list) -> str:
    out = [f"# Fortis evaluation: {run.get('label')}", ""]
    out.append(f"- Model: `{run.get('model') or 'unknown'}`  Prompt: `{run.get('prompt_version', 'v1 (not reported)')}`")
    hw = run.get("hardware") or {}
    out.append(f"- Hardware: {hw.get('ram_gb', '?')} GB RAM, backend `{hw.get('backend_wheel', '?')}`, "
               f"offload `{hw.get('offload', '?')}`")
    out.append(f"- Questions: {summary['overall']['n']} ({run.get('questions_file')})")
    out.append(f"- Started: {run.get('started')}  Duration: {run.get('duration_s', '?')} s")
    if run.get("loaded_model_after_run"):
        out.append(f"- Loaded in engine after run: `{run['loaded_model_after_run']}`")
    if run.get("warning"):
        out.append(f"- **WARNING: {run['warning']}**")
    if run.get("rescored_at"):
        out.append(f"- Rescored with current rules at {run['rescored_at']}")
    out += ["", "## Results", "",
            "| Scope | n | Correct | Strict pass | Hallucination | Misattribution | Format followed | Declined (no-data/scope) | Unprompted disclaimer | Median latency (s) |",
            "|---|---|---|---|---|---|---|---|---|---|"]

    def row(name, b):
        fmt = f"{_pct(b['constraint_compliance'])} (n={b['constraint_n']})" if b["constraint_n"] else "–"
        return (f"| {name} | {b['n']} | {_pct(b['correct_rate'])} | {_pct(b['strict_pass_rate'])} | "
                f"{_pct(b['hallucination_rate'])} | {_pct(b['misattribution_rate'])} | {fmt} | "
                f"{_pct(b['decline_rate'])} | {_pct(b['unprompted_disclaimer_rate'])} | "
                f"{b['latency_median_s'] if b['latency_median_s'] is not None else '–'} |")

    out.append(row("**overall**", summary["overall"]))
    for cat, b in summary["by_category"].items():
        out.append(row(cat, b))
    out += ["", "## Questions that did not strictly pass", ""]
    for r in rows:
        if r.get("strict_pass"):
            continue
        why = []
        if r.get("error"):
            why.append(f"error: {r['error']}")
        else:
            if not r["correct"]:
                why.append("not declined" if r.get("type") in ("no-data", "refuse")
                           else f"fact recall {r['recall']:.2f}")
            why += r["hallucination"]
            c = r.get("format_check")
            if c and not c["ok"]:
                why.append(f"{c['kind']}: {c['observed']} (limit {c['limit']})")
        out.append(f"- **{r['id']}** ({r['category']}): " + "; ".join(why))
    out.append("")
    return "\n".join(out)


def run(args) -> str:
    client = FortisClient(args.url, timeout=args.timeout)
    try:
        status = client.model_status()
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"Cannot reach Fortis at {args.url} ({e}). Start it first (bash setup.sh).")
    model = status.get("active_model")
    if (not model or status.get("warning")) and not args.allow_stub:
        sys.exit("Fortis has no model loaded (stub mode), so answers would be placeholders. "
                 "Pick a model in the Model dialog first, or pass --allow-stub to test the harness itself.")

    if args.expect_model and args.expect_model.lower() not in os.path.basename(model or "").lower():
        sys.exit(f"Selected model is {os.path.basename(model) if model else 'none'}, but --expect-model "
                 f"{args.expect_model!r} was given. Pick the right model in the Model dialog, then run again.")
    pv = status.get("prompt_version")
    print(f"Fortis at {args.url}: model {os.path.basename(model) if model else 'none'}, "
          f"prompt {pv or 'NOT REPORTED (server code older than E-01)'}", flush=True)
    if pv is None:
        print("WARNING: this server does not report its prompt version. If you expected v2, "
              "an older Fortis is still running: close every Fortis window and start it again.", flush=True)

    items = load_questions(args.questions, args.ids, args.category, args.limit)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    label = args.label or os.path.splitext(os.path.basename(model or "stub"))[0]
    folder = os.path.join(args.out, f"{stamp}_{_slug(label)}")
    os.makedirs(folder, exist_ok=True)
    run_info = {
        "label": label,
        "model": os.path.basename(model) if model else None,
        "hardware": status.get("hardware"),
        "prompt_version": status.get("prompt_version", "v1 (not reported)"),
        "url": args.url,
        "role": args.role,
        "questions_file": os.path.relpath(args.questions, os.path.dirname(HERE)),
        "n_questions": len(items),
        "started": dt.datetime.now().isoformat(timespec="seconds"),
    }
    eng = client.create_engagement("Fortis Eval", f"eval {label} {stamp}")
    run_info["engagement_id"] = eng

    rows = []
    t_run = time.perf_counter()
    with open(os.path.join(folder, "answers.jsonl"), "w", encoding="utf-8") as f:
        for i, item in enumerate(items, 1):
            t0 = time.perf_counter()
            answer, error = "", None
            try:
                answer = client.ask(eng, item["question"], role=args.role)
            except Exception as e:  # keep going; record the failure
                error = f"{type(e).__name__}: {e}"[:300]
            latency = round(time.perf_counter() - t0, 2)
            row = {**item, "answer": answer, "latency_s": None if error else latency, "error": error,
                   **score(item, answer)}
            rows.append(row)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            mark = "PASS" if row["strict_pass"] else ("ERR " if error else "fail")
            extra = "; ".join(row["hallucination"])[:70]
            print(f"[{i:>2}/{len(items)}] {mark} {item['id']:<10} {latency:>6.1f}s {extra}", flush=True)
            if i == 1:
                other = wrong_model(client, run_info["model"])
                if other:
                    sys.exit(f"STOPPED: {run_info['model']} is selected, but {other} answered. Quit Fortis "
                             f"(Cmd+Q), start it again and re-run. Delete the unfinished folder {folder}.")

    run_info["duration_s"] = round(time.perf_counter() - t_run, 1)
    # Which file the engine actually loaded (the selection alone does not prove it).
    try:
        loaded = client.model_status().get("loaded_model")
    except Exception:
        loaded = None
    run_info["loaded_model_after_run"] = loaded
    if loaded and run_info["model"] and loaded != run_info["model"]:
        run_info["warning"] = f"selected {run_info['model']} but the engine had {loaded} loaded"
        print(f"WARNING: {run_info['warning']}", flush=True)
    with open(os.path.join(folder, "run.json"), "w") as f:
        json.dump(run_info, f, indent=2)
    summary = write_summary(folder, run_info, rows)
    o = summary["overall"]
    print(f"\nCorrect {_pct(o['correct_rate'])} · strict pass {_pct(o['strict_pass_rate'])} · "
          f"hallucination {_pct(o['hallucination_rate'])} · format followed {_pct(o['constraint_compliance'])} · "
          f"median latency {o['latency_median_s']} s")
    print(f"Results: {os.path.relpath(folder)}")
    return folder


_SCORE_KEYS = ("recall", "matched", "correct", "refused", "hallucination", "format_check", "strict_pass")


def _item_from_row(row: dict) -> dict:
    """Question fields of a saved row (for ids no longer in the bank).
    Runs made before 2026-12-21 stored the format check under "constraint",
    overwriting the question's own constraint; recover it from the check."""
    item = {k: v for k, v in row.items()
            if k not in _SCORE_KEYS + ("answer", "latency_s", "error")}
    c = item.get("constraint")
    if isinstance(c, dict) and "kind" in c and "limit" in c:
        item["constraint"] = {c["kind"]: c["limit"]}
    return item


def rescore(folder: str, questions: str = DEFAULT_QUESTIONS) -> None:
    """Re-apply the current scoring rules *and* the current question
    definitions (expect / forbid / constraint, matched by id) to saved
    answers, without asking the model again."""
    bank = {q["id"]: q for q in load_questions(questions)}
    saved = [json.loads(ln) for ln in open(os.path.join(folder, "answers.jsonl"), encoding="utf-8") if ln.strip()]
    rows = []
    for r in saved:
        item = bank.get(r["id"]) or _item_from_row(r)
        answer = r.get("answer", "")
        rows.append({**item, "answer": answer, "latency_s": r.get("latency_s"), "error": r.get("error"),
                     **score(item, answer)})
    with open(os.path.join(folder, "answers.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    run_path = os.path.join(folder, "run.json")
    run_info = json.load(open(run_path)) if os.path.exists(run_path) else {"label": os.path.basename(folder)}
    run_info["rescored_at"] = dt.datetime.now().isoformat(timespec="seconds")
    run_info["rescored_with"] = os.path.relpath(questions, os.path.dirname(HERE))
    with open(run_path, "w") as f:
        json.dump(run_info, f, indent=2)
    write_summary(folder, run_info, rows)
    print(f"Rescored {len(rows)} answers in {folder}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8757")
    ap.add_argument("--questions", default=DEFAULT_QUESTIONS)
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--label", help="name for this run, e.g. qwen3.5-4b-metal")
    ap.add_argument("--ids", nargs="+")
    ap.add_argument("--category", nargs="+")
    ap.add_argument("--limit", type=int)
    ap.add_argument("--role", help="chat persona preset (default: General)")
    ap.add_argument("--timeout", type=float, default=600.0)
    ap.add_argument("--allow-stub", action="store_true", help="run even if no model is loaded (harness testing)")
    ap.add_argument("--expect-model", metavar="TEXT",
                    help="refuse to start unless the selected model's file name contains TEXT, e.g. 4B")
    ap.add_argument("--rescore", metavar="FOLDER")
    args = ap.parse_args(argv)
    if args.rescore:
        rescore(args.rescore, args.questions)
    else:
        run(args)


if __name__ == "__main__":
    main()
