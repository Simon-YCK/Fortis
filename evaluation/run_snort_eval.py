"""
Generates Snort rules with a running Fortis for E-03, with the rule
assistant off (plain chat, as in E-01) and on.

Start Fortis, pick the model in the Model dialog, then:

    .venv/bin/python -m evaluation.run_snort_eval --label qwen3.5-4b --expect-model 4B

Both modes run against the same server; no restart is needed. The results
folder (evaluation/snort_results/<time>_<label>/) holds run.json, off.jsonl
and on.jsonl. This step does not need Snort: the rules are judged afterwards
by a real Snort with evaluation/score_snort_rules.py.
"""
import argparse
import datetime as dt
import json
import os
import statistics
import sys
import time
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.snort_rules import check_rule, extract_rules  # noqa: E402
from evaluation.run_eval import FortisClient, _slug, wrong_model  # noqa: E402
from evaluation.snort_tasks import TASKS  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def ask(client, engagement_id, request, assistant):
    return client._req("POST", "/chat", {"engagement_id": engagement_id, "message": request, "history": [],
                                         "snort_assistant": assistant})


def run(args):
    client = FortisClient(args.url, timeout=args.timeout)
    try:
        status = client.model_status()
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"Cannot reach Fortis at {args.url} ({e}). Start it first.")
    model = os.path.basename(status.get("active_model") or "")
    if not model or status.get("warning"):
        sys.exit("Fortis has no model loaded. Pick one in the Model dialog first.")
    if args.expect_model and args.expect_model.lower() not in model.lower():
        sys.exit(f"Selected model is {model}, not {args.expect_model}. Pick it in the Model dialog, then run again.")
    if "snort_assistant" not in status:
        sys.exit("This Fortis has no Snort assistant: an older version is still running. "
                 "Quit every Fortis window, start it again, then re-run.")

    tasks = [t for t in TASKS if not args.ids or t["id"] in args.ids]
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    label = args.label or model
    folder = os.path.join(args.out, f"{stamp}_{_slug(label)}")
    os.makedirs(folder, exist_ok=True)
    info = {"label": label, "model": model, "prompt_version": status.get("prompt_version"),
            "hardware": status.get("hardware"), "n_tasks": len(tasks), "modes": args.modes,
            "started": dt.datetime.now().isoformat(timespec="seconds")}
    print(f"Fortis at {args.url}: model {model}, {len(tasks)} tasks, assistant {' then '.join(args.modes)}", flush=True)
    eng = client.create_engagement("Fortis Eval", f"snort {label} {stamp}")

    totals = {}
    for mode in args.modes:
        print(f"\nAssistant {mode}", flush=True)
        rows = []
        with open(os.path.join(folder, f"{mode}.jsonl"), "w", encoding="utf-8") as f:
            for i, t in enumerate(tasks, 1):
                t0, reply, error = time.perf_counter(), {}, None
                try:
                    reply = ask(client, eng, t["request"], mode == "on")
                except Exception as e:  # keep going; record the failure
                    error = f"{type(e).__name__}: {e}"[:300]
                row = {"id": t["id"], "request": t["request"], "answer": reply.get("reply", ""),
                       "snort": reply.get("snort"), "latency_s": round(time.perf_counter() - t0, 2), "error": error}
                rules = extract_rules(row["answer"])
                checks = [check_rule(r) for r in rules]
                row["checker_valid"] = bool(checks) and all(c.valid for c in checks)
                rows.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
                f.flush()
                drafts = len((reply.get("snort") or {}).get("attempts") or [])
                why = error or ("" if row["checker_valid"] else next((str(e) for c in checks for e in c.errors), "no rule in the answer"))
                print(f"[{i:>2}/{len(tasks)}] {'valid  ' if row['checker_valid'] else 'INVALID'} {t['id']} "
                      f"{row['latency_s']:>6.1f}s{f' {drafts} draft(s)' if drafts else ''}  {why[:90]}", flush=True)
                if i == 1 and mode == args.modes[0]:
                    other = wrong_model(client, model)
                    if other:
                        sys.exit(f"STOPPED: {model} is selected, but {other} answered. Quit Fortis (Cmd+Q), start it "
                                 f"again and re-run. Delete the unfinished folder {folder}.")
        totals[mode] = {"valid": sum(r["checker_valid"] for r in rows), "n": len(rows),
                        "errors": sum(bool(r["error"]) for r in rows),
                        "latency_median_s": statistics.median(r["latency_s"] for r in rows)}
    try:
        info["loaded_model_after_run"] = client.model_status().get("loaded_model")
    except Exception:
        info["loaded_model_after_run"] = None
    if info["loaded_model_after_run"] and info["loaded_model_after_run"] != model:
        info["warning"] = f"selected {model} but the engine had {info['loaded_model_after_run']} loaded"
        print(f"WARNING: {info['warning']}")
    info["totals"] = totals
    with open(os.path.join(folder, "run.json"), "w") as f:
        json.dump(info, f, indent=2)
    print("\nValid syntax according to Fortis's checker (a real Snort judges them next):")
    for mode, s in totals.items():
        print(f"  assistant {mode:<3}  {s['valid']}/{s['n']}   median {s['latency_median_s']:.1f} s"
              + (f"   request errors: {s['errors']}" if s["errors"] else ""))
    print(f"Results: {os.path.relpath(folder)}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="http://127.0.0.1:8757")
    ap.add_argument("--label")
    ap.add_argument("--expect-model", metavar="TEXT")
    ap.add_argument("--modes", nargs="+", choices=("off", "on"), default=["off", "on"])
    ap.add_argument("--ids", nargs="+")
    ap.add_argument("--out", default=os.path.join(HERE, "snort_results"))
    ap.add_argument("--timeout", type=float, default=600.0)
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
