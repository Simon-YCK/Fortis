"""
Scores generated Snort rules with a real Snort 2.9 (E-03 ground truth).

For each task the rule is loaded into Snort and replayed against traffic
that must raise an alert and similar traffic that must not:

    loads     Snort accepts the rule
    detects   ... and it alerts on every must-alert capture
    correct   ... and it stays silent on every must-not-alert capture

If an answer holds several rules, it counts as correct when either all of
them together or the first one alone is correct (generous to both modes).

    python evaluation/score_snort_rules.py --self-test             # reference rules
    python evaluation/score_snort_rules.py evaluation/snort_results/<folder>

Needs Linux with Snort 2.9 and scapy:
    sudo apt-get install -y snort python3-scapy
"""
import argparse
import concurrent.futures
import json
import os
import re
import statistics
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tools", "snort")]

import snort_runner  # noqa: E402
from core.snort_rules import check_rule, extract_rules  # noqa: E402
from evaluation.snort_tasks import DEV_TASKS, HELDOUT_TASKS, TASKS  # noqa: E402
from evaluation.snort_traffic import write_pcap  # noqa: E402


def _join(rule: str) -> str:
    """Only undo line wrapping; curly quotes etc. stay, as Snort would see them."""
    return re.sub(r"\s*\\?\r?\n\s*", " ", rule).strip()


def judge(rules, task, pcaps):
    if not rules:
        return {"loads": False, "detects": False, "correct": False, "snort_error": "no rule in the answer"}
    text = "\n".join(rules)
    ok, why = snort_runner.loads(text)
    if not ok:
        return {"loads": False, "detects": False, "correct": False, "snort_error": why}
    hit = [snort_runner.alerts(text, p) > 0 for p in pcaps["must_alert"]]
    noise = [snort_runner.alerts(text, p) > 0 for p in pcaps["must_not_alert"]]
    return {"loads": True, "detects": all(hit), "correct": all(hit) and not any(noise), "snort_error": "",
            "alerts": hit, "false_alerts": noise}


def judge_answer(rules, task, pcaps):
    rules = [_join(r) for r in rules]
    whole = judge(rules, task, pcaps)
    if len(rules) > 1 and not whole["correct"]:
        first = judge(rules[:1], task, pcaps)
        if (first["correct"], first["detects"], first["loads"]) > (whole["correct"], whole["detects"], whole["loads"]):
            return first
    return whole


def build_pcaps(folder):
    out = {}
    for t in TASKS:
        out[t["id"]] = {}
        for key in ("must_alert", "must_not_alert"):
            out[t["id"]][key] = []
            for i, traffic in enumerate(t[key]):
                path = os.path.join(folder, f"{t['id']}-{key}-{i}.pcap")
                write_pcap(traffic, path)
                out[t["id"]][key].append(path)
    return out


def self_test(pcaps):
    bad = 0
    for t in TASKS:
        r = judge([t["reference"]], t, pcaps[t["id"]])
        chk = check_rule(t["reference"])
        ok = r["correct"] and chk.valid
        bad += not ok
        print(f"{t['id']} {'ok ' if ok else 'BAD'} {'' if ok else (r, [str(e) for e in chk.errors])}")
    print(f"\nReference rules correct: {len(TASKS) - bad}/{len(TASKS)}")
    return bad == 0


def _pct(n, d):
    return f"{100 * n / d:.0f}% ({n}/{d})" if d else "–"


def score_folder(folder, pcaps):
    tasks = {t["id"]: t for t in TASKS}
    run = json.load(open(os.path.join(folder, "run.json")))
    result = {"snort_version": snort_runner.version(), "sets": {}, "rows": []}
    variants = {}
    for mode in ("off", "on"):
        path = os.path.join(folder, f"{mode}.jsonl")
        if not os.path.exists(path):
            continue
        for row in map(json.loads, open(path, encoding="utf-8")):
            answers = [(mode, extract_rules(row["answer"]))]
            attempts = (row.get("snort") or {}).get("attempts")
            if attempts:
                answers.insert(0, ("on-first-draft", extract_rules(attempts[0]["reply"])))
            elif mode == "on":
                answers.insert(0, ("on-first-draft", extract_rules(row["answer"])))
            for variant, rules in answers:
                r = {"variant": variant, "id": row["id"], "rules": rules}
                r["checker_valid"] = bool(rules) and all(check_rule(_join(x)).valid and not check_rule(_join(x)).fixes for x in rules)
                r["claimed_valid"] = (row.get("snort") or {}).get("valid") if variant == "on" else None
                r["latency_s"] = row.get("latency_s")
                result["rows"].append(r)
                variants.setdefault(variant, []).append(r)
    # Snort waits about a second at the end of every replay, so run them side by side.
    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        for r, verdict in zip(result["rows"], ex.map(
                lambda r: judge_answer(r["rules"], tasks[r["id"]], pcaps[r["id"]]), result["rows"])):
            r.update(verdict)
    names = {"off": "Assistant off (plain chat)", "on-first-draft": "First draft only (new prompt, no checking)",
             "on": "Assistant on"}
    md = [f"# Snort rule evaluation: {run.get('label')}", "", f"- Model: `{run.get('model')}`",
          f"- Judge: Snort {result['snort_version']}; every task has must-alert and must-not-alert traffic"]
    if run.get("note"):
        md.append(f"- Note: {run['note']}")
    for set_name, title, members in (("heldout", "Held-out tasks (SH-): the result", HELDOUT_TASKS),
                                     ("dev", "Development tasks (ST-)", DEV_TASKS)):
        ids = {t["id"] for t in members}
        if not any(r["id"] in ids for r in result["rows"]):
            continue
        md += ["", f"## {title}", "",
               "| Variant | Gave a rule | Loads in Snort | Detects the attack | Correct (and no false alert) | Median time |",
               "|---|---|---|---|---|---|"]
        for v in ("off", "on-first-draft", "on"):
            rows = [r for r in variants.get(v, []) if r["id"] in ids]
            if not rows:
                continue
            n = len(rows)
            s = {k: sum(r[k] for r in rows) for k in ("loads", "detects", "correct")}
            s["gave_rule"] = sum(bool(r["rules"]) for r in rows)
            s["latency_median_s"] = statistics.median(r["latency_s"] for r in rows)
            result["sets"].setdefault(set_name, {})[v] = {"n": n, **s}
            md.append(f"| {names[v]} | {_pct(s['gave_rule'], n)} | {_pct(s['loads'], n)} | {_pct(s['detects'], n)} | {_pct(s['correct'], n)} | "
                      + (f"{s['latency_median_s']:.1f} s |" if v != "on-first-draft" else "– |"))
    on = variants.get("on", [])
    if on:
        claimed = [r for r in on if r["claimed_valid"]]
        wrong = [r["id"] for r in claimed if not r["loads"]]
        result["claims"] = {"claimed_valid": len(claimed), "claimed_valid_but_rejected": wrong}
        md += ["", f"Fortis labelled {len(claimed)} of {len(on)} rules as valid syntax; Snort refused "
                   f"{len(wrong)} of those{': ' + ', '.join(wrong) if wrong else ''}."]
    md += ["", "## Per task", "", "| Task | " + " | ".join(v for v in ("off", "on-first-draft", "on") if v in variants) + " |",
           "|---|" + "---|" * len(variants)]
    mark = lambda r: "no rule given" if not r["rules"] else "correct" if r["correct"] else "detects, false alert" if r["detects"] else \
        "loads, no detection" if r["loads"] else "does not load: " + r["snort_error"].replace("|", "\\|")[:80]  # noqa: E731
    for t in TASKS:
        cells = [mark(r) for v in ("off", "on-first-draft", "on") if v in variants for r in variants[v] if r["id"] == t["id"]]
        if cells:
            md.append(f"| {t['id']} | " + " | ".join(cells) + " |")
    with open(os.path.join(folder, "snort_scores.json"), "w") as f:
        json.dump(result, f, indent=2)
    with open(os.path.join(folder, "summary.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("folder", nargs="*")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not snort_runner.available():
        sys.exit("Snort 2.9 not found (sudo apt-get install -y snort python3-scapy).")
    with tempfile.TemporaryDirectory() as tmp:
        pcaps = build_pcaps(tmp)
        if args.self_test or not args.folder:
            sys.exit(0 if self_test(pcaps) else 1)
        for folder in args.folder:
            score_folder(folder, pcaps)


if __name__ == "__main__":
    main()
