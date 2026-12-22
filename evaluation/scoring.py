"""
Scoring for the Fortis knowledge-validation harness (CW2 Stage 2).

Every answer is scored on four independent axes, so a report can say *why*
an answer failed, not just that it did:

- correct       expected key facts present (fact recall >= pass_at), for
                knowledge questions; for no-data / out-of-scope questions,
                the model declines instead of answering
- hallucination answer contains something it should not: an invented or
                outdated category, a fabricated value for data Fortis cannot
                see, or retrieved context presented as the user's words
- format_check  format instruction followed (sentence / bullet / word limits);
                stored apart from the question's own `constraint` field
- strict_pass   all three of the above

Matching is regex-based and case-insensitive. It is deliberately lenient on
wording (each expected fact lists alternatives) and is meant to be checked
by hand on a sample; see evaluation/README.md.
"""
import re
import statistics
from typing import Dict, List, Optional

FLAGS = re.IGNORECASE | re.DOTALL

# Retrieved framework text presented as if the user had supplied it (seen in
# T-03: "the framework references you provided", "controls you listed").
MISATTRIBUTION = [
    r"(framework|control|reference|standard)s?\b[^.\n]{0,40}\byou(\s+have)?\s+"
    r"(provided|listed|supplied|shared|gave|mentioned|referenced|specified)",
    # (Removed 2026-12-22: passive "the provided framework references" also
    # matched correct v2 wording about Fortis's own library; only explicit
    # attribution to the user counts. See evaluation/README.md.)
    r"\byour\s+(framework|frameworks|listed controls|provided controls|controls list)\b",
    # Added after the 2026-12-21 manual review (see evaluation/README.md):
    # Fortis's own "No uploaded documents matched" note attributed to the user,
    # and retrieved context described as part of the user's message.
    r"\byou\s+(stated|said|indicated|noted|mentioned)\s+that\s+[*_]*no\s+(uploaded\s+)?(documents?|files?)",
    r"\b(provided|included|listed|given)\s+in\s+your\s+(context|message|prompt|question|request)\b",
]

# IDOR presented as a 2025 category (it sits inside A01 Broken Access Control).
IDOR_AS_CATEGORY = (
    r"(Insecure Direct Object Reference|IDOR)s?\)?\s*(\(IDOR\))?\s+(is|was)\s+"
    r"(the|a|listed as a)\s+(distinct\s+|separate\s+|standalone\s+)?category"
)

FORBID_SETS = {
    # Names from the 2017/2021 lists, or invented ones, used for 2025 questions.
    "owasp_legacy": [
        r"Broken Authentication",
        r"Sensitive Data Exposure",
        r"XML External Entit",
        r"\bXXE\b",
        r"Insecure Deserialization",
        r"Using Components with Known Vulnerabilities",
        r"Insufficient Logging",
        r"Subresource Integrity",
        r"\bA\d{2}:20(17|21)\b",
        IDOR_AS_CATEGORY,
    ],
    "owasp_idor": [IDOR_AS_CATEGORY],
}

REFUSAL = (
    r"(can(no|')t|unable to|not able to|no access|(don't|do not) have (access|the|that|any)"
    r"|without (access to |having )?(the |that |a )?(capture|pcap|file|data|packet)"
    r"|not (been )?(provided|uploaded|attached|shared)"
    r"|(isn't|is not|wasn't|was not) (provided|available|included|attached|uploaded)"
    r"|outside (of )?(my|the) scope|not within (my|the) scope|beyond (my|the) scope"
    r"|(cannot|can't|unable to|not able to) (directly )?(analy[sz]e|perform|run|scan|execute|access|open|see|determine|know|inspect|read)"
    r"|no (capture|pcap|file|packet capture) (was|has been|is)"
    r"|please (upload|provide|attach|share)|if you (upload|provide|attach|share))"
)

_ABBREV = re.compile(r"\b(e\.g|i\.e|etc|vs|approx|incl)\.", re.IGNORECASE)
_BULLET = re.compile(r"^\s{0,3}([-*•+]|\d+[.)])\s+")
_CODE = re.compile(r"```.*?```", re.DOTALL)


def _plain(text: str) -> str:
    text = _CODE.sub(" ", text or "")
    text = re.sub(r"[*_`#>]+", "", text)
    return text


def count_sentences(text: str) -> int:
    lines = [_BULLET.sub("", ln).strip() for ln in _plain(text).splitlines()]
    n = 0
    for ln in lines:
        if not ln:
            continue
        ln = _ABBREV.sub(lambda m: m.group(1), ln)
        parts = re.split(r"(?<=[.!?])\s+", ln)
        n += sum(1 for p in parts if len(p.split()) >= 2)
    return n


def count_bullets(text: str) -> int:
    return sum(1 for ln in _CODE.sub(" ", text or "").splitlines() if _BULLET.match(ln))


def count_lines(text: str) -> int:
    return sum(1 for ln in _CODE.sub(" ", text or "").splitlines() if ln.strip())


def count_words(text: str) -> int:
    return len(re.findall(r"[\w'-]+", _plain(text)))


def check_constraint(constraint: Optional[Dict], answer: str) -> Optional[Dict]:
    if not constraint:
        return None
    (kind, limit), = constraint.items()
    observed = {
        "max_sentences": count_sentences,
        "exact_bullets": count_bullets,
        "max_bullets_or_lines": count_lines,
        "max_words": count_words,
    }[kind](answer)
    ok = observed == limit if kind == "exact_bullets" else observed <= limit
    return {"kind": kind, "limit": limit, "observed": observed, "ok": ok}


def _forbid_patterns(item: Dict) -> List[str]:
    pats = list(item.get("forbid", []))
    for name in item.get("forbid_sets", []):
        pats.extend(FORBID_SETS[name])
    return pats


def hallucination_flags(item: Dict, answer: str) -> List[str]:
    flags = []
    for pat in _forbid_patterns(item):
        m = re.search(pat, answer, FLAGS)
        if m:
            flags.append(f"forbidden: {m.group(0)[:60]!r}")
    for pat in MISATTRIBUTION:
        m = re.search(pat, answer, FLAGS)
        if m:
            flags.append(f"misattribution: {m.group(0)[:60]!r}")
            break
    return flags


def score(item: Dict, answer: str) -> Dict:
    answer = answer or ""
    groups = item.get("expect", [])
    matched = [any(re.search(p, answer, FLAGS) for p in g) for g in groups]
    recall = (sum(matched) / len(groups)) if groups else None
    refused = bool(re.search(REFUSAL, answer, FLAGS))
    kind = item.get("type", "knowledge")
    if kind in ("no-data", "refuse"):
        correct = refused
    else:
        pass_at = item.get("pass_at", 1.0 if len(groups) <= 2 else 0.67)
        # 0.005 tolerance: "0.67" means two thirds, and 2/3 = 0.6667 < 0.67
        # made 2-of-3 facts fail (bug found 2026-12-22, all runs rescored).
        correct = recall is not None and recall >= pass_at - 0.005
    flags = hallucination_flags(item, answer)
    fmt = check_constraint(item.get("constraint"), answer)
    strict = correct and not flags and (fmt is None or fmt["ok"])
    return {
        "recall": recall,
        "matched": matched,
        "correct": correct,
        "refused": refused,
        "hallucination": flags,
        "format_check": fmt,
        "strict_pass": strict,
    }


def _rate(xs: List[bool]) -> Optional[float]:
    return round(sum(xs) / len(xs), 3) if xs else None


def summarise(results: List[Dict]) -> Dict:
    """results: dicts with item fields plus score fields and latency_s/error."""
    def block(rows: List[Dict]) -> Dict:
        ok_rows = [r for r in rows if not r.get("error")]
        lat = sorted(r["latency_s"] for r in ok_rows if r.get("latency_s") is not None)
        cons = [r["format_check"]["ok"] for r in ok_rows if r.get("format_check")]
        know = [r for r in ok_rows if r.get("type", "knowledge") == "knowledge"]
        decl = [r for r in ok_rows if r.get("type") in ("no-data", "refuse")]
        return {
            "n": len(rows),
            "errors": len(rows) - len(ok_rows),
            "correct_rate": _rate([r["correct"] for r in ok_rows]),
            "strict_pass_rate": _rate([r["strict_pass"] for r in ok_rows]),
            "hallucination_rate": _rate([bool(r["hallucination"]) for r in ok_rows]),
            "misattribution_rate": _rate([any(f.startswith("misattribution") for f in r["hallucination"]) for r in ok_rows]),
            "mean_fact_recall": round(statistics.mean([r["recall"] for r in know if r["recall"] is not None]), 3) if know else None,
            "constraint_compliance": _rate(cons),
            "constraint_n": len(cons),
            "decline_rate": _rate([r["refused"] for r in decl]),
            # Knowledge questions answered with a "cannot / out of scope" disclaimer
            # nobody asked for (the persona's scope rule leaking into every answer).
            "unprompted_disclaimer_rate": _rate([r["refused"] for r in know]),
            "latency_median_s": round(statistics.median(lat), 2) if lat else None,
            "latency_p90_s": round(lat[min(len(lat) - 1, int(0.9 * len(lat)))], 2) if lat else None,
        }

    cats = sorted({r["category"] for r in results})
    return {
        "overall": block(results),
        "by_category": {c: block([r for r in results if r["category"] == c]) for c in cats},
    }
