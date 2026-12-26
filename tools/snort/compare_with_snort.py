"""
How well does Fortis's rule checker (core/snort_rules.py) agree with Snort?

Two sets of rules are given to both the checker and a real Snort 2.9:

* community: every alert rule shipped with the Debian/Ubuntu Snort package
  (tests false alarms: real rules must not be rejected);
* mutated: community rules damaged by a random edit of the kind people and
  language models make (tests missed errors). Snort, not the script, decides
  whether a damaged rule is still loadable.

Both sets are split by a hash of the rule. The checker was developed
against the "dev" half only; report the "heldout" half.

Usage (Linux with Snort 2.9):
    python tools/snort/compare_with_snort.py [--split heldout] [--mutants 1000]
                                             [--out results.json]
"""
import argparse
import concurrent.futures
import glob
import hashlib
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.dirname(__file__))

import snort_runner  # noqa: E402
from core.snort_rules import check_rule  # noqa: E402


def split_of(rule: str) -> str:
    return "dev" if int(hashlib.sha256(rule.encode()).hexdigest(), 16) % 2 else "heldout"


def community_rules():
    rules = []
    for path in sorted(glob.glob(os.path.join(snort_runner.ETC, "rules", "*.rules"))):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if re.match(r"#?\s*alert\s", line) and line.endswith(")"):
                    rules.append(line.lstrip("# "))
    return sorted(set(rules))


def _sub(pat, rep):
    return lambda r, rnd: re.sub(pat, rep, r, count=1)


def _insert_option(text):
    def f(r, rnd):
        spots = [m.end() for m in re.finditer(r";", r)]
        i = rnd.choice(spots)
        return r[:i] + " " + text + r[i:]
    return f


def _drop_char(chars):
    def f(r, rnd):
        spots = [i for i, c in enumerate(r) if c in chars]
        if not spots:
            return r
        i = rnd.choice(spots)
        return r[:i] + r[i + 1:]
    return f


def _swap_options(r, rnd):
    head, _, body = r.partition("(")
    opts = [o.strip() for o in re.split(r"(?<!\\);", body.rstrip(")")) if o.strip()]
    if len(opts) < 3:
        return r
    i = rnd.randrange(len(opts) - 1)
    opts[i], opts[i + 1] = opts[i + 1], opts[i]
    return head + "(" + "; ".join(opts) + ";)"


MUTATIONS = {
    "drop_semicolon": _drop_char(";"), "drop_quote": _drop_char('"'), "drop_pipe": _drop_char("|"),
    "drop_paren": _drop_char("()"), "drop_colon": _drop_char(":"),
    "drop_sid": _sub(r"\s*sid:\s*\d+;", ""), "dup_sid": _insert_option("sid:1000009;"),
    "http_proto": _sub(r"^alert \w+", "alert http"), "left_arrow": _sub(r"->", "<-"),
    "drop_port": _sub(r"^(alert \w+ \S+) \S+", r"\1"), "bad_port": _sub(r"-> (\S+) \S+", r"-> \1 70000"),
    "named_port": _sub(r"-> (\S+) \S+", r"-> \1 http"), "bad_ip": _sub(r"-> \S+", "-> 10.0.0.300"),
    "cidr": _sub(r"-> \S+", "-> 10.0.0.0/24"), "port_list": _sub(r"-> (\S+) \S+", r"-> \1 [80, 443]"),
    "count": _insert_option("count:5; seconds:60;"), "invented": _insert_option("severity:high;"),
    "suricata": _insert_option("http.uri;"), "user_agent": _insert_option("http_user_agent;"),
    "nocase": _insert_option("nocase;"), "depth_small": _insert_option("depth:1;"),
    "depth_big": _insert_option("depth:900;"), "distance": _insert_option("distance:0;"),
    "http_uri": _insert_option("http_uri;"), "http_header": _insert_option("http_header;"),
    "established": _insert_option("established;"), "flow2": _insert_option("flow:to_server,established;"),
    "flow_word": _sub(r"established", "inbound"), "flow_both": _sub(r"established", "to_client,to_server"),
    "bad_class": _sub(r"classtype:\s*[\w-]+", "classtype:brute-force"),
    "bad_filter": _insert_option("detection_filter:type both, track by_src, count 5, seconds 60;"),
    "good_filter": _insert_option("detection_filter:track by_src, count 5, seconds 60;"),
    "threshold": _insert_option("threshold:type limit, track by_src, count 1, seconds 60;"),
    "flags": _insert_option("flags:S;"), "flags_word": _insert_option("flags:SYN;"),
    "itype": _insert_option("itype:8;"), "dsize_ge": _insert_option("dsize:>=100;"),
    "dsize": _insert_option("dsize:>100;"), "odd_hex": _insert_option('content:"|4|";'),
    "bad_hex": _insert_option('content:"|zz|";'), "hex_0x": _insert_option('content:"|0x41|";'),
    "raw_newline": _insert_option('content:"a\\r\\n";'), "semi_in_content": _insert_option('content:"a;b";'),
    "colon_in_content": _insert_option('content:"Host: a";'), "empty_content": _insert_option('content:"";'),
    "unquoted": _insert_option("content:abc;"), "single_quoted": _insert_option("content:'abc';"),
    "negated": _insert_option('content:!"abc";'), "pcre_bare": _insert_option('pcre:"abc";'),
    "pcre_ok": _insert_option('pcre:"/abc/i";'), "pcre_flag": _insert_option('pcre:"/abc/g";'),
    "pcre_paren": _insert_option('pcre:"/a(bc/i";'), "swap": _swap_options, "none": lambda r, rnd: r,
}


def mutants(rules, n, seed):
    rnd = random.Random(seed)
    names = sorted(MUTATIONS)
    out = []
    for i in range(n):
        name = names[i % len(names)]
        out.append((name, MUTATIONS[name](rnd.choice(rules), rnd)))
    return out


def compare(items, workers):
    def one(item):
        kind, rule = item
        snort_ok, why = snort_runner.loads(rule)
        chk = check_rule(rule)
        # Fortis repairs harmless damage (curly quotes, spaces in [lists]) before
        # showing a rule. Snort got the rule as written, so for this comparison
        # "needed a clean-up" counts as "not valid as written".
        return {"kind": kind, "rule": rule, "snort_loads": snort_ok, "snort_error": why,
                "checker_valid": chk.valid and not chk.fixes,
                "checker_errors": [str(e) for e in chk.errors] + chk.fixes}
    with concurrent.futures.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(one, items))


def summary(rows):
    ok = [r for r in rows if r["snort_loads"]]
    bad = [r for r in rows if not r["snort_loads"]]
    return {
        "rules": len(rows), "snort_accepts": len(ok), "snort_rejects": len(bad),
        "agree": sum(r["snort_loads"] == r["checker_valid"] for r in rows),
        "false_alarms": sum(not r["checker_valid"] for r in ok),
        "missed_errors": sum(r["checker_valid"] for r in bad),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--split", choices=("dev", "heldout", "all"), default="heldout")
    ap.add_argument("--mutants", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=3010)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--show", type=int, default=10, help="disagreements to print")
    ap.add_argument("--out")
    args = ap.parse_args()
    if not snort_runner.available():
        sys.exit("Snort 2.9 not found (sudo apt-get install -y snort).")

    rules = [r for r in community_rules() if args.split in ("all", split_of(r))]
    print(f"Snort {snort_runner.version()}, split: {args.split}")
    result = {"snort_version": snort_runner.version(), "split": args.split, "seed": args.seed}
    for name, items in (("community", [("community", r) for r in rules]),
                        ("mutated", mutants(rules, args.mutants, args.seed))):
        rows = compare(items, args.workers)
        s = summary(rows)
        result[name] = s
        diff = [r for r in rows if r["snort_loads"] != r["checker_valid"]]
        result[name]["disagreements"] = diff
        print(f"\n{name}: {s['rules']} rules, Snort accepts {s['snort_accepts']}, rejects {s['snort_rejects']}\n"
              f"  agreement {s['agree'] / s['rules']:.1%}   false alarms {s['false_alarms']}/{s['snort_accepts']}"
              f"   missed errors {s['missed_errors']}/{s['snort_rejects']}")
        for r in diff[:args.show]:
            print(f"  - [{r['kind']}] snort: {r['snort_error'] or 'loads'} | checker: {r['checker_errors'] or 'valid'}\n"
                  f"      {r['rule'][:230]}")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)


if __name__ == "__main__":
    main()
