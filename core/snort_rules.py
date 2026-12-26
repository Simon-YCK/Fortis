"""
Deterministic checker for Snort 2.9 rules (E-03).

Why: in the Stage 2/3 evaluation the model's remaining errors on Snort
questions were invented rule syntax, which no prompt change fixed. A small
local model will keep doing that, but whether a rule is well formed is a
question a program can answer exactly. This module parses a rule the way
Snort 2.9 does and reports what Snort would reject, with a hint that both a
person and the model can act on.

It needs no Snort installation, so it works on the analyst's laptop. It was
calibrated against a real Snort 2.9.20 (tools/snort/compare_with_snort.py);
the agreement figures are in docs/enhancements.md. It is a syntax checker:
it cannot tell whether a rule detects the right traffic.

Levels:
  error    Snort 2.9 refuses to load the rule
  warning  Snort loads it, but it probably does not do what was intended
"""
import difflib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

ACTIONS = ("alert", "log", "pass", "drop", "reject", "sdrop", "block")
PROTOCOLS = ("tcp", "udp", "icmp", "ip")

# Variables defined by the stock snort.conf. Other names may be defined in the
# analyst's own configuration, so they are reported as a warning, not an error.
IP_VARS = ("HOME_NET", "EXTERNAL_NET", "DNS_SERVERS", "SMTP_SERVERS", "HTTP_SERVERS", "SQL_SERVERS",
           "TELNET_SERVERS", "SSH_SERVERS", "FTP_SERVERS", "SIP_SERVERS", "AIM_SERVERS")
PORT_VARS = ("HTTP_PORTS", "SHELLCODE_PORTS", "ORACLE_PORTS", "SSH_PORTS", "FTP_PORTS", "SIP_PORTS",
             "FILE_DATA_PORTS", "GTP_PORTS")

CLASSTYPES = frozenset("""
not-suspicious unknown bad-unknown attempted-recon successful-recon-limited
successful-recon-largescale attempted-dos successful-dos attempted-user unsuccessful-user
successful-user attempted-admin successful-admin rpc-portmap-decode shellcode-detect
string-detect suspicious-filename-detect suspicious-login system-call-detect tcp-connection
trojan-activity unusual-client-port-connection network-scan denial-of-service
non-standard-protocol protocol-command-decode web-application-activity web-application-attack
misc-activity misc-attack icmp-event inappropriate-content policy-violation
default-login-attempt sdf file-format malware-cnc client-side-exploit
""".split())

_NUM = r"\d+"
_VAR_OR_INT = r"-?\d+|[A-Za-z_]\w*"   # a name refers to an earlier byte_extract
_RATE = {"track", "count", "seconds"}

# option name -> regex its argument must match (None = takes no argument,
# "" = accepted without checking the argument).
OPTIONS: Dict[str, Optional[str]] = {
    # general
    "msg": r'.+', "reference": r"[^,\s]+\s*,\s*.+", "gid": _NUM, "sid": _NUM, "rev": _NUM,
    "classtype": r"[\w-]+", "priority": _NUM, "metadata": "",
    # payload
    "content": "", "protected_content": "", "uricontent": "", "hash": "", "length": _NUM,
    "nocase": None, "rawbytes": None, "depth": _VAR_OR_INT, "offset": _VAR_OR_INT,
    "distance": _VAR_OR_INT, "within": _VAR_OR_INT, "fast_pattern": r"only|\d+\s*,\s*\d+|",
    "http_client_body": None, "http_cookie": None, "http_raw_cookie": None, "http_header": None,
    "http_raw_header": None, "http_method": None, "http_uri": None, "http_raw_uri": None,
    "http_stat_code": None, "http_stat_msg": None, "http_encode": "",
    "urilen": r"(?:[<>]?\s*\d+|\d+\s*<>\s*\d+)(?:\s*,\s*(?:norm|raw))?",
    "isdataat": r"!?\s*(?:\d+|[A-Za-z_]\w*)(?:\s*,\s*(?:relative|rawbytes))*",
    "pcre": "", "pkt_data": None, "file_data": "", "base64_decode": "", "base64_data": None,
    "byte_test": r"[^,]+(?:,[^,]+){3,}", "byte_jump": r"[^,]+(?:,[^,]+){1,}",
    "byte_extract": r"[^,]+(?:,[^,]+){2,}", "byte_math": "", "ftpbounce": None, "asn1": "", "cvs": r"invalid-entry",
    "dce_iface": "", "dce_opnum": "", "dce_stub_data": None, "sip_method": "", "sip_stat_code": "",
    "sip_header": None, "sip_body": None, "gtp_type": "", "gtp_info": "", "gtp_version": "",
    "ssl_version": "", "ssl_state": "", "appid": "", "sd_pattern": "",
    # non-payload
    "fragoffset": r"[!<>]?\s*\d+", "ttl": r"(?:[<>]=?|=)?\s*\d+|\d*\s*-\s*\d*", "tos": r"!?\s*\d+",
    "id": _NUM, "ipopts": r"rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any",
    "fragbits": r"[+*!]?[MDR]+[+*!]?", "dsize": r"[<>]?\s*\d+|\d+\s*<>\s*\d+",
    "flags": r"[!*+]?[FSRPAUCE120]+[!*+]?(?:\s*,\s*[FSRPAUCE120]+)?", "flow": "", "flowbits": "",
    "seq": _NUM, "ack": _NUM, "window": r"!?\s*(?:0x[0-9a-fA-F]+|\d+)",
    "itype": r"[<>]?\s*\d+|\d+\s*<>\s*\d+", "icode": r"[<>]?\s*\d+|\d+\s*<>\s*\d+",
    "icmp_id": _NUM, "icmp_seq": _NUM, "rpc": "", "ip_proto": r"[!<>]?\s*[\w-]+", "sameip": None,
    "stream_reassemble": "", "stream_size": "",
    # post-detection
    "logto": "", "session": "", "resp": "", "react": "", "tag": "",
    "replace": "", "detection_filter": "", "threshold": "",
}

# Common inventions and options that belong to other tools.
HINTS: Dict[str, str] = {
    "count": "use detection_filter:track by_src, count N, seconds S;",
    "seconds": "use detection_filter:track by_src, count N, seconds S;",
    "track": "use detection_filter:track by_src, count N, seconds S;",
    "rate_filter": "it is a snort.conf directive; in a rule use detection_filter:track by_src, count N, seconds S;",
    "event_filter": "it is a snort.conf directive; in a rule use detection_filter:track by_src, count N, seconds S;",
    "severity": "use priority:N; or a classtype",
    "http_user_agent": 'use content:"..."; http_header;',
    "http_host": 'use content:"..."; http_header;',
    "http_request_body": 'use content:"..."; http_client_body;',
    "http_body": 'use content:"..."; http_client_body;',
    "http_response_body": 'use file_data; content:"...";',
    "uri": 'use content:"..."; http_uri;',
    "method": 'use content:"POST"; http_method;',
    "icmp_type": "use itype:N;", "type": "use itype:N; for ICMP type",
    "icmp_code": "use icode:N;", "code": "use icode:N; for ICMP code",
    "size": "use dsize:>N;", "payload_size": "use dsize:>N;", "bsize": "use dsize:>N;",
    "hex": 'put hex bytes between pipes: content:"|45 6e|";',
    "tcp_flags": "use flags:S;", "established": "use flow:to_server,established;",
    "to_server": "use flow:to_server,established;", "to_client": "use flow:to_client,established;",
    "regex": 'use pcre:"/.../i";', "dns_query": "Snort 2.9 has no DNS buffer; match the encoded name with content",
    "protocol": "the protocol goes in the rule header", "action": "the action goes in the rule header",
    "description": 'use msg:"...";', "message": 'use msg:"...";', "revision": "use rev:N;",
}

_CONTENT_MODIFIERS = ("nocase", "rawbytes", "depth", "offset", "distance", "within", "fast_pattern",
                      "http_client_body", "http_cookie", "http_raw_cookie", "http_header", "http_raw_header",
                      "http_method", "http_uri", "http_raw_uri", "http_stat_code", "http_stat_msg")
_CONTENTS = ("content", "uricontent", "protected_content")
_ONCE = ("msg", "sid", "gid", "rev", "classtype", "priority", "dsize", "flags", "flow", "itype", "icode",
         "detection_filter", "threshold")
_FLOW_WORDS = ("to_client", "to_server", "from_client", "from_server", "established", "not_established",
               "stateless", "no_stream", "only_stream", "no_frag", "only_frag")
_FLOW_SERVER, _FLOW_CLIENT = {"to_server", "from_client"}, {"to_client", "from_server"}
_DETECTION = frozenset(OPTIONS) - {"msg", "reference", "gid", "sid", "rev", "classtype", "priority", "metadata",
                                   "flow", "detection_filter", "threshold", "tag", "logto", "session",
                                   "resp", "react", "fast_pattern"}


@dataclass
class Issue:
    level: str            # "error" | "warning"
    message: str
    hint: str = ""

    def __str__(self) -> str:
        return self.message + (f" ({self.hint})" if self.hint else "")


@dataclass
class RuleCheck:
    rule: str                                   # normalised, single line
    issues: List[Issue] = field(default_factory=list)
    fixes: List[str] = field(default_factory=list)   # automatic clean-ups applied
    header: Dict[str, str] = field(default_factory=dict)
    options: List[Tuple[str, Optional[str]]] = field(default_factory=list)

    @property
    def errors(self) -> List[Issue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> List[Issue]:
        return [i for i in self.issues if i.level == "warning"]

    @property
    def valid(self) -> bool:
        return not self.errors

    def get(self, name: str) -> Optional[str]:
        return next((v for n, v in self.options if n == name), None)


# ---- text handling -------------------------------------------------------------

_QUOTES = str.maketrans({"\u201c": '"', "\u201d": '"', "\u201e": '"', "\u201f": '"', "\u2033": '"',
                         "\u2018": "'", "\u2019": "'", "\u00a0": " ", "\u200b": None, "\ufeff": None})


def normalise(text: str) -> Tuple[str, List[str]]:
    """Undo damage that carries no meaning (word-processor quotes, line
    wrapping). Returns the single-line rule and the list of clean-ups."""
    fixes = []
    cleaned = text.translate(_QUOTES).replace("\u2192", "->")
    if cleaned != text and re.search("[\u201c\u201d\u201e\u201f\u2033\u2018\u2019]", text):
        fixes.append("replaced curly quotes with straight quotes")
    joined = re.sub(r"\\[ \t]*\r?\n", " ", cleaned)
    joined = re.sub(r"\s*\r?\n\s*", " ", joined).strip()
    head, paren, body = joined.partition("(")
    # Snort rejects spaces inside a [list] and a missing space before "(".
    tight = re.sub(r"\[[^\]]*\]", lambda m: re.sub(r"\s+", "", m.group(0)), head)
    if tight != head:
        fixes.append("removed spaces inside [ ] lists")
    if paren and tight and not tight[-1].isspace():
        tight += " "
        fixes.append("added a space before the options")
    return tight + paren + body, fixes


# At the start of a line anything that looks like "alert word word" is tried, so
# broken headers are found too; in the middle of a sentence ("check this rule:
# alert tcp ...") only a header with an arrow counts.
_RULE_START = re.compile(
    r"(?im)(?:^[ \t>*`\-]*(?:\d+[.)]\s+)?`?|(?<=[\s:`])(?=\w+\s+(?:tcp|udp|icmp|ip|http|https|dns|ssh|ftp|smtp|tls|ssl)\s+\S+\s+\S+\s+(?:->|<>|<-)))"
    r"((?:%s)\s+\S+\s+\S+)" % "|".join(ACTIONS))
_RULE_SIGN = re.compile(r"\s(?:->|<>|<-|=>)\s|\(.*?\b(?:msg|sid|content|flags|flow)\s*:", re.DOTALL)


def _rule_end(text: str, start: int) -> int:
    """Index just past the closing ')' of the rule starting at `start`."""
    open_at = text.find("(", start)
    if open_at < 0 or "\n\n" in text[start:open_at]:
        nl = text.find("\n", start)
        return nl if nl >= 0 else len(text)
    depth, quoted, i = 0, False, open_at
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            i += 2
            continue
        if ch in '"\u201c\u201d':
            quoted = not quoted
        elif not quoted and ch == "(":
            depth += 1
        elif not quoted and ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        elif text.startswith("\n\n", i) or text.startswith("```", i):
            return i
        i += 1
    return len(text)


def extract_rules(text: str) -> List[str]:
    """Snort rules found in free text or a model reply, as written."""
    rules, pos = [], 0
    text = text or ""
    while True:
        m = _RULE_START.search(text, pos)
        if not m:
            return rules
        start = m.start(1)
        end = _rule_end(text, start)
        candidate = text[start:end].strip().strip("`")
        # Needs a direction arrow or rule options, so prose such as
        # "alert the security team (on call)" is not taken for a rule.
        if _RULE_SIGN.search(candidate.translate(_QUOTES).replace("\u2192", "->")):
            rules.append(candidate)
        pos = max(end, m.end())


def _split_header(header: str) -> List[str]:
    """Split on whitespace, keeping [a, b] lists together."""
    out, cur, depth = [], "", 0
    for ch in header:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch.isspace() and depth <= 0:
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _split_options(body: str) -> List[str]:
    """Snort splits on every ';' that is not escaped, even inside quotes."""
    parts, cur, i = [], "", 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            cur += body[i:i + 2]
            i += 2
            continue
        if body[i] == ";":
            parts.append(cur)
            cur = ""
        else:
            cur += body[i]
        i += 1
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


# ---- header checks ---------------------------------------------------------------

def _check_ip(value: str, side: str, err, warn) -> None:
    v = value.lstrip("!").strip()
    if v.startswith("["):
        if not v.endswith("]"):
            err(f"Unclosed [ in the {side} address '{value}'")
            return
        for item in _split_list(v[1:-1]):
            _check_ip(item, side, err, warn)
        return
    if v.lower() == "any":
        if value.startswith("!"):
            err(f"'!any' is not allowed as the {side} address")
        return
    if v.startswith("$"):
        name = v[1:].strip("()")
        if name in PORT_VARS:
            err(f"${name} is a port variable but is used as the {side} address")
        elif name not in IP_VARS:
            warn(f"${name} is not defined in the standard snort.conf",
                 f"define it there, or use one of ${', $'.join(IP_VARS[:5])}")
        return
    if ":" in v:  # IPv6: leave to Snort
        return
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)(?:/(\d+|\d+\.\d+\.\d+\.\d+))?", v)
    if not m or any(int(o) > 255 for o in m.groups()[:4]) or (m.group(5) or "0").isdigit() and int(m.group(5) or 0) > 32:
        err(f"'{value}' is not a valid {side} address", "use any, $HOME_NET, an IP or CIDR block, or a [list]")


def _split_list(s: str) -> List[str]:
    out, cur, depth = [], "", 0
    for ch in s:
        depth += (ch == "[") - (ch == "]")
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return [x for x in out if x]


def _check_port(value: str, side: str, err, warn) -> None:
    v = value.lstrip("!").strip()
    if v.lower() == "any" and value.startswith("!"):
        err(f"'!any' is not allowed as the {side} port")
        return
    if v.startswith("["):
        if not v.endswith("]"):
            err(f"Unclosed [ in the {side} port '{value}'")
            return
        v = v[1:-1]
    for item in _split_list(v):
        it = item.lstrip("!").strip()
        if it.startswith("["):
            _check_port(it, side, err, warn)
            continue
        if it.lower() == "any":
            if item.startswith("!"):
                err(f"'!any' is not allowed as the {side} port")
            continue
        if it.startswith("$"):
            name = it[1:].strip("()")
            if name in IP_VARS:
                err(f"${name} is an address variable but is used as the {side} port")
            elif name not in PORT_VARS:
                warn(f"${name} is not defined in the standard snort.conf",
                     "define it there with portvar, or use a port number or $HTTP_PORTS")
            continue
        m = re.fullmatch(r"(\d*)(?::(\d*))?", it)
        if not m or it == ":":
            err(f"'{item}' is not a valid {side} port", "use a number, a range such as 1:1024, a [list] or any")
            continue
        lo, hi = m.group(1), m.group(2)
        if any(int(p) > 65535 for p in (lo, hi) if p):
            err(f"{side.capitalize()} port '{item}' is above 65535")
        elif lo and hi and int(lo) > int(hi):
            err(f"{side.capitalize()} port range '{item}' is reversed")


# ---- option checks -----------------------------------------------------------------

def _content_length(raw: str, err) -> Optional[int]:
    """Length in bytes of a content string (without its quotes); reports bad escapes/hex."""
    n, i, in_hex, hexbuf = 0, 0, False, ""
    while i < len(raw):
        ch = raw[i]
        if in_hex:
            if ch == "|":
                digits = re.sub(r"\s", "", hexbuf)
                if not digits:
                    err("Empty hex block || in content")
                    return None
                if re.search(r"[^0-9a-fA-F]", digits):
                    err(f"'|{hexbuf}|' contains characters that are not hex digits",
                        "write plain text outside the pipes")
                    return None
                if any(len(g) % 2 for g in hexbuf.split()) and len(digits) % 2:
                    err(f"'|{hexbuf}|' has an odd number of hex digits", "each byte needs two digits, e.g. |0D 0A|")
                    return None
                n += len(digits) // 2
                in_hex, hexbuf = False, ""
            else:
                hexbuf += ch
        elif ch == "\\":
            if i + 1 >= len(raw):
                err("content ends with a lone backslash", "write a backslash as |5C|")
                return None
            if raw[i + 1] not in '\\";:':
                err(f"'\\{raw[i + 1]}' is not a valid escape in content",
                    "only \\\\ \\\" \\; \\: can be escaped; use |0D 0A| for a line break and |5C| for a backslash")
                return None
            n += 1
            i += 1
        elif ch == "|":
            in_hex = True
        elif ch == '"':
            err('Unescaped " inside content', 'write it as |22|')
            return None
        else:
            n += 1
        i += 1
    if in_hex:
        err("Hex block in content is not closed with |", 'e.g. content:"|45 6e|";')
        return None
    return n


def _quoted(arg: str) -> Optional[Tuple[bool, str, str]]:
    """(negated, inner text, trailing text) of  !"..."  or None if not quoted."""
    m = re.match(r'(!?)\s*"((?:\\.|[^"\\])*)"\s*(.*)$', arg, re.DOTALL)
    return (bool(m.group(1)), m.group(2), m.group(3)) if m else None


def _check_pcre(arg: str, err) -> None:
    m = re.fullmatch(r'!?\s*"(?:/(.*)/|m(\S)(.*)\2)([A-Za-z]*)"', arg, re.DOTALL)
    if not m:
        err(f"pcre:{arg} is not in the form \"/regex/flags\"", 'e.g. pcre:"/union\\s+select/i";')
        return
    bad = set(m.group(4)) - set("ismxAEGRUIPHDMCKSYBO")
    if bad:
        err(f"Unknown pcre flag '{''.join(sorted(bad))}'", "i (ignore case) and U (URI) are the common ones")
    regex = m.group(1) if m.group(1) is not None else m.group(3)
    probe = regex.replace("\\/", "/")
    # Only report what Python and PCRE agree is broken: unbalanced brackets.
    try:
        re.compile(probe)
    except re.error as e:
        if re.search(r"unterminated|unbalanced|missing \)|nothing to repeat", str(e)) and "(?" not in probe:
            err(f"The regular expression in pcre does not compile: {e}")


def _check_flow(arg: str, err, warn) -> None:
    words = [w.strip().lower() for w in arg.split(",") if w.strip()]
    if not words:
        err("flow needs an argument", "e.g. flow:to_server,established;")
    for w in words:
        if w not in _FLOW_WORDS:
            err(f"'{w}' is not a flow keyword", "use to_server or to_client, with established")
    s = set(words)
    if s & _FLOW_SERVER and s & _FLOW_CLIENT:
        err("flow cannot be both to_server and to_client")
    if "stateless" in s and s & (_FLOW_SERVER | _FLOW_CLIENT | {"established"}):
        err("flow:stateless cannot be combined with a direction or established")
    for a, b in (("established", "not_established"), ("no_stream", "only_stream"), ("no_frag", "only_frag")):
        if a in s and b in s:
            err(f"flow cannot be both {a} and {b}")
    if len(words) != len(s):
        warn("flow repeats a keyword")


def _check_rate(name: str, arg: str, err) -> None:
    pairs = {}
    for part in arg.split(","):
        bits = part.split()
        if len(bits) != 2:
            err(f"'{part.strip()}' is not a valid part of {name}",
                f"e.g. {name}:" + ("type limit, " if name == "threshold" else "") + "track by_src, count 5, seconds 60;")
            return
        if bits[0].lower() in pairs:
            err(f"{name} repeats '{bits[0]}'")
            return
        pairs[bits[0].lower()] = bits[1].lower()
    want = _RATE | ({"type"} if name == "threshold" else set())
    if set(pairs) != want:
        extra, missing = sorted(set(pairs) - want), sorted(want - set(pairs))
        err(f"{name} needs exactly: {', '.join(sorted(want))}"
            + (f"; remove {', '.join(extra)}" if extra else "") + (f"; add {', '.join(missing)}" if missing else ""),
            f"e.g. {name}:" + ("type limit, " if name == "threshold" else "") + "track by_src, count 5, seconds 60;")
        return
    if pairs["track"] not in ("by_src", "by_dst"):
        err(f"{name}: track must be by_src or by_dst, not '{pairs['track']}'")
    if name == "threshold" and pairs["type"] not in ("limit", "threshold", "both"):
        err("threshold: type must be limit, threshold or both")
    for k in ("count", "seconds"):
        if not pairs[k].isdigit() or int(pairs[k]) < 1:
            err(f"{name}: {k} must be a positive number")


def _unknown_option(name: str) -> str:
    if name in HINTS:
        return HINTS[name]
    if "." in name:
        base = name.replace(".", "_")
        return HINTS.get(base) or (f"dotted names are Suricata syntax; in Snort 2.9 put {base}; after the content"
                                   if base in OPTIONS else "dotted names are Suricata syntax, not Snort 2.9")
    close = difflib.get_close_matches(name, OPTIONS, n=1, cutoff=0.75)
    return f"did you mean {close[0]}?" if close else "it does not exist in Snort 2.9; remove it"


# ---- entry point ---------------------------------------------------------------------

def check_rule(text: str) -> RuleCheck:
    """Parse one rule and report what Snort 2.9 would reject."""
    rule, fixes = normalise(text)
    res = RuleCheck(rule=rule, fixes=fixes)

    def report(level, msg, hint):
        for i in res.issues:
            if i.message == msg:
                if level == "error":
                    i.level = "error"
                return
        res.issues.append(Issue(level, msg, hint))

    def err(msg, hint=""):
        report("error", msg, hint)

    def warn(msg, hint=""):
        report("warning", msg, hint)

    open_at = rule.find("(")
    head = rule if open_at < 0 else rule[:open_at]
    parts = _split_header(head)
    if not parts or parts[0].lower() not in ACTIONS:
        err(f"A rule must start with an action such as alert, not '{parts[0] if parts else ''}'")
        return res
    if len(parts) > 1 and parts[1].lower() not in PROTOCOLS:
        err(f"'{parts[1]}' is not a Snort 2.9 protocol",
            "use tcp, udp, icmp or ip; for HTTP use tcp with $HTTP_PORTS, for DNS use udp with port 53")
    arrows = [i for i, p in enumerate(parts) if p in ("->", "<>", "<-", "=>", "<->", "-->")]
    if len(arrows) != 1:
        err("The header needs one direction arrow",
            "format: action protocol source_ip source_port -> destination_ip destination_port (options)")
        return res
    arrow = parts[arrows[0]]
    if arrow not in ("->", "<>"):
        err(f"'{arrow}' is not a valid direction", "use -> (swap the two sides if needed) or <> for both ways")
    src, dst = parts[2:arrows[0]], parts[arrows[0] + 1:]
    if len(src) != 2 or len(dst) != 2:
        err("The header needs an address and a port on each side of the arrow",
            "format: action protocol source_ip source_port -> destination_ip destination_port (options); "
            "use any when a port does not apply")
    else:
        res.header = dict(action=parts[0].lower(), proto=parts[1].lower(), src=src[0], sport=src[1],
                          dir=arrow, dst=dst[0], dport=dst[1])
        # Snort ignores port values in icmp and ip rules.
        port_err = err if parts[1].lower() in ("tcp", "udp") else warn
        _check_ip(src[0], "source", err, warn)
        _check_port(src[1], "source", port_err, warn)
        _check_ip(dst[0], "destination", err, warn)
        _check_port(dst[1], "destination", port_err, warn)

    if open_at < 0:
        err("The rule has no options in parentheses", 'e.g. (msg:"..."; sid:1000001; rev:1;)')
        return res
    if not rule.endswith(")"):
        err("The options must end with a closing )")
        body = rule[open_at + 1:]
    else:
        body = rule[open_at + 1:-1]

    _check_options(res, body, err, warn)
    return res


def _check_options(res: RuleCheck, body: str, err, warn) -> None:
    proto = res.header.get("proto", "")
    seen: Dict[str, int] = {}
    last = None          # the current content: dict(name, length, mods, values)
    variables = set()    # names defined by byte_extract / byte_math
    for raw in _split_options(body):
        name, colon, arg = raw.partition(":")
        name, arg = name.strip().lower(), arg.strip()
        if not re.fullmatch(r"[\w.\-]+", name):
            if '"' in raw or "\\" in raw:
                err(f"Cannot read '{raw[:60]}'", "a ; inside quotes must be written as |3B|, and every option ends with ;")
            else:
                err(f"'{raw[:60]}' is not a rule option", "every option is name:value; or name;")
            continue
        res.options.append((name, arg if colon else None))
        if name not in OPTIONS:
            err(f"'{name}' is not a Snort 2.9 rule option", _unknown_option(name))
            continue
        seen[name] = seen.get(name, 0) + 1
        if seen[name] == 2 and name in _ONCE:
            err(f"{name} may appear only once in a rule")
        spec = OPTIONS[name]
        if spec is None and arg:
            (warn if name == "sameip" else err)(f"{name} takes no value (got '{arg[:40]}')", f"write {name};")
        elif spec and not re.fullmatch(spec, arg, re.IGNORECASE if name in ("flags", "fragbits") else 0):
            (warn if name == "reference" else err)(
                f"{name}:{arg[:60]} is not valid" if arg else f"{name} needs a value", _ARG_HINTS.get(name, ""))
        elif spec is _VAR_OR_INT and re.match(r"[A-Za-z_]", arg) and arg not in variables:
            err(f"{name}:{arg} refers to '{arg}', which no earlier byte_extract defines", f"use a number, e.g. {name}:10;")

        if name in _CONTENTS:
            last = _check_content(name, arg, err, warn)
        elif name in _CONTENT_MODIFIERS:
            _check_modifier(name, arg, last, err, warn)
            if name == "fast_pattern" and seen[name] == 2:
                err("fast_pattern may be used only once in a rule")
        elif name in ("byte_extract", "byte_math"):
            variables.update(re.findall(r"[A-Za-z_]\w*", arg))
        elif name in ("hash", "length") and last is None:
            err(f"{name} must come after protected_content")
        elif name == "base64_data" and "base64_decode" not in seen:
            err("base64_data needs base64_decode before it")
        elif name == "flowbits":
            op, _, tag = arg.partition(",")
            if op.strip() not in ("set", "setx", "unset", "toggle", "isset", "isnotset", "noalert", "reset"):
                err(f"flowbits:{op.strip()} is not valid", "e.g. flowbits:set,name; or flowbits:isset,name;")
            elif op.strip() not in ("noalert", "reset") and not tag.strip():
                err(f"flowbits:{op.strip()} needs a name", "e.g. flowbits:isset,name;")
        elif name == "ip_proto" and proto in PROTOCOLS and proto != "ip":
            err(f"ip_proto only works in ip rules, not {proto}", "the header already sets the protocol; remove it")
        elif name == "msg":
            if arg.startswith('"') and not re.fullmatch(r'"(?:\\.|[^"\\])*"', arg):
                err("The msg text is not closed properly", 'write msg:"text"; and put ; after the closing quote')
        elif name == "pcre":
            _check_pcre(arg, err)
        elif name == "flow":
            _check_flow(arg, err, warn)
            if proto == "icmp":
                err("flow cannot be used in icmp rules", "remove flow")
        elif name in ("detection_filter", "threshold"):
            _check_rate(name, arg, err)
        elif name == "classtype" and arg not in CLASSTYPES:
            close = difflib.get_close_matches(arg, CLASSTYPES, n=1, cutoff=0.5)
            err(f"classtype '{arg}' is not defined in Snort's classification.config",
                f"use {close[0]}" if close else "e.g. attempted-recon, web-application-attack, trojan-activity")
        elif name in ("flags", "seq", "ack", "window") and proto in ("udp", "icmp", "ip"):
            err(f"{name} only works in tcp rules, not {proto}")
        elif name in ("itype", "icode", "icmp_id", "icmp_seq") and proto in ("tcp", "udp", "ip"):
            err(f"{name} only works in icmp rules, not {proto}")

    if "sid" not in seen:
        err("The rule has no sid", "every rule needs a unique sid, e.g. sid:1000001;")
    elif (res.get("sid") or "").isdigit() and int(res.get("sid")) < 1000000:
        warn(f"sid {res.get('sid')} is in the range reserved for Snort's own rules", "use 1000000 or above for local rules")
    if "msg" not in seen:
        warn("The rule has no msg, so its alerts will have no description")
    if "threshold" in seen and "detection_filter" in seen:
        err("threshold and detection_filter cannot be used in the same rule", "keep only detection_filter")
    elif "threshold" in seen:
        warn("threshold inside a rule is deprecated", "use detection_filter in new rules")
    if not any(n in _DETECTION for n in seen) and res.header:
        h = res.header
        if h["sport"].lower() == "any" and h["dport"].lower() == "any" and h["proto"] != "icmp":
            warn("The rule has no port and no payload or header condition, so it matches almost all traffic")


_ARG_HINTS = {
    "dsize": "use >N, <N, N or N<>M; >= is not supported",
    "flags": "use letters: S SYN, A ACK, F FIN, R RST, P PSH, U URG, 0 none; e.g. flags:S;",
    "sid": "sid must be a number", "rev": "rev must be a number", "priority": "priority must be a number",
    "itype": "ICMP type is a number: 8 echo request, 0 echo reply", "icode": "ICMP code is a number",
    "byte_test": "format: byte_test:bytes,operator,value,offset;",
    "byte_jump": "format: byte_jump:bytes,offset;", "isdataat": "format: isdataat:N,relative;",
    "reference": "format: reference:cve,2021-44228;", "fast_pattern": "write fast_pattern; or fast_pattern:only;",
}


def _check_content(name: str, arg: str, err, warn) -> Dict:
    info = {"name": name, "length": None, "mods": set(), "values": {}}
    q = _quoted(arg)
    if not q:
        err(f"{name} must be in straight double quotes", f'e.g. {name}:"text"; and write ; inside it as |3B|')
        return info
    _, inner, tail = q
    if not inner:
        err(f"{name} is empty")
        return info
    if name != "protected_content":
        info["length"] = _content_length(inner, err)
    if tail:  # Snort 2.9.20 also accepts  content:"x", nocase, depth 5
        if not tail.startswith(","):
            err(f"Unexpected text after the closing quote of {name}: '{tail[:40]}'", "end the option with ;")
            return info
        for item in _split_list(tail[1:]):
            bits = item.replace(":", " ").split(None, 1)
            mod = bits[0].lower()
            if mod not in _CONTENT_MODIFIERS:
                err(f"'{mod}' is not a content modifier", _unknown_option(mod))
            else:
                _check_modifier(mod, bits[1] if len(bits) > 1 else "", info, err, warn)
    return info


def _check_modifier(name: str, arg: str, last: Optional[Dict], err, warn) -> None:
    if last is None:
        err(f"{name} must come after the content it modifies")
        return
    mods = last["mods"]
    # Snort treats offset:0 / distance:0 as "not set", so a clash with one of
    # those still loads; it is reported as a warning because it is a mistake.
    def clash(others):
        return err if any(last["values"].get(o) != "0" for o in others) else warn

    if name in mods and name != "nocase":
        report = warn if name.startswith("http_") else clash([name])
        report(f"{name} is given twice for the same content", "it applies to the content before it")
    absolute, relative = mods & {"depth", "offset"}, mods & {"distance", "within"}
    others = absolute if name in ("distance", "within") else relative if name in ("depth", "offset") else ()
    if others:
        clash(others)("The same content uses offset/depth together with distance/within",
                      "offset/depth count from the start of the payload, distance/within from the previous "
                      "match; use one pair")
    mods.add(name)
    last["values"][name] = arg
    if name in ("depth", "within") and re.fullmatch(r"-?\d+", arg) and last["length"]:
        if int(arg) < last["length"]:
            err(f"{name}:{arg} is shorter than the {last['length']}-byte content before it, so it can never match",
                f"use {name}:{last['length']}; or more")
    http = [m for m in mods if m.startswith("http_")]
    if "rawbytes" in mods and http:
        err(f"rawbytes cannot be combined with {http[0]}", "remove rawbytes")
    if "fast_pattern" in mods and mods & {"http_cookie", "http_raw_uri", "http_raw_header", "http_raw_cookie",
                                          "http_method", "http_stat_code", "http_stat_msg"}:
        err(f"fast_pattern cannot be used with {http[0]}", "remove fast_pattern")
    if last["name"] == "uricontent" and http:
        warn(f"{http[0]} has no use after uricontent", "uricontent already searches the URI; or use content with http_uri")
    if len(http) > 1:
        warn("One content is limited to two different http_ buffers", "write a separate content for each buffer")
