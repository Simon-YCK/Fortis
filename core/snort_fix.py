"""
Comparing a Snort rule with the request it came from, and repairing it (E-03).

The first evaluation run showed that rules which Snort loads often still miss
the attack, for a few recurring reasons: conditions stated in the request
were left out (a ping rule without itype:8), or contradicted (a rule for SYN
packets that requires an established session). It also showed that the model
tends to repeat the same draft when told about such an error.

So each check here is paired, where the repair is unambiguous, with a repair
that a program applies directly. Everything that was changed is reported to
the user. Checks only use facts stated in the request; when in doubt they
stay silent.
"""
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import snort_rules
from .snort_rules import RuleCheck, check_rule

_CONTENTS = ("content", "uricontent")
_FLAG_LETTER = {"SYN": "S", "FIN": "F", "PSH": "P", "PUSH": "P", "URG": "U", "URGENT": "U", "ACK": "A", "RST": "R"}


# ---- an editable rule -----------------------------------------------------------

@dataclass
class Draft:
    """A parsed rule whose header and options can be changed."""
    header: Dict[str, str]
    options: List[List[Optional[str]]] = field(default_factory=list)

    @classmethod
    def of(cls, chk: RuleCheck) -> "Draft":
        return cls(dict(chk.header), [[n, v] for n, v in chk.options])

    def text(self) -> str:
        h = self.header
        body = " ".join(f"{n}:{v};" if v is not None else f"{n};" for n, v in self.options)
        return f"{h['action']} {h['proto']} {h['src']} {h['sport']} {h['dir']} {h['dst']} {h['dport']} ({body})"

    def remove(self, name: str) -> None:
        self.options = [o for o in self.options if o[0] != name]

    def set(self, name: str, value: Optional[str]) -> None:
        for o in self.options:
            if o[0] == name:
                o[1] = value
                return
        self.insert([[name, value]])

    def insert(self, new: List[List[Optional[str]]]) -> None:
        """Add options before the bookkeeping ones (classtype, sid, ...)."""
        at = next((i for i, o in enumerate(self.options)
                   if o[0] in ("detection_filter", "threshold", "classtype", "reference", "metadata", "priority", "sid",
                               "rev", "gid") and all(p[0] not in _CONTENTS for p in self.options[i:])), len(self.options))
        self.options[at:at] = new

    def contents(self) -> List[Tuple[int, int]]:
        """(start, end) of each content together with its modifiers."""
        out = []
        for i, o in enumerate(self.options):
            if o[0] in _CONTENTS:
                j = i + 1
                while j < len(self.options) and self.options[j][0] in snort_rules._CONTENT_MODIFIERS:
                    j += 1
                out.append((i, j))
        return out

    def drop_content(self, start: int, end: int) -> None:
        del self.options[start:end]
        # What followed may have been positioned relative to the removed match.
        nxt = next(((i, j) for i, j in self.contents() if i >= start), None)
        if nxt:
            i, j = nxt
            self.options[i:j] = [o for o in self.options[i:j] if o[0] not in ("distance", "within")]


def content_bytes(value: Optional[str]) -> bytes:
    q = re.match(r'!?\s*"((?:\\.|[^"\\])*)"', value or "")
    if not q:
        return b""
    out = b""
    for i, part in enumerate(q.group(1).split("|")):
        if i % 2:
            digits = re.sub(r"\s", "", part)
            out += bytes.fromhex(digits) if re.fullmatch(r"(?:[0-9a-fA-F]{2})*", digits) else b""
        else:
            out += re.sub(r"\\(.)", r"\1", part).encode("utf-8", "ignore")
    return out


def quote_content(data: bytes) -> str:
    """bytes -> a content string: printable text as text, the rest as |hex|."""
    out, hexes = "", []
    for b in data:
        ch = chr(b)
        if ch.isascii() and ch.isprintable() and ch not in '";:|\\':
            if hexes:
                out += "|" + " ".join(hexes) + "|"
                hexes = []
            out += ch
        else:
            hexes.append(f"{b:02X}")
    return '"' + out + ("|" + " ".join(hexes) + "|" if hexes else "") + '"'


def payloads(chk: RuleCheck) -> List[bytes]:
    return [content_bytes(v) for n, v in chk.options if n in _CONTENTS]


# ---- repairs to the text before parsing ----------------------------------------------

def repair_text(rule: str) -> Tuple[str, List[str]]:
    """Two mistakes that keep a rule from being parsed as intended."""
    notes = []

    def merge(m):
        return '"|' + " ".join(re.findall(r"[0-9a-fA-F]{2}", m.group(1))) + '|"'

    fixed = re.sub(r'"(\|[0-9a-fA-F]{2}(?:\|[0-9a-fA-F]{2})+\|?)"', merge, rule)
    if fixed != rule:
        notes.append("Hex bytes were written as |2F|65|, where every second byte is read as plain text; now |2F 65|")
    head, paren, rest = fixed.partition("(")
    joined = re.sub(r"(\$\w+|\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s+(!\S+)(?=\s+\S+\s*(?:->|<>|$))", r"[\1,\2]", head.rstrip())
    if joined != head.rstrip():
        fixed = joined + " " + paren + rest
        notes.append("An address and its exception must be one list: [$HOME_NET,!address]")
    return fixed, notes


# ---- facts stated in the request -----------------------------------------------------

@dataclass
class Need:
    message: str                                   # what is wrong with the rule
    ok: Callable[[RuleCheck], bool]
    fix: Optional[Callable[[Draft], None]] = None


def _flow(chk: RuleCheck) -> str:
    return (chk.get("flow") or "").replace(" ", "").lower()


def _established(chk: RuleCheck) -> bool:
    return "established" in _flow(chk) and "not_established" not in _flow(chk)


def _wanted_flags(t: str) -> Optional[str]:
    if re.search(r"\bnull\s+scan|\bno\s+(?:tcp\s+)?flags?\b|\bwithout\s+(?:any\s+)?(?:tcp\s+)?flags?\b", t, re.IGNORECASE):
        return "0"
    if re.search(r"\bflags?\b", t, re.IGNORECASE):
        names = [n for n in re.findall(r"\b(SYN|FIN|PSH|PUSH|URG|URGENT|ACK|RST)\b", t)]
        if names:
            letters = {_FLAG_LETTER[n] for n in names}
            return "".join(c for c in "FSRPAU" if c in letters)
    if re.search(r"\bx-?mas\b|\bchristmas\s+tree\b", t, re.IGNORECASE):
        return "FPU"
    if re.search(r"\bfin\s+scan", t, re.IGNORECASE):
        return "F"
    if re.search(r"\bSYN\s+(?:packets?|scan|flood)\b|\binitial\s+SYN\b|\bconnection\s+attempts?\b|"
                 r"\b(?:attempts?|tries|try|tried|trying)\s+to\s+(?:connect|open\s+a\s+(?:tcp\s+)?connection)\b", t, re.IGNORECASE) \
            and not re.search(r"\bestablished\b|\bpayload\b|\bcontain", t, re.IGNORECASE):
        return "S"
    return None


def _set_flags(letters: str) -> Callable[[Draft], None]:
    def fix(d: Draft) -> None:
        d.remove("flow")                    # these packets are outside an established session
        d.remove("flags")
        d.insert([["flags", letters]])
    return fix


def _same_flags(value: Optional[str], letters: str) -> bool:
    return set((value or "").split(",")[0].upper().strip("+*!")) == set(letters)


def _number(word: str) -> int:
    return int(word.replace(",", ""))


def _domains(t: str) -> List[str]:
    if not re.search(r"\bdns\b|\bdomain\b|\bresolv|\blook(?:s|ing)?\s*up\b", t, re.IGNORECASE):
        return []
    return [d for d in re.findall(r"(?<![\w/@.-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-])", t) if not d.lower().endswith((".conf", ".pcap"))]


def dns_labels(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in name.strip(".").split("."))


def needs(request: str) -> List[Need]:
    """Conditions that the request states and that the rule must contain."""
    t = request.translate(snort_rules._QUOTES)
    out: List[Need] = []

    if re.search(r"\becho\s+requests?\b|\bping(?:s|ed|ing)?\b", t, re.IGNORECASE) and not re.search(r"\becho\s+repl", t, re.IGNORECASE):
        out.append(Need("A ping is ICMP type 8; without itype:8 the rule matches every ICMP packet",
                        lambda c: c.header.get("proto") != "icmp" or c.get("itype") == "8", lambda d: d.set("itype", "8")))
    elif re.search(r"\becho\s+repl", t, re.IGNORECASE):
        out.append(Need("An echo reply is ICMP type 0, so the rule needs itype:0",
                        lambda c: c.header.get("proto") != "icmp" or c.get("itype") == "0", lambda d: d.set("itype", "0")))

    flags = _wanted_flags(t)
    if flags:
        what = {"0": "no TCP flags", "S": "the SYN packet of a new connection"}.get(flags, f"the TCP flags {flags}")
        out.append(Need(f"The request is about {what}, so the rule needs flags:{flags}; and must not require an established session",
                        lambda c: c.header.get("proto") != "tcp" or (_same_flags(c.get("flags"), flags) and not _established(c)),
                        _set_flags(flags)))

    m = re.search(r"\b(?:larger|bigger|greater|longer|more)\s+than\s+([\d,]+)\s*(?:-|\s)?bytes?\b", t, re.IGNORECASE)
    if m:
        n = _number(m.group(1))
        out.append(Need(f"The request asks for a payload larger than {n} bytes: dsize:>{n};",
                        lambda c: re.sub(r"\s", "", c.get("dsize") or "") == f">{n}", lambda d: d.set("dsize", f">{n}")))

    m = re.search(r"\b(?:more\s+than|over|at\s+least|exceeds?)\s+(\d+)\b(?!\s*-?bytes?)[^.]*?\b(?:within|in|per|every|during)\s+"
                  r"(?:the\s+same\s+|an?\s+|one\s+)?(\d+)?\s*-?(second|minute|hour)s?\b", t, re.IGNORECASE)
    if m:
        count = int(m.group(1))
        secs = int(m.group(2) or 1) * {"second": 1, "minute": 60, "hour": 3600}[m.group(3).lower()]
        track = "by_dst" if re.search(r"\bto\s+the\s+same\b|\bsame\s+(?:destination|target|server)\b", t, re.IGNORECASE) else "by_src"

        def rate_ok(c):
            v = " ".join((c.get("detection_filter") or c.get("threshold") or "").split())
            return bool(re.search(rf"\bcount {count}\b", v) and re.search(rf"\bseconds {secs}\b", v))

        def rate_fix(d):
            d.remove("threshold")
            d.set("detection_filter", f"track {track}, count {count}, seconds {secs}")
        out.append(Need(f"The request sets a rate: detection_filter:track {track}, count {count}, seconds {secs};", rate_ok, rate_fix))

    for name in _domains(t):
        enc = dns_labels(name)

        def dns_ok(c, enc=enc):
            return "53" not in (c.header.get("dport"), c.header.get("sport")) or \
                any(enc.lower() in p.lower() for p in payloads(c))

        def dns_fix(d, enc=enc, name=name):
            words = [w.encode().lower() for w in name.split(".")]
            for i, j in reversed(d.contents()):
                if any(w in content_bytes(d.options[i][1]).lower() for w in words):
                    d.drop_content(i, j)
            # A backslash-free, exact form: length byte, label, length byte, label ...
            text = "".join(f"|{enc_len:02X}|{w}" for enc_len, w in ((len(w), w) for w in name.split(".")))
            d.insert([["content", f'"{text}"'], ["nocase", None]])
        out.append(Need(f"DNS sends {name} as length-prefixed labels, so the content must be written that way", dns_ok, dns_fix))

    if re.search(r"\bany\s+(?:letter\s+)?case\b|\bcase[- ]?insensitiv|\bregardless\s+of\s+(?:letter\s+)?case\b|\bignor\w*\s+(?:letter\s+)?case\b|"
                 r"\bupper\s*(?:-|\s)?or\s+lower", t, re.IGNORECASE):
        def lacks(options_from):
            return [i for i, j in options_from.contents()
                    if re.search(rb"[A-Za-z]{3}", content_bytes(options_from.options[i][1]))
                    and not any(o[0] == "nocase" for o in options_from.options[i:j]) and "nocase" not in (options_from.options[i][1] or "")]

        def case_fix(d):
            for i in reversed(lacks(d)):
                d.options.insert(i + 1, ["nocase", None])
        out.append(Need("The request wants any letter case, so text contents need nocase",
                        lambda c: not c.header or not lacks(Draft.of(c)), case_fix))

    if re.search(r"\b(?:URI|URL)\b", t):
        def uri_ok(c):
            names = {n for n, _ in c.options}
            return not names & {"content", "uricontent", "pcre"} or bool(names & {"http_uri", "http_raw_uri", "uricontent"}) or \
                any(n == "pcre" and re.search(r'/[a-zA-Z]*[UI][a-zA-Z]*"$', v or "") for n, v in c.options)

        def uri_fix(d):
            spans = d.contents()
            pick = [s for s in spans if not any(o[0].startswith("http_") for o in d.options[s[0]:s[1]])]
            if len(spans) == 1 and pick:
                i, j = pick[0]
                d.options[i:j] = [o for o in d.options[i:j] if o[0] not in ("offset", "depth")] + [["http_uri", None]]
        out.append(Need("The request is about the URI: add http_uri, which also decodes %20 and similar", uri_ok, uri_fix))

    m = re.search(r"\bport\s+(\d{1,5})\s+(?:on|of|at)\s+(?:an?\s+|any\s+|the\s+|our\s+)?(external|outside|remote|home|internal|inside)\b", t, re.IGNORECASE)
    if m:
        port, home = m.group(1), m.group(2).lower() in ("home", "internal", "inside")

        def wrong_side(h):
            own = {"src": "sport", "dst": "dport"}
            return any(h.get(own[a]) == port and h.get(own[b], "").lower() == "any"
                       and h.get(a) == ("$EXTERNAL_NET" if home else "$HOME_NET") for a, b in (("src", "dst"), ("dst", "src")))

        def side_fix(d):
            h = d.header
            h["sport"], h["dport"] = h["dport"], h["sport"]
            for o in d.options:
                if o[0] == "flow" and o[1]:
                    o[1] = re.sub(r"to_\w+|from_\w+", "to_server" if h["dport"] == port else "to_client", o[1])
        out.append(Need(f"Port {port} is on the {'home' if home else 'external'} side in the request, but on the other side in the rule",
                        lambda c: not wrong_side(c.header), side_fix))

    for m in re.finditer(r"\b(?:except|excluding|other\s+than|apart\s+from|but\s+not)\b[^.;]*?(\d+\.\d+\.\d+\.\d+)", t, re.IGNORECASE):
        ip = m.group(1)
        out.append(Need(f"{ip} must be excluded in the header, e.g. [$HOME_NET,!{ip}] or !{ip}",
                        lambda c, ip=ip: any("!" + ip in c.header.get(k, "") or re.search(r"!\[[^\]]*" + re.escape(ip), c.header.get(k, ""))
                                             for k in ("src", "dst"))))
    return out


# ---- mistakes that do not depend on the request -------------------------------------------

def _http_reply_body(c: RuleCheck) -> bool:
    """A short depth at the start of an HTTP reply sees the status line, not the file."""
    h = c.header
    if h.get("proto") != "tcp" or not (h.get("sport") in ("80", "8080", "$HTTP_PORTS")) or any(n in ("file_data", "pkt_data") for n, _ in c.options):
        return False
    d = Draft.of(c)
    for i, j in d.contents():
        mods = {o[0]: o[1] for o in d.options[i:j]}
        body = content_bytes(d.options[i][1])
        if mods.get("depth", "").isdigit() and int(mods["depth"]) <= len(body) + 4 and mods.get("offset", "0") == "0" \
                and not body.upper().startswith(b"HTTP") and not any(k.startswith("http_") for k in mods):
            return True
    return False


def _add_file_data(d: Draft) -> None:
    for i, j in d.contents():
        if any(o[0] == "depth" for o in d.options[i:j]):
            d.options.insert(i, ["file_data", None])
            return


def _drop_empty_contents(d: Draft) -> None:
    for i, j in reversed(d.contents()):
        if re.fullmatch(r'!?\s*""', d.options[i][1] or ""):
            d.drop_content(i, j)


def _widen(d: Draft) -> None:
    for i, j in d.contents():
        n = len(content_bytes(d.options[i][1]))
        for o in d.options[i:j]:
            if o[0] in ("depth", "within") and (o[1] or "").isdigit() and int(o[1]) < n:
                o[1] = str(n)


def _short_window(c: RuleCheck) -> bool:
    d = Draft.of(c)
    return any(o[0] in ("depth", "within") and (o[1] or "").isdigit() and int(o[1]) < len(content_bytes(d.options[i][1]))
               for i, j in d.contents() for o in d.options[i:j])


def _udp_flow(d: Draft) -> None:
    for o in d.options:
        if o[0] == "flow":
            o[1] = ",".join(w for w in (o[1] or "").replace(" ", "").split(",") if w != "established")
    d.options = [o for o in d.options if o[0] != "flow" or o[1]]


GENERAL: List[Need] = [
    Need("flow cannot be used in icmp rules", lambda c: c.header.get("proto") != "icmp" or not c.get("flow"), lambda d: d.remove("flow")),
    Need("In udp, flow:established needs traffic in both directions first, so a single request never matches",
         lambda c: c.header.get("proto") != "udp" or not _established(c), _udp_flow),
    Need("flags:S describes a packet outside an established session, but flow requires established",
         lambda c: not (_established(c) and any(_same_flags(c.get("flags"), f) for f in ("S", "0", "F", "FPU", "SF"))) or not c.get("flags"),
         lambda d: d.remove("flow")),
    Need("An empty content matches nothing", lambda c: not any(re.fullmatch(r'!?\s*""', v or "") for n, v in c.options if n in _CONTENTS),
         _drop_empty_contents),
    Need("depth or within was shorter than the content it applies to", lambda c: not _short_window(c), _widen),
    Need("An HTTP reply starts with its headers; file_data; is needed to look at the start of the file", lambda c: not _http_reply_body(c),
         _add_file_data),
]


def _no_payload_packet(c: RuleCheck) -> bool:
    """SYN, NULL and scan packets carry no data, so payload conditions never match."""
    f = (c.get("flags") or "").split(",")[0].upper().strip("+*!")
    bare = f in ("S", "0", "F") or set(f) in ({"F", "P", "U"}, {"S", "F"})
    return c.header.get("proto") == "tcp" and bare and any(
        n in _CONTENTS + ("pcre", "file_data") or (n == "dsize" and not re.match(r"\s*(?:0|<)", v or "")) for n, v in c.options)


def _drop_payload(d: Draft) -> None:
    for i, j in reversed(d.contents()):
        d.drop_content(i, j)
    d.options = [o for o in d.options if o[0] not in ("pcre", "file_data", "dsize")]


def _backwards(c: RuleCheck) -> bool:
    h, f = c.header, _flow(c)
    def service(p):
        return bool(p) and p.lower() != "any" and not p.startswith("!")
    if h.get("dir") != "->" or h.get("proto") != "tcp":
        return False
    return (service(h.get("sport")) and not service(h.get("dport")) and bool(re.search("to_server|from_client", f))) or \
           (service(h.get("dport")) and not service(h.get("sport")) and bool(re.search("to_client|from_server", f)))


def _turn_flow(d: Draft) -> None:
    swap = {"to_server": "to_client", "from_client": "to_client", "to_client": "to_server", "from_server": "to_server"}
    for o in d.options:
        if o[0] == "flow":
            o[1] = re.sub(r"to_server|from_client|to_client|from_server", lambda m: swap[m.group(0)], o[1] or "")


GENERAL += [
    Need("The flow direction contradicted the ports: traffic to a service port is to_server, traffic from it is to_client",
         lambda c: not _backwards(c), _turn_flow),
]


# ---- applying the repairs ---------------------------------------------------------------------

def _missing_payload(d: Draft, data: bytes, nocase: bool) -> None:
    """Replace fragments of `data` with one content that holds all of it."""
    for i, j in reversed(d.contents()):
        have = content_bytes(d.options[i][1])
        if len(have) > 2 and have.lower() in data.lower():
            d.drop_content(i, j)
    d.insert([["content", quote_content(data)]] + ([["nocase", None]] if nocase else []))


def repair(chk: RuleCheck, request: str, exact: List[Tuple[bytes, str]] = (), general_only: bool = False) -> Tuple[RuleCheck, List[str], List[str]]:
    """(rule after repairs, what was repaired, what is still wrong).

    `exact` lists byte strings that the request spells out, with a message.
    A repair is kept only if it does not introduce a syntax error."""
    done, open_ = [], []
    if not chk.header:
        return chk, done, open_
    any_case = any("nocase" in n.message for n in needs(request))
    todo = GENERAL + needs(request)
    if not general_only and not re.search(r"\bpayload|\bcontain|\bbytes?\b", request, re.IGNORECASE):
        # Checked last, because an earlier repair may have added the flags.
        todo.append(Need("A packet with only these flags carries no data, so content, pcre and dsize conditions never match",
                         lambda c: not _no_payload_packet(c), _drop_payload))
    if not general_only and not re.search(r"\boffset|\bdepth|\bfirst\b|\bstart|\bbegin|\bwithin\b|\bposition", request, re.IGNORECASE):
        todo.append(Need("An offset that the request does not mention was removed, because the text can appear anywhere",
                         lambda c: not any(n == "offset" and (v or "0") != "0" for n, v in c.options),
                         lambda d: setattr(d, "options", [o for o in d.options if o[0] not in ("offset", "depth")])))
    for data, message in exact:
        todo.append(Need(message, lambda c, data=data: any(data.lower() in p.lower() for p in payloads(c)),
                         lambda d, data=data: _missing_payload(d, data, any_case)))
    for need in todo:
        if need.ok(chk):
            continue
        if need.fix:
            draft = Draft.of(chk)
            need.fix(draft)
            new = check_rule(draft.text())
            if need.ok(new) and len(new.errors) <= len(chk.errors):
                new.fixes = chk.fixes
                chk = new
                done.append(need.message)
                continue
        open_.append(need.message)
    return chk, done, open_
