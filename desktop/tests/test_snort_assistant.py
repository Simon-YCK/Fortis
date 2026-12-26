"""
E-03: Snort rule checker (core/snort_rules.py) and the draft / check /
correct loop (core/snort_assist.py). The expected verdicts below were
confirmed with Snort 2.9.20; the large comparison against a real Snort is
tools/snort/compare_with_snort.py, which is not run here.
"""
import asyncio

import pytest
from fastapi.testclient import TestClient

from core import snort_assist, store
from core.config import settings
from core.snort_rules import check_rule, extract_rules
from server.app import app as server_app

GOOD = ('alert tcp $EXTERNAL_NET any -> $HOME_NET 2401 (msg:"CVS"; flow:to_server,established; '
        'content:"|45 6e 74 72 79|"; offset:0; depth:18; dsize:>512; sid:3111111; rev:1;)')


def tcp(options, proto="tcp", port="80"):
    return f'alert {proto} any any -> any {port} (msg:"t"; {options} sid:1000001;)'


# ---- checker: rules Snort loads ---------------------------------------------------

@pytest.mark.parametrize("rule", [
    GOOD,
    'alert icmp any any -> any any (msg: "ping detected"; sid: 1000001)',          # lecture example, no final ;
    tcp('content:"/etc/passwd"; http_uri; nocase;'),
    tcp('content:"a"; content:"b"; distance:0; within:10;'),
    tcp('content:"a|3B|b\\;c";'),
    tcp('content:"x", nocase, depth 5;'),
    tcp('pcre:"/union\\s+select/Ui";'),
    tcp("detection_filter:track by_src, count 5, seconds 60;", port="22"),
    tcp("flags:FPU;"), tcp("flags:0;"), tcp("flags:S,12;"),
    tcp("itype:8; dsize:>800;", proto="icmp", port="any"),
    'alert tcp [10.0.0.0/8,!10.0.0.5] any -> $HOME_NET [80,443,8000:8010] (msg:"l"; sid:1000001;)',
    'alert tcp any any -> any 80 (msg:"parens (ok) here"; content:"("; sid:1000001;)',
])
def test_valid_rules(rule):
    chk = check_rule(rule)
    assert chk.valid, [str(e) for e in chk.errors]
    assert not chk.fixes


# ---- checker: rules Snort refuses ---------------------------------------------------

@pytest.mark.parametrize("rule,expected", [
    (tcp("live:yes;"), "'live' is not"),
    (tcp("count:5; seconds:60;"), "detection_filter"),
    (tcp('content:"a"; http.uri;'), "Suricata"),
    (tcp("severity:high;"), "priority"),
    ('alert http any any -> any 80 (msg:"t"; sid:1000001;)', "protocol"),
    ('alert tcp any any <- any 80 (msg:"t"; sid:1000001;)', "direction"),
    ('alert tcp any -> any 80 (msg:"t"; sid:1000001;)', "address and a port"),
    ('alert tcp any any -> any http (msg:"t"; sid:1000001;)', "destination port"),
    ('alert tcp any any -> any 99999 (msg:"t"; sid:1000001;)', "65535"),
    ('alert tcp any any -> 10.0.0.300 80 (msg:"t"; sid:1000001;)', "destination address"),
    ('alert tcp any any -> any 80 (msg:"t"; content:"a";)', "no sid"),
    ('alert tcp any any -> any 80 (msg:"t"; sid:1000001;', "closing )"),
    ('alert tcp any any -> any 80 (msg:"t", sid:1000001;)', "msg"),
    (tcp("nocase; content:\"a\";"), "after the content"),
    (tcp('content:"abc"; depth:2;'), "shorter"),
    (tcp('content:"a"; depth:5; within:5;'), "one pair"),
    (tcp("content:abc;"), "double quotes"),
    (tcp('content:"|4|";'), "odd number"),
    (tcp('content:"a\\r\\n";'), "|0D 0A|"),
    (tcp('content:"a;b";'), "|3B|"),
    (tcp('pcre:"abc";'), "/regex/"),
    (tcp("flow:inbound;"), "flow keyword"),
    (tcp("flow:to_server,to_client;"), "both"),
    (tcp("flow:to_server;", proto="icmp", port="any"), "icmp"),
    (tcp("flags:SYN;"), "flags"),
    (tcp("flags:S;", proto="udp"), "only works in tcp"),
    (tcp("dsize:>=512;"), "dsize"),
    (tcp("detection_filter:type both, track by_src, count 5, seconds 60;"), "remove type"),
    (tcp("classtype:brute-force;"), "classtype"),
    (tcp("sid:2;"), "only once"),
])
def test_invalid_rules_are_reported_with_a_reason(rule, expected):
    chk = check_rule(rule)
    assert not chk.valid
    assert any(expected in str(e) for e in chk.errors), [str(e) for e in chk.errors]


def test_curly_quotes_from_the_lab_pdf_are_repaired():
    pasted = GOOD.replace('content:"', "content: \u201c").replace('|"; offset', "|\u201d; offset")
    chk = check_rule(pasted)
    assert chk.valid and "straight quotes" in chk.fixes[0]
    assert "\u201c" not in chk.rule


def test_wrapped_rule_is_joined():
    assert check_rule(GOOD.replace("; ", "; \\\n    ")).valid


def test_low_sid_and_unknown_variable_are_warnings():
    chk = check_rule('alert tcp any any -> $WEB_FARM 80 (msg:"t"; content:"a"; sid:12;)')
    assert chk.valid and len(chk.warnings) == 2


def test_extract_rules_from_prose():
    text = f"Here you go:\n\n```snort\n{GOOD}\n```\nThis will alert the security team -> yes."
    assert extract_rules(text) == [GOOD]
    assert extract_rules(f"Check this rule: {GOOD} thanks") == [GOOD]
    assert extract_rules("Alert the SOC team and log all events.") == []


# ---- when the assistant steps in ---------------------------------------------------------

@pytest.mark.parametrize("text,mode", [
    ("Write a Snort rule that detects ping", "write"),
    ("How do I write a Snort rule for telnet?", "write"),
    ("Write a Snort rule that detects a PDF download", "write"),
    ("I need a signature for Snort to catch sqlmap", "write"),
    (f"Is this valid? {GOOD}", "check"),
    (GOOD, "check"),
    (f"Explain what each part of this Snort rule does: {GOOD}", None),
    ("What do the offset and depth keywords control in a Snort content match?", None),
    ("Generate a report on our Snort rules", None),
    ("Create a table of Snort rule options", None),
    ("Write a firewall policy", None),
])
def test_detect(text, mode):
    assert snort_assist.detect(text) == mode


def test_follow_up_edit_needs_a_previous_rule():
    history = [{"role": "assistant", "content": f"```snort\n{GOOD}\n```"}]
    assert snort_assist.detect("change the port to 8080", history) == "edit"
    assert snort_assist.detect("change the port to 8080", []) is None


# ---- the loop, with a scripted model --------------------------------------------------------

class Script:
    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    async def __call__(self, messages, **kwargs):
        self.calls.append(messages)
        return self.replies.pop(0)


@pytest.fixture
def engagement():
    store.init_db()
    return store.create_engagement("E03", "snort")["id"]


def run(monkeypatch, engagement, message, *replies, history=None, mode="write"):
    script = Script(*replies)
    monkeypatch.setattr("engine.chat", script)
    return asyncio.run(snort_assist.run(engagement, message, history, mode)), script


REQUEST = "Write a Snort rule for port 22 brute force"
SSH = tcp("flags:S; detection_filter:track by_src, count 5, seconds 60;", port="22")


def test_good_first_draft_needs_one_call(monkeypatch, engagement):
    out, script = run(monkeypatch, engagement, REQUEST, f"```snort\n{SSH}\n```")
    assert out["valid"] and out["used_attempt"] == 1 and len(script.calls) == 1
    assert "What it matches" in out["reply"] and "more" not in out["attempts"][0]["problems"]


def test_errors_are_sent_back_and_corrected(monkeypatch, engagement):
    bad = tcp("count:5; seconds:60;", port="22")
    out, script = run(monkeypatch, engagement, REQUEST, bad, SSH)
    assert out["valid"] and out["used_attempt"] == 2
    feedback = script.calls[1][-1]["content"]
    assert "'count' is not a Snort 2.9 rule option" in feedback and "detection_filter" in feedback
    assert "after corrections" in out["reply"] and "'count' is not" in out["reply"]


def test_never_claims_success_when_every_draft_is_broken(monkeypatch, engagement):
    bad = tcp("severity:high;", port="22")
    worse = tcp("severity:high; live:yes;", port="22")
    out, script = run(monkeypatch, engagement, REQUEST, bad, worse, bad)
    assert not out["valid"] and len(script.calls) == snort_assist.MAX_ATTEMPTS
    assert "Do not use this rule" in out["reply"] and "'severity'" in out["reply"]
    assert "valid Snort 2.9 syntax" not in out["reply"]


def test_stops_asking_when_the_model_repeats_itself(monkeypatch, engagement):
    bad = tcp("severity:high;", port="22")
    out, script = run(monkeypatch, engagement, REQUEST, bad, bad, bad)
    assert not out["valid"] and len(script.calls) == 2


def test_a_worse_correction_does_not_replace_a_better_draft(monkeypatch, engagement):
    wrong_port = tcp("flags:S;", port="2222")                    # loads, but not what was asked
    broken = tcp("count:5;", port="22")
    out, _ = run(monkeypatch, engagement, REQUEST, wrong_port, broken, broken)
    assert out["valid"] and out["used_attempt"] == 1
    assert "mentions port 22" in out["reply"]


def test_request_facts_are_compared_with_the_rule(monkeypatch, engagement):
    msg = "Write a Snort rule for TCP port 2401 with the hex bytes 45 6e 74 72 79 and sid 3111111"
    assert snort_assist.missing_facts(msg, [check_rule(GOOD)]) == []
    missing = snort_assist.missing_facts(msg, [check_rule(tcp('content:"zz";'))])
    assert len(missing) == 3


def test_rules_that_load_but_cannot_match_get_a_warning():
    assert "remove flow" in snort_assist.pitfalls(check_rule(tcp("flags:S; flow:to_server,established;")))[0]
    dns = snort_assist.pitfalls(check_rule(tcp('content:"evil.example";', proto="udp", port="53")))
    assert "|04|evil|07|example" in dns[0]
    reply = 'alert tcp $EXTERNAL_NET 80 -> $HOME_NET any (msg:"t"; flow:to_server,established; content:"a"; sid:1000001;)'
    assert "to_client" in snort_assist.pitfalls(check_rule(reply))[0]


def test_missing_sid_is_filled_in_without_a_model_call(monkeypatch, engagement):
    out, script = run(monkeypatch, engagement, REQUEST, 'alert tcp any any -> any 22 (msg:"t"; flags:S;)')
    assert out["valid"] and len(script.calls) == 1 and "sid:1000001; rev:1;" in out["reply"]


def test_checking_a_valid_pasted_rule_uses_no_model(monkeypatch, engagement):
    out, script = run(monkeypatch, engagement, f"check this rule: {GOOD}", mode="check")
    assert out["valid"] and script.calls == [] and "Checked: this is valid" in out["reply"]


def test_correcting_a_pasted_rule_reports_what_was_lost(monkeypatch, engagement):
    broken = tcp('content:"keepme"; severity:high;', port="22")
    out, _ = run(monkeypatch, engagement, f"fix {broken}", tcp('content:"other";', port="22"), mode="check")
    assert out["valid"] and "no longer looks for" in out["reply"]


# ---- through the API ----------------------------------------------------------------------------

def test_chat_api_uses_the_assistant_and_can_be_switched_off(monkeypatch):
    script = Script(SSH, "plain answer")
    monkeypatch.setattr("engine.chat", script)
    monkeypatch.setattr("core.routers.chat.chat", script)
    with TestClient(server_app) as c:
        eid = c.post("/engagements", json={"client_name": "E03", "engagement_name": "api"}).json()["id"]
        on = c.post("/chat", json={"engagement_id": eid, "message": REQUEST}).json()
        assert on["snort"]["valid"] and "```snort" in on["reply"]
        off = c.post("/chat", json={"engagement_id": eid, "message": REQUEST, "snort_assistant": False}).json()
        assert off == {"reply": "plain answer"}
        assert c.get(f"/chat/history/{eid}").json()["turns"][1]["content"] == on["reply"]
        assert c.get("/api/model/status").json()["snort_assistant"] is True


def test_stream_endpoint_uses_the_assistant(monkeypatch):
    monkeypatch.setattr("engine.chat", Script(SSH))
    with TestClient(server_app) as c:
        eid = c.post("/engagements", json={"client_name": "E03", "engagement_name": "stream"}).json()["id"]
        r = c.post("/chat/stream", json={"engagement_id": eid, "message": REQUEST})
        assert "checked: valid Snort 2.9 syntax" in r.text


def test_setting_switches_it_off(monkeypatch):
    monkeypatch.setattr(settings, "snort_assistant", False)
    assert snort_assist.enabled() is False and snort_assist.enabled(True) is True


# ---- request checks and repairs (core/snort_fix.py), from the first model run -------------------

def fixed(rule, request):
    att = snort_assist.evaluate(rule, request)
    return att, att.checks[0]


@pytest.mark.parametrize("rule,request_text,present,absent", [
    # SYN packets are not part of an established session
    ('alert tcp any any -> any 23 (msg:"t"; flow:to_server,established; sid:1000001;)', "Snort rule for Telnet connection attempts",
     "flags:S;", "flow"),
    ('alert tcp any any -> any any (msg:"t"; flow:established; content:"|FF|"; sid:1000001;)', "Snort rule for a TCP XMAS scan", "flags:FPU;", "content"),
    ('alert tcp any any -> any any (msg:"t"; content:""; sid:1000001;)', "Snort rule for a NULL scan", "flags:0;", "content"),
    ('alert icmp any any -> any any (msg:"t"; flow:to_server; sid:1000001;)', "Snort rule for pings", "itype:8;", "flow"),
    ('alert udp any any -> any 69 (msg:"t"; flow:to_server,established; content:"a"; sid:1000001;)', "Snort rule for TFTP", "flow:to_server;", "established"),
    ('alert tcp any any -> any 80 (msg:"t"; content:"|2F|65|74|63|"; sid:1000001;)', "Snort rule", 'content:"|2F 65 74 63|";', "|2F|65"),
    ('alert udp any any -> any 53 (msg:"t"; content:"|03|evil|07|example|00|"; sid:1000001;)', "Snort rule for a DNS query for evil.example",
     'content:"|04|evil|07|example";', "|03|evil"),
    ('alert tcp $HOME_NET !10.0.0.5 any -> any 25 (msg:"t"; sid:1000001;)', "Snort rule", "[$HOME_NET,!10.0.0.5] any ->", "$HOME_NET !"),
    ('alert tcp $HOME_NET 4444 -> $EXTERNAL_NET any (msg:"t"; flow:to_client,established; sid:1000001;)',
     "Snort rule for data to port 4444 on an external host", "$HOME_NET any -> $EXTERNAL_NET 4444", "to_client"),
    ('alert tcp any 80 -> any any (msg:"t"; flow:to_client,established; content:"MZ"; depth:2; sid:1000001;)', "Snort rule", "file_data; content", "zzz"),
    ('alert tcp any any -> any 22 (msg:"t"; flags:S; sid:1000001;)', "Snort rule: more than 5 SYN packets within 1 minute",
     "detection_filter:track by_src, count 5, seconds 60;", "zzz"),
    ('alert icmp any any -> any any (msg:"t"; sid:1000001;)', "Snort rule for a payload larger than 1,000 bytes", "dsize:>1000;", "zzz"),
    ('alert tcp any any -> any 80 (msg:"t"; content:"image/jpeg"; offset:12; depth:15; sid:1000001;)',
     'Snort rule for the text "Content-Type: image/jpeg"', 'content:"Content-Type|3A| image/jpeg";', "offset"),
])
def test_unambiguous_mistakes_are_repaired(rule, request_text, present, absent):
    att, chk = fixed(rule, request_text)
    assert chk.valid and att.repairs
    assert present in chk.rule and absent not in chk.rule, chk.rule


def test_a_users_own_valid_rule_is_never_changed():
    rule = 'alert tcp any any -> any 80 (msg:"t"; flow:to_server,established; flags:S; content:"a"; offset:5; sid:1000001;)'
    att = snort_assist.evaluate(rule, "", users_rule=True)
    assert att.checks[0].rule == rule and not att.repairs and att.concerns


def test_rule_without_protocol_is_found_and_prose_is_not():
    assert len(extract_rules('```\nalert $HOME_NET any -> any any (msg:"x"; sid:1000001;)\n```')) == 1
    assert extract_rules("Alert the administrator (by e-mail) when this happens.") == []


def test_every_development_task_is_routed_to_the_assistant_and_solvable():
    from evaluation.snort_tasks import DEV_TASKS, HELDOUT_TASKS, TASKS
    assert len({t["id"] for t in TASKS}) == len(TASKS) == 44
    assert all(check_rule(t["reference"]).valid for t in HELDOUT_TASKS)
    for t in DEV_TASKS:
        assert snort_assist.evaluate(t["reference"], t["request"]).repairs == [], t["id"]
        assert snort_assist.detect(t["request"]) == "write", t["id"]
        chk = check_rule(t["reference"])
        assert chk.valid and not snort_assist.pitfalls(chk), t["id"]
        assert snort_assist.missing_facts(t["request"], [chk]) == [], t["id"]
