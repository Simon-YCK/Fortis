"""
Thin wrapper around a real Snort 2.9 (E-03 ground truth).

Fortis itself does not need Snort. This is only used to measure how far
core/snort_rules.py and the generated rules agree with the real program.

Needs Linux with Snort 2.9, e.g. Ubuntu 24.04:  sudo apt-get install -y snort
(also: python3-scapy, for building the test packets).
"""
import os
import re
import shutil
import subprocess
import tempfile

ETC = os.getenv("SNORT_ETC", "/etc/snort")
LIB = os.getenv("SNORT_LIB", "/usr/lib/snort")

# HOME_NET is fixed so that test packets have a clear inside and outside.
CONF = """
ipvar HOME_NET 192.168.1.0/24
ipvar EXTERNAL_NET !$HOME_NET
ipvar DNS_SERVERS $HOME_NET
ipvar SMTP_SERVERS $HOME_NET
ipvar HTTP_SERVERS $HOME_NET
ipvar SQL_SERVERS $HOME_NET
ipvar TELNET_SERVERS $HOME_NET
ipvar SSH_SERVERS $HOME_NET
ipvar FTP_SERVERS $HOME_NET
ipvar SIP_SERVERS $HOME_NET
ipvar AIM_SERVERS [64.12.24.0/23,205.188.0.0/16]
portvar HTTP_PORTS [80,8080,8180]
portvar SHELLCODE_PORTS !80
portvar ORACLE_PORTS 1024:
portvar SSH_PORTS 22
portvar FTP_PORTS [21,2100,3535]
portvar SIP_PORTS [5060,5061,5600]
portvar FILE_DATA_PORTS [$HTTP_PORTS,110,143]
portvar GTP_PORTS [2123,2152,3386]
config checksum_mode: none
config logdir: {tmp}
dynamicpreprocessor directory {lib}/snort_dynamicpreprocessor/
dynamicengine {lib}/snort_dynamicengine/libsf_engine.so
preprocessor stream5_global: track_tcp yes, track_udp yes, track_icmp no, max_tcp 8192, max_udp 8192
preprocessor stream5_tcp: policy windows, ports both all
preprocessor stream5_udp: timeout 180
preprocessor http_inspect: global iis_unicode_map {etc}/unicode.map 1252
preprocessor http_inspect_server: server default profile all ports {{ 80 8080 8180 }} server_flow_depth 0 client_flow_depth 0 post_depth 65495 extended_response_inspection enable_cookie
include {etc}/classification.config
include {etc}/reference.config
{rule}
"""


def available() -> bool:
    return shutil.which("snort") is not None and os.path.isdir(ETC)


def version() -> str:
    r = subprocess.run(["snort", "-V"], capture_output=True, text=True, errors="replace")
    m = re.search(r"Version (\S+)", r.stdout + r.stderr)
    return m.group(1) if m else "unknown"


def _run(rule: str, args) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="fortis-snort-") as tmp:
        conf = os.path.join(tmp, "test.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(CONF.format(tmp=tmp, lib=LIB, etc=ETC, rule=rule))
        return subprocess.run(["snort", "-c", conf, "-l", tmp, "-k", "none"] + args,
                              capture_output=True, text=True, errors="replace", timeout=60)


def loads(rule: str):
    """(True, "") if Snort accepts the rule, else (False, Snort's own error)."""
    r = _run(rule, ["-T"])
    if r.returncode == 0:
        return True, ""
    out = r.stdout + r.stderr
    m = re.search(r"ERROR: (?:\S*test\.conf[\s:(]*(?:Line )?\d*\)?[:\s=>]*)?(.*)", out)
    return False, (m.group(1).strip() if m else f"exit code {r.returncode}")


def alerts(rule: str, pcap: str) -> int:
    """Number of alerts the rule raises on a capture file."""
    r = _run(rule, ["-q", "-A", "console", "-N", "-r", pcap])
    return sum("[**]" in line for line in r.stdout.splitlines())
