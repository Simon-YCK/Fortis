"""Builds the capture files for evaluation/snort_tasks.py (needs scapy)."""
import logging
import warnings

warnings.filterwarnings("ignore")
logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap  # noqa: E402

_A, _B = "02:00:00:00:00:01", "02:00:00:00:00:02"


def _packets(t):
    kind = t["kind"]
    eth = Ether(src=_A, dst=_B)
    if kind == "tcp_flags":
        return [eth / IP(src=t["src"], dst=t["dst"]) / TCP(sport=40000 + i, dport=t["dport"], flags=t["flags"], seq=1000 + i)
                for i in range(t["n"])]
    if kind == "icmp":
        return [eth / IP(src=t["src"], dst=t["dst"]) / ICMP(type=t["type"], seq=i) / Raw(b"a" * t["size"])
                for i in range(t.get("n", 1))]
    if kind == "udp":
        return [eth / IP(src=t["src"], dst=t["dst"]) / UDP(sport=40000, dport=t["dport"]) / Raw(t["data"])]
    if kind == "dns":
        return [eth / IP(src=t["src"], dst=t["dst"]) / UDP(sport=40000, dport=53) / DNS(rd=1, qd=DNSQR(qname=t["name"]))]
    assert kind == "tcp_session", kind
    return [p for i in range(t.get("n", 1)) for p in _session(t, 40000 + i)]


def _session(t, port):
    c2s = lambda **k: Ether(src=_A, dst=_B) / IP(src=t["client"], dst=t["server"]) / TCP(sport=port, dport=t["port"], **k)  # noqa: E731
    s2c = lambda **k: Ether(src=_B, dst=_A) / IP(src=t["server"], dst=t["client"]) / TCP(sport=t["port"], dport=port, **k)  # noqa: E731
    c, s = 1001, 5001
    out = [c2s(flags="S", seq=1000), s2c(flags="SA", seq=5000, ack=c), c2s(flags="A", seq=c, ack=s)]
    if t["request"]:
        out.append(c2s(flags="PA", seq=c, ack=s) / Raw(t["request"]))
        c += len(t["request"])
        out.append(s2c(flags="A", seq=s, ack=c))
    if t["response"]:
        out.append(s2c(flags="PA", seq=s, ack=c) / Raw(t["response"]))
        s += len(t["response"])
        out.append(c2s(flags="A", seq=c, ack=s))
    out += [c2s(flags="FA", seq=c, ack=s), s2c(flags="FA", seq=s, ack=c + 1), c2s(flags="A", seq=c + 1, ack=s + 1)]
    return out


def write_pcap(traffic, path):
    pkts = _packets(traffic)
    for i, p in enumerate(pkts):
        p.time = 1767225600 + i * 0.05
    wrpcap(path, pkts)
