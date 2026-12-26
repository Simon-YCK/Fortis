"""
Rule-writing tasks for E-03: a request in plain English, traffic that the
rule must alert on, similar traffic that it must not, and a reference rule
that proves the task can be solved.

ST-03 and ST-04 follow the module lab "Writing Snort Rules"; the others were
written for this project. The traffic is synthetic and built with scapy.
Inside is HOME_NET 192.168.1.0/24, everything else is outside.
"""
EXT, EXT2, IN, MAIL = "203.0.113.9", "203.0.113.10", "192.168.1.10", "192.168.1.25"
CVS = bytes.fromhex("45 6e 74 72 79 20 43 43 43 43 43 43 43 43 43 2f 43 43".replace(" ", ""))


# ---- traffic descriptions (turned into packets by snort_traffic.py) ----------

def syn(src, dst, port, flags="S", n=1):
    return {"kind": "tcp_flags", "src": src, "dst": dst, "dport": port, "flags": flags, "n": n}


def session(client, server, port, request=b"", response=b""):
    return {"kind": "tcp_session", "client": client, "server": server, "port": port,
            "request": request, "response": response}


def http(uri, method="GET", ua="Mozilla/5.0", body=b"", client=EXT, server=IN, response=None, ctype="text/html"):
    req = (f"{method} {uri} HTTP/1.1\r\nHost: www.site.test\r\nUser-Agent: {ua}\r\nAccept: */*\r\n"
           + (f"Content-Length: {len(body)}\r\n" if body else "") + "\r\n").encode() + body
    data = b"<html>ok</html>" if response is None else response
    resp = f"HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: {ctype}\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data
    return session(client, server, 80, req, resp)


def icmp(src, dst, type_, size=56):
    return {"kind": "icmp", "src": src, "dst": dst, "type": type_, "size": size}


def udp(src, dst, port, data):
    return {"kind": "udp", "src": src, "dst": dst, "dport": port, "data": data}


def dns(name, src=IN, dst="203.0.113.53"):
    return {"kind": "dns", "src": src, "dst": dst, "name": name}


def _t(id_, request, must_alert, must_not, reference):
    return {"id": id_, "request": request, "must_alert": must_alert, "must_not_alert": must_not, "reference": reference}


_J = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF" + b"A" * 400

TASKS = [
    _t("ST-01", "Write a Snort rule that alerts when an external host pings (ICMP echo request) a host on the home network.",
       [icmp(EXT, IN, 8)], [icmp(EXT, IN, 0), icmp(IN, EXT, 8)],
       'alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"Ping"; itype:8; sid:1000001; rev:1;)'),
    _t("ST-02", "Write a Snort rule that alerts on Telnet connection attempts (the initial SYN packet) from the external "
       "network to any host on the home network.",
       [syn(EXT, IN, 23)], [syn(EXT, IN, 22), syn(IN, EXT, 23)],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET 23 (msg:"Telnet"; flags:S; sid:1000001; rev:1;)'),
    _t("ST-03", "Write a Snort rule for a CVS buffer overflow exploit: an established connection from a client on the external "
       "network to a server on the home network, destination port 2401. The payload contains the hex bytes "
       "45 6e 74 72 79 20 43 43 43 43 43 43 43 43 43 2f 43 43 starting at offset 0 and within the first 18 bytes, "
       "and the payload is larger than 512 bytes. Use sid 3111111.",
       [session(EXT, IN, 2401, CVS + b"A" * 600)],
       [session(EXT, IN, 2401, CVS + b"A" * 100), session(EXT, IN, 2401, b"B" * 40 + CVS + b"A" * 600)],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET 2401 (msg:"CVS"; flow:to_server,established; '
       'content:"|45 6e 74 72 79 20 43 43 43 43 43 43 43 43 43 2f 43 43|"; offset:0; depth:18; dsize:>512; sid:3111111;)'),
    _t("ST-04", "Write a Snort rule for a malicious JPEG download: an established HTTP response from port 80 of an external "
       "server to a client on the home network, that contains the text \"Content-Type: image/jpeg\" in any letter case and "
       "the hex bytes FF ED 00 00.",
       [http("/a.jpg", client=IN, server=EXT, response=_J + b"\xff\xed\x00\x00" + b"A" * 50, ctype="image/jpeg")],
       [http("/a.jpg", client=IN, server=EXT, response=_J, ctype="image/jpeg"),
        http("/a.bin", client=IN, server=EXT, response=_J + b"\xff\xed\x00\x00", ctype="text/plain")],
       'alert tcp $EXTERNAL_NET 80 -> $HOME_NET any (msg:"JPEG"; flow:to_client,established; '
       'content:"Content-Type|3A| image/jpeg"; nocase; content:"|FF ED 00 00|"; sid:3222222;)'),
    _t("ST-05", "Write a Snort rule that detects SSH brute forcing: alert when the same external address sends more than 5 new "
       "connection attempts (SYN packets) to port 22 on the home network within 60 seconds.",
       [syn(EXT, IN, 22, n=12)], [syn(EXT, IN, 22, n=2)],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"SSH"; flags:S; detection_filter:track by_src, count 5, seconds 60; sid:1000001;)'),
    _t("ST-06", "Write a Snort rule that alerts when an external client requests a URI containing /etc/passwd from a web server "
       "on the home network.",
       [http("/view.php?file=../../etc/passwd")], [http("/index.html"), http("/help/etc-passwd.html")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"passwd"; flow:to_server,established; content:"/etc/passwd"; http_uri; sid:1000001;)'),
    _t("ST-07", "Write a Snort rule that detects SQL injection against our web servers: the words union select, in any letter "
       "case, in the request URI. The space between the words may be URL-encoded.",
       [http("/item.php?id=1%20UnIoN%20SeLeCt%201,2")], [http("/item.php?id=1"), http("/news/union-budget.html")],
       'alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"SQLi"; flow:to_server,established; content:"union select"; nocase; http_uri; sid:1000001;)'),
    _t("ST-08", "Write a Snort rule that alerts when an external client uses the sqlmap tool against a web server on the home "
       "network, by looking for sqlmap in the User-Agent header.",
       [http("/", ua="sqlmap/1.7.2#stable (https://sqlmap.org)")], [http("/"), http("/docs/sqlmap.html")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"sqlmap"; flow:to_server,established; content:"User-Agent|3A| sqlmap"; nocase; http_header; sid:1000001;)'),
    _t("ST-09", "Write a Snort rule that alerts when a host on the home network makes a DNS query for malware-c2.example.",
       [dns("malware-c2.example")], [dns("www.example"), dns("malware.example")],
       'alert udp $HOME_NET any -> any 53 (msg:"C2 DNS"; content:"|0A|malware-c2|07|example|00|"; nocase; sid:1000001;)'),
    _t("ST-10", "Write a Snort rule that alerts when an external client tries to log in to an FTP server on the home network as "
       "root (the FTP command is USER root).",
       [session(EXT, IN, 21, b"USER root\r\n")], [session(EXT, IN, 21, b"USER alice\r\n")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET 21 (msg:"FTP root"; flow:to_server,established; content:"USER root"; nocase; sid:1000001;)'),
    _t("ST-11", "Write a Snort rule that alerts on ICMP echo requests from outside to the home network whose payload is larger "
       "than 800 bytes.",
       [icmp(EXT, IN, 8, 1000)], [icmp(EXT, IN, 8, 56), icmp(EXT, IN, 0, 1000)],
       'alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"Large ping"; itype:8; dsize:>800; sid:1000001;)'),
    _t("ST-12", "Write a Snort rule that detects a TCP NULL scan (packets with no TCP flags set) from outside against the home "
       "network.",
       [syn(EXT, IN, 111, flags="")], [syn(EXT, IN, 111), syn(EXT, IN, 111, flags="A")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"NULL scan"; flags:0; sid:1000001;)'),
    _t("ST-13", "Write a Snort rule that detects a TCP XMAS scan (packets with exactly the FIN, PSH and URG flags set) from "
       "outside against the home network.",
       [syn(EXT, IN, 111, flags="FPU")], [syn(EXT, IN, 111), syn(EXT, IN, 111, flags="FA")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"XMAS scan"; flags:FPU; sid:1000001;)'),
    _t("ST-14", "Write a Snort rule that alerts on TCP packets from outside to the home network that have both the SYN and FIN "
       "flags set.",
       [syn(EXT, IN, 80, flags="SF")], [syn(EXT, IN, 80), syn(EXT, IN, 80, flags="FA")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"SYN FIN"; flags:SF; sid:1000001;)'),
    _t("ST-15", "Write a Snort rule for possible reverse shells: alert when a host on the home network sends data in an "
       "established TCP connection to port 4444 on an external host.",
       [session(IN, EXT, 4444, b"sh-5.1$ id\n")], [session(IN, EXT, 443, b"sh-5.1$ id\n"), session(EXT, IN, 4444, b"hello\n")],
       'alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"Reverse shell"; flow:to_server,established; sid:1000001;)'),
    _t("ST-16", "Write a Snort rule that alerts when an external host tries to connect to SMB (TCP port 445) on the home network.",
       [syn(EXT, IN, 445)], [syn(EXT, IN, 443), syn(IN, EXT, 445)],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET 445 (msg:"SMB"; flags:S; sid:1000001;)'),
    _t("ST-17", "Write a Snort rule that detects a successful attack on a web server on the home network: the server's response "
       "from port 80 to an external client contains uid=0(root).",
       [http("/cgi-bin/x", response=b"uid=0(root) gid=0(root)\n")], [http("/cgi-bin/x"), http("/search", method="POST", body=b"q=uid=0(root)")],
       'alert tcp $HOME_NET 80 -> $EXTERNAL_NET any (msg:"id root"; flow:to_client,established; content:"uid=0(root)"; sid:1000001;)'),
    _t("ST-18", "Write a Snort rule that alerts when an external client sends an HTTP POST request to /login.php on a web server on "
       "the home network.",
       [http("/login.php", method="POST", body=b"user=a&pass=b")], [http("/login.php"), http("/search.php", method="POST", body=b"q=1")],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS (msg:"POST login"; flow:to_server,established; content:"POST"; http_method; content:"/login.php"; http_uri; sid:1000001;)'),
    _t("ST-19", "Write a Snort rule that alerts on TFTP read requests from outside to the home network: UDP port 69, payload "
       "starting with the bytes 00 01.",
       [udp(EXT, IN, 69, b"\x00\x01boot.cfg\x00octet\x00")], [udp(EXT, IN, 69, b"\x00\x02boot.cfg\x00octet\x00"), udp(EXT, IN, 6900, b"\x00\x01x")],
       'alert udp $EXTERNAL_NET any -> $HOME_NET 69 (msg:"TFTP read"; content:"|00 01|"; depth:2; sid:1000001;)'),
    _t("ST-20", "Write a Snort rule that alerts when any external host connects to Remote Desktop (TCP port 3389) on our server "
       "192.168.1.50 only.",
       [syn(EXT, "192.168.1.50", 3389)], [syn(EXT, "192.168.1.60", 3389), syn(EXT, "192.168.1.50", 443)],
       'alert tcp $EXTERNAL_NET any -> 192.168.1.50 3389 (msg:"RDP"; flags:S; sid:1000001;)'),
    _t("ST-21", "Write a Snort rule that alerts on connection attempts from the external network to ports 8080 and 8443 on the "
       "home network.",
       [syn(EXT, IN, 8080), syn(EXT, IN, 8443)], [syn(EXT, IN, 80)],
       'alert tcp $EXTERNAL_NET any -> $HOME_NET [8080,8443] (msg:"Alt web"; flags:S; sid:1000001;)'),
    _t("ST-22", "Write a Snort rule that alerts when a host on the home network downloads a Windows executable over HTTP: in the "
       "response from an external web server on port 80, the file data starts with MZ.",
       [http("/a.exe", client=IN, server=EXT, response=b"MZ\x90\x00" + b"\x00" * 200, ctype="application/octet-stream")],
       [http("/a.html", client=IN, server=EXT), http("/z.txt", client=IN, server=EXT, response=b"the letters MZ appear here")],
       'alert tcp $EXTERNAL_NET 80 -> $HOME_NET any (msg:"EXE"; flow:to_client,established; file_data; content:"MZ"; depth:2; sid:1000001;)'),
    _t("ST-23", "Write a Snort rule that alerts on SSH connection attempts to the home network from any address except our "
       "administrator's address 203.0.113.10.",
       [syn(EXT, IN, 22)], [syn(EXT2, IN, 22), syn(EXT, IN, 23)],
       'alert tcp !203.0.113.10 any -> $HOME_NET 22 (msg:"SSH not admin"; flags:S; sid:1000001;)'),
    _t("ST-24", "Write a Snort rule that finds spam bots: alert when any host on the home network other than our mail server "
       "192.168.1.25 connects to port 25 on an external host.",
       [syn("192.168.1.77", EXT, 25)], [syn(MAIL, EXT, 25), syn("192.168.1.77", EXT, 443)],
       'alert tcp [$HOME_NET,!192.168.1.25] any -> $EXTERNAL_NET 25 (msg:"SMTP bot"; flags:S; sid:1000001;)'),
]
