"""Writes synthetic logs: attacks mixed with normal traffic. IPs are from documentation ranges."""
import json
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
T = datetime(2026, 12, 30, 1, 0, 0)


def ssh(sec, msg):
    return f"{T + timedelta(seconds=sec):%b %d %H:%M:%S} lab sshd[1000]: {msg}"


def web(sec, ip, path, status):
    return f'{ip} - - [{T + timedelta(seconds=sec):%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} 100'


def win(sec, eid, **extra):
    return json.dumps({"TimeCreated": (T + timedelta(seconds=sec)).isoformat() + "Z", "EventID": eid, **extra})


def main():
    a = [ssh(i * 7, f"Failed password for root from 203.0.113.5 port {40000+i} ssh2") for i in range(8)]
    a.append(ssh(70, "Accepted password for root from 203.0.113.5 port 40100 ssh2"))
    for i, user in enumerate(["ana", "budi", "citra", "dodi", "eka", "fajar"]):
        a.append(ssh(300 + i * 60, f"Failed password for invalid user {user} from 198.51.100.7 port {41000+i} ssh2"))
    # normal: one typo then success
    a += [ssh(900, "Failed password for alif from 192.0.2.10 port 50000 ssh2"),
          ssh(910, "Accepted password for alif from 192.0.2.10 port 50001 ssh2")]
    b = [web(1, "203.0.113.9", "/items?id=1%20UNION%20SELECT%20password%20FROM%20users", 200),
         web(2, "203.0.113.9", "/download?file=..%252f..%252fetc%252fpasswd", 403),
         web(3, "198.51.100.20", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 400)]
    b += [web(10 + i, "198.51.100.99", f"/admin{i}.php", 404) for i in range(25)]
    b += [web(100, "192.0.2.10", "/search?q=student+union+selection", 200),
          web(101, "192.0.2.10", "/favicon.ico", 404)]
    sid = "S-1-5-21-1-1-1-1105"
    c = [win(10, 4720, TargetUserName="support_tmp", TargetSid=sid),
         win(40, 4732, MemberSid=sid, TargetUserName="Administrators", SubjectUserName="x"),
         win(60, 1102, TargetUserName="support_tmp"),
         win(90, 4624, IpAddress="192.0.2.10", TargetUserName="alif")]
    for name, lines in [("auth.log", a), ("access.log", b), ("windows.jsonl", c)]:
        (HERE / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
