"""Turn raw log lines into events. Lines that do not match are counted, never guessed."""
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import unquote_plus


@dataclass(frozen=True)
class Event:
    time: datetime
    kind: str          # auth_fail, auth_ok, http, user_created, group_add, log_cleared
    source: str = ""   # client IP
    user: str = ""
    detail: str = ""
    status: int = 0
    line: int = 0


SYSLOG = re.compile(r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) \S+ sshd(?:-session)?\[\d+\]: (.*)$")
REPEATED = re.compile(r"^message repeated (\d{1,4}) times: \[ (.*)\]$")
# The user name is attacker controlled, so the IP is taken from the fixed tail of the message.
AUTH = re.compile(r"^(Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2.*)?$")
ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(?:[A-Z]+) (\S+)[^"]*" (\d{3}) ')


def parse_ssh(line: str, number: int, year: int) -> list[Event]:
    m = SYSLOG.match(line)
    if not m:
        return []
    stamp, message = m.groups()
    count = 1
    if r := REPEATED.match(message):
        count, message = int(r.group(1)), r.group(2)
    a = AUTH.match(message)
    if not a:
        return []
    time = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    kind = "auth_fail" if a.group(1) == "Failed" else "auth_ok"
    return [Event(time, kind, a.group(3), a.group(2), line=number)] * count


def parse_access(line: str, number: int, year: int) -> list[Event]:
    m = ACCESS.match(line)
    if not m:
        return []
    ip, stamp, path, status = m.groups()
    time = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
    decoded = unquote_plus(unquote_plus(path))  # catches double encoding
    return [Event(time, "http", ip, detail=decoded, status=int(status), line=number)]


WINDOWS_IDS = {4625: "auth_fail", 4624: "auth_ok", 4720: "user_created", 4732: "group_add", 1102: "log_cleared"}


def parse_windows(line: str, number: int, year: int) -> list[Event]:
    """One JSON object per line: TimeCreated, EventID, IpAddress, TargetUserName, TargetSid, MemberSid, GroupName."""
    try:
        d = json.loads(line)
        kind = WINDOWS_IDS[int(d["EventID"])]
        time = datetime.fromisoformat(str(d["TimeCreated"]).replace("Z", "+00:00"))
    except (ValueError, KeyError, TypeError):
        return []
    if time.tzinfo is None:
        time = time.replace(tzinfo=timezone.utc)
    ip = str(d.get("IpAddress") or "")
    ip = "" if ip == "-" else ip
    user = str(d.get("TargetUserName") or "")
    detail = ""
    if kind == "user_created":
        detail = str(d.get("TargetSid") or user)
    elif kind == "group_add":
        user = str(d.get("MemberSid") or "")
        detail = str(d.get("GroupName") or d.get("TargetUserName") or "")
    return [Event(time, kind, ip, user, detail, line=number)]


PARSERS = {"ssh": parse_ssh, "web": parse_access, "windows": parse_windows}
