"""Detection rules. Each returns alerts carrying a MITRE ATT&CK technique ID."""
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta

from .parsers import Event


@dataclass
class Alert:
    rule: str
    severity: str
    technique: str
    subject: str       # source IP or account
    first: object
    last: object
    count: int
    evidence: list     # line numbers, at most 5
    advice: str


def _alert(rule, severity, technique, subject, events, advice):
    return Alert(rule, severity, technique, subject, events[0].time, events[-1].time,
                 len(events), sorted({e.line for e in events})[:5], advice)


def _bursts(events, window):
    """Yield the sliding window after each event."""
    queue = deque()
    for e in events:
        queue.append(e)
        while e.time - queue[0].time > window:
            queue.popleft()
        yield e, queue


def _by_source(events, *kinds):
    groups = defaultdict(list)
    for e in events:
        if e.kind in kinds and e.source:
            groups[e.source].append(e)
    return groups


def auth_rules(events, fails=5, users=5):
    alerts = []
    for ip, group in _by_source(events, "auth_fail", "auth_ok").items():
        failed = [e for e in group if e.kind == "auth_fail"]
        for e, q in _bursts(failed, timedelta(minutes=5)):
            if len(q) >= fails:
                alerts.append(_alert("brute_force", "medium", "T1110.001", ip, failed,
                                     "Blokir IP sementara, pakai fail2ban, matikan login password."))
                break
        for e, q in _bursts(failed, timedelta(minutes=10)):
            if len({x.user for x in q}) >= users:
                alerts.append(_alert("password_spray", "medium", "T1110.003", ip, failed,
                                     "Cek akun yang disasar, wajibkan MFA."))
                break
        recent = deque()
        for e in group:
            while recent and e.time - recent[0].time > timedelta(minutes=10):
                recent.popleft()
            if e.kind == "auth_fail":
                recent.append(e)
            elif len(recent) >= fails:
                alerts.append(_alert("success_after_failures", "critical", "T1078", ip, [*recent, e],
                                     f"Anggap akun {re.sub(r'[^\w.@-]', '?', e.user)[:32]} bocor: putus sesi, ganti kredensial, periksa aktivitas setelah login."))
                break
    return alerts


ATTACKS = {
    "sql_injection": re.compile(r"union[\s/*]+(?:all[\s/*]+)?select\b|'\s*or\s*'?\d+'?\s*=\s*'?\d|sleep\(\d+\)|information_schema", re.I),
    "path_traversal": re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I),
    "xss": re.compile(r"<script\b|javascript:|\bon(?:error|load)\s*=", re.I),
}


def web_rules(events, misses=15):
    alerts = []
    for ip, group in _by_source(events, "http").items():
        for name, pattern in ATTACKS.items():
            hits = [e for e in group if pattern.search(e.detail)]
            if hits:
                ok = any(e.status == 200 for e in hits)
                advice = ("Server menjawab 200: periksa apakah serangan berhasil." if ok
                          else "Request ditolak atau gagal; pantau IP dan pastikan input divalidasi.")
                alerts.append(_alert(name, "high" if ok else "medium", "T1190", ip, hits, advice))
        notfound = [e for e in group if e.status == 404]
        for e, q in _bursts(notfound, timedelta(minutes=1)):
            if len({x.detail for x in q}) >= misses:
                alerts.append(_alert("web_scan", "low", "T1595.003", ip, notfound,
                                     "Batasi laju request per IP."))
                break
    return alerts


ADMIN_GROUPS = {"administrators", "domain admins"}


def windows_rules(events):
    alerts = []
    created = {e.detail: e for e in events if e.kind == "user_created"}
    for e in events:
        if e.kind == "group_add" and e.detail.lower() in ADMIN_GROUPS:
            new = created.get(e.user)
            if new and timedelta(0) <= e.time - new.time <= timedelta(hours=1):
                alerts.append(_alert("new_local_admin", "high", "T1136.001", new.user, [new, e],
                                     "Konfirmasi pembuatan akun ke admin; nonaktifkan kalau tidak dikenal."))
        if e.kind == "log_cleared":
            alerts.append(_alert("audit_log_cleared", "high", "T1070.001", e.user or "unknown", [e],
                                 "Ambil log dari sumber terpusat dan selidiki siapa yang menghapus."))
    return alerts


RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def detect(events: list[Event]) -> list[Alert]:
    events = sorted(events, key=lambda e: (e.time, e.line))
    alerts = auth_rules(events) + web_rules(events) + windows_rules(events)
    return sorted(alerts, key=lambda a: (RANK[a.severity], a.first))
