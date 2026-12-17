"""YusfPot logs.json kayıtlarını IP bazlı tehdit istihbaratına çevirir."""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime

from .model import Intel, IPIntel

_CREDS = re.compile(r"User:\s*(?P<user>.*?)\s*\|\s*Pass:\s*(?P<pass>.*)$")
_CMD = re.compile(r"(?:Kod Çalıştırıldı|Komut):\s*(?P<cmd>.*)$")
# Hangi attack_type değerleri neyi gösterir (YusfPot Türkçe etiketleri).
_RCE = ("rce", "zararlı", "malware")
_BRUTE = ("brute", "kaba kuvvet")
_SCAN = ("tarama", "scan", "port")


def _ts(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def _score(ip: IPIntel) -> tuple[int, list[str]]:
    tags: list[str] = []
    score = min(25, ip.count * 3)   # ısrar / hacim
    if ip.commands:                 # gerçekten kod çalıştırma denemesi
        score += 40
        tags.append("RCE")
    if any("brute" in a.lower() or "kuvvet" in a.lower() for a in ip.attack_types):
        score += 20
        tags.append("BRUTEFORCE")
    if len(ip.services) >= 2:
        score += 10
        tags.append("MULTI-SERVICE")
    if any(s in a.lower() for a in ip.attack_types for s in _SCAN):
        tags.append("SCANNER")
    return min(100, score), tags


def analyze(logs: list[dict]) -> Intel:
    ips: dict[str, IPIntel] = {}
    users, passwords, commands = Counter(), Counter(), Counter()
    countries = Counter()

    for row in logs:
        ip_addr = row.get("ip")
        if not ip_addr:
            continue
        ip = ips.setdefault(ip_addr, IPIntel(ip=ip_addr))
        ip.count += 1
        ip.country = row.get("country", ip.country)
        countries[ip.country or "??"] += 1
        if (svc := row.get("service")):
            ip.services.add(svc)
        atype = row.get("attack_type", "")
        if atype:
            ip.attack_types.add(atype)
        ts = _ts(row.get("timestamp", ""))
        if ts:
            ip.first_seen = min(ip.first_seen or ts, ts)
            ip.last_seen = max(ip.last_seen or ts, ts)

        details = row.get("details", "")
        if (m := _CREDS.search(details)):
            ip.usernames.add(m["user"])
            ip.passwords.add(m["pass"])
            users[m["user"]] += 1
            passwords[m["pass"]] += 1
        if any(k in atype.lower() for k in _RCE) and (c := _CMD.search(details)):
            ip.commands.append(c["cmd"].strip())
            commands[c["cmd"].strip()] += 1

    for ip in ips.values():
        ip.score, ip.tags = _score(ip)

    return Intel(
        generated_at=datetime.now(),
        ips=sorted(ips.values(), key=lambda x: x.score, reverse=True),
        top_users=users.most_common(10),
        top_passwords=passwords.most_common(10),
        top_commands=commands.most_common(10),
        countries=countries.most_common(10),
    )
