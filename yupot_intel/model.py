"""Tehdit istihbaratı veri modelleri."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class IPIntel:
    ip: str
    country: str = ""
    count: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    services: set[str] = field(default_factory=set)
    attack_types: set[str] = field(default_factory=set)
    usernames: set[str] = field(default_factory=set)
    passwords: set[str] = field(default_factory=set)
    commands: list[str] = field(default_factory=list)
    score: int = 0
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip, "country": self.country, "count": self.count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "services": sorted(self.services),
            "attack_types": sorted(self.attack_types),
            "usernames": sorted(self.usernames),
            "passwords": sorted(self.passwords),
            "commands": self.commands,
            "score": self.score, "tags": self.tags,
        }


@dataclass
class Intel:
    generated_at: datetime
    ips: list[IPIntel]
    top_users: list[tuple[str, int]]
    top_passwords: list[tuple[str, int]]
    top_commands: list[tuple[str, int]]
    countries: list[tuple[str, int]]

    def blocklist(self, min_score: int) -> list[str]:
        return [i.ip for i in self.ips if i.score >= min_score]
