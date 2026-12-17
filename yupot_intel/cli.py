"""Komut satırı: yupot-intel logs.json [--blocklist out.txt] [--csv] [--html] [--json]"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyze import analyze
from .report import render_html, write_blocklist, write_csv


def _text(intel, min_score: int) -> str:
    lines = [f"{len(intel.ips)} benzersiz IP, uretim {intel.generated_at:%Y-%m-%d %H:%M}",
             "=" * 60, "En tehlikeli IP'ler:"]
    for i in intel.ips[:10]:
        tags = (" [" + ",".join(i.tags) + "]") if i.tags else ""
        lines.append(f"  {i.score:3}  {i.ip:<16} {i.country:<3} {i.count:>3} olay{tags}")
    lines.append("-" * 60)
    lines.append("En cok parola : " + ", ".join(f"{p}({c})" for p, c in intel.top_passwords[:5]))
    lines.append("En cok komut  : " + ("; ".join(c for c, _ in intel.top_commands[:3]) or "-"))
    lines.append(f"Engel listesi : skor>={min_score} olan {len(intel.blocklist(min_score))} IP")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yupot-intel",
                                 description="YusfPot honeypot loglarından tehdit istihbaratı")
    ap.add_argument("logs", help="YusfPot logs.json")
    ap.add_argument("--min-score", type=int, default=50, help="Engel listesi eşik skoru (varsayılan 50)")
    ap.add_argument("--blocklist", help="Engelleme listesini bu dosyaya yaz")
    ap.add_argument("--csv", help="IP tablosunu CSV'ye yaz")
    ap.add_argument("--html", help="HTML rapor yaz")
    ap.add_argument("--json", action="store_true", help="Tüm istihbaratı JSON ver")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    logs = json.loads(Path(args.logs).read_text(encoding="utf-8"))
    intel = analyze(logs)

    if args.blocklist:
        n = write_blocklist(intel, args.blocklist, args.min_score)
        print(f"[+] {n} IP -> {args.blocklist}")
    if args.csv:
        write_csv(intel, args.csv)
        print(f"[+] CSV -> {args.csv}")
    if args.html:
        Path(args.html).write_text(render_html(intel), encoding="utf-8")
        print(f"[+] HTML -> {args.html}")

    if args.json:
        print(json.dumps({
            "generated_at": intel.generated_at.isoformat(),
            "ips": [i.to_dict() for i in intel.ips],
            "top_passwords": intel.top_passwords,
            "top_commands": intel.top_commands,
            "blocklist": intel.blocklist(args.min_score),
        }, ensure_ascii=False, indent=2))
    elif not (args.blocklist or args.csv or args.html):
        print(_text(intel, args.min_score))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
