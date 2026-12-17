"""İstihbaratı dışa aktarma biçimleri: engelleme listesi, CSV, HTML."""
from __future__ import annotations

import csv
import html
from pathlib import Path

from .model import Intel


def write_blocklist(intel: Intel, path: str | Path, min_score: int) -> int:
    ips = intel.blocklist(min_score)
    lines = [f"# yupot-intel engelleme listesi",
             f"# uretim: {intel.generated_at:%Y-%m-%d %H:%M}  esik skor>={min_score}",
             *ips]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(ips)


def write_csv(intel: Intel, path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["ip", "country", "count", "score", "tags", "first_seen", "last_seen"])
        for i in intel.ips:
            w.writerow([i.ip, i.country, i.count, i.score, "|".join(i.tags),
                        i.first_seen or "", i.last_seen or ""])


def _rows(pairs) -> str:
    return "".join(f"<tr><td>{html.escape(str(k))}</td><td>{v}</td></tr>" for k, v in pairs)


def render_html(intel: Intel) -> str:
    ip_rows = "".join(
        f"<tr><td>{html.escape(i.ip)}</td><td>{html.escape(i.country)}</td>"
        f"<td>{i.count}</td><td><b>{i.score}</b></td><td>{html.escape('|'.join(i.tags))}</td></tr>"
        for i in intel.ips[:25])
    return f"""<!doctype html><html lang=tr><meta charset=utf-8><title>yupot-intel</title>
<style>body{{font:15px system-ui;max-width:900px;margin:30px auto;padding:0 16px;color:#1b1b1b}}
table{{border-collapse:collapse;width:100%;margin:10px 0 24px}}th,td{{border:1px solid #ddd;padding:6px 10px;text-align:left}}
th{{background:#2c3e50;color:#fff}}h1{{font-size:22px}}h2{{font-size:17px;margin-top:24px}}small{{color:#666}}</style>
<h1>yupot-intel — honeypot tehdit istihbaratı</h1>
<small>Uretim: {intel.generated_at:%Y-%m-%d %H:%M} · {len(intel.ips)} benzersiz IP</small>
<h2>En tehlikeli IP'ler</h2>
<table><tr><th>IP</th><th>Ülke</th><th>Olay</th><th>Skor</th><th>Etiket</th></tr>{ip_rows}</table>
<h2>En çok denenen parolalar</h2><table><tr><th>Parola</th><th>Adet</th></tr>{_rows(intel.top_passwords)}</table>
<h2>En çok çalıştırılan komutlar</h2><table><tr><th>Komut</th><th>Adet</th></tr>{_rows(intel.top_commands)}</table>
</html>"""
