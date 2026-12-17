import json
from pathlib import Path

from yupot_intel import analyze

LOGS = json.loads((Path(__file__).resolve().parent.parent / "samples" / "logs.json")
                  .read_text(encoding="utf-8"))


def _by_ip():
    return {i.ip: i for i in analyze(LOGS).ips}


def test_ip_sayisi_ve_siralama():
    intel = analyze(LOGS)
    assert len(intel.ips) == 5
    # En yüksek skor başta.
    assert intel.ips[0].score >= intel.ips[-1].score


def test_rce_ip_en_tehlikeli():
    ips = _by_ip()
    top = ips["185.220.101.5"]
    assert "RCE" in top.tags
    assert "BRUTEFORCE" in top.tags
    assert top.score >= 80
    assert len(top.commands) == 2


def test_scanner_dusuk_skor():
    ips = _by_ip()
    assert ips["80.70.248.45"].score < 50
    assert "SCANNER" in ips["80.70.248.45"].tags


def test_blocklist_esik():
    intel = analyze(LOGS)
    bl = intel.blocklist(50)
    assert "185.220.101.5" in bl
    assert "80.70.248.45" not in bl


def test_parola_cikarimi():
    intel = analyze(LOGS)
    passwords = dict(intel.top_passwords)
    assert "123456" in passwords
