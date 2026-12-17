# yupot-intel

[YusfPot](https://github.com/yusft) honeypot'unun topladığı saldırı loglarını (`logs.json`) okunabilir tehdit istihbaratına çevirir: IP başına bir tehdit skoru, denenen kullanıcı adı/parolalar, çalıştırılan komutlar ve güvenlik duvarına verilebilecek bir **engelleme listesi**.

Yalnızca Python 3.10+ standart kütüphanesini kullanır.

## Ne üretir

- **IP istihbaratı:** her IP için olay sayısı, ilk/son görülme, hedeflenen servisler, saldırı türleri ve 0–100 tehdit skoru + etiketler (`RCE`, `BRUTEFORCE`, `MULTI-SERVICE`, `SCANNER`).
- **Kimlik bilgileri:** en çok denenen kullanıcı adları ve parolalar.
- **Komutlar:** sızma sonrası çalıştırılmaya çalışılan komutlar.
- **Engelleme listesi:** skoru eşiğin üstündeki IP'ler, satır başına bir tane (fail2ban / güvenlik duvarı için). Günlük olarak yeniden üretilebilir.

Tehdit skoru: hacim (+25'e kadar), gerçek kod çalıştırma denemesi (+40), kaba kuvvet (+20), birden çok servis (+10).

## Kullanım

```bash
python -m yupot_intel samples/logs.json                          # okunur özet
python -m yupot_intel samples/logs.json --blocklist blok.txt     # engelleme listesi
python -m yupot_intel samples/logs.json --csv ip.csv --html rapor.html
python -m yupot_intel samples/logs.json --json
python -m yupot_intel samples/logs.json --min-score 70           # daha sıkı eşik
```

Günlük otomatik üretim için (Windows Görev Zamanlayıcı / cron) bu komutu honeypot'un `logs.json` yoluna yönlendirmen yeterli.

## Test

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yupot_intel/
  analyze.py   logs.json -> IP istihbaratı (skor, etiket, kimlik bilgileri)
  model.py     IPIntel ve Intel modelleri
  report.py    engelleme listesi, CSV ve HTML çıktıları
  cli.py       komut satırı
samples/logs.json   YusfPot biçiminde örnek loglar
tests/              pytest
```

## Sınırlar

IP'leri coğrafi olarak kendisi sorgulamaz; ülkeyi logdaki `country` alanından alır. Skor honeypot verisine dayanır; bir IP'yi gerçek dünyada engellemeden önce yanlış pozitif olabileceğini (ör. paylaşımlı NAT, meşru tarayıcı) göz önünde bulundur.

## Lisans

MIT
