# yupot-intel

Honeypot loglarını (`logs.json`) okuyup saldırgan IP'leri puanlar ve güvenlik duvarına verilebilecek bir engelleme listesi çıkarır. YusfPot honeypot'unun log biçimiyle çalışır.

## Özellikler

- IP başına 0–100 tehdit puanı ve etiketler (`RCE`, `BRUTEFORCE`, `SCANNER` …)
- En çok denenen kullanıcı adı ve parolalar
- Saldırganların çalıştırmaya çalıştığı komutlar
- Engelleme listesi, CSV ve HTML rapor

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yupot-intel.git
cd yupot-intel
```

## Kullanım

```bash
python -m yupot_intel samples/logs.json
python -m yupot_intel samples/logs.json --blocklist blok.txt
python -m yupot_intel samples/logs.json --html rapor.html --csv ip.csv
python -m yupot_intel samples/logs.json --min-score 70
```

Bir IP'yi gerçekten engellemeden önce kontrol et: paylaşılan ağlar ve meşru tarayıcılar da listeye girebilir.

## Test

```bash
pip install pytest
python -m pytest
```

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT
