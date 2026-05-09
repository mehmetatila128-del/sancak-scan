# SANCAK-SCAN

Web tabanlı ağ port tarayıcı. Flask ile yazıldı, siber güvenlik dersinde öğrendiklerimi pratiğe dökmek için geliştirdim.

Arayüzü biraz hacker temalı tasarladım — terminal estetiğini seviyorum. Arka planda basit TCP socket bağlantıları kullanıyor, karmaşık bir şey yok aslında.

**Geliştirici:** Mehmet Atila | SANCAKTAR Ekibi  
**Kurum:** Ardahan Üniversitesi, Bilgisayar Mühendisliği

---

## Ne yapıyor?

Girilen IP veya hostname üzerindeki portları tarar, hangilerinin açık olduğunu ve bu portlarda hangi servisin çalışıyor olabileceğini listeler. Her port için basit bir risk seviyesi de gösteriyor (kritik, yüksek, orta, düşük).

## Özellikler

- Üç farklı tarama modu: yaygın ~40 port, ilk 100 port, 1-1024 tam aralık
- Threading ile paralel tarama (yavaş değil)
- Her port için risk değerlendirmesi
- Otomatik hostname/IP çözümleme
- Koyu siber güvenlik temalı web arayüzü

## Kurulum

Python 3.8+ gerekiyor.

```bash
git clone https://github.com/MehmetAtila/sancak-scan.git
cd sancak-scan

pip install -r requirements.txt

python app.py
# http://localhost:5000
```

## Teknolojiler

- **Backend:** Python 3, Flask
- **Port tarama:** `socket`, `threading` (harici kütüphane yok)
- **Frontend:** Vanilla JS + CSS3

## Proje yapısı

```
sancak-scan/
├── app.py              # Flask backend, tarama mantığı burada
├── templates/
│   └── index.html      # Tek sayfalık web arayüzü
├── requirements.txt
└── README.md
```

## Diğer projelerim

| Proje | Konu |
|-------|------|
| SANCAK-GENOM | Derin öğrenme ile genomik varyant sınıflandırması (TEKNOFEST) |
| GÖK-SANCAK | Otonom görsel seyrüsefer sistemi (TEKNOFEST Havacılık YZ) |
| SANCAK-V2X | 5G & YZ ile akıllı yol güvenliği (Turkcell Yarışması) |
| SANCAK-ALGO | Katılım finans uyumlu algoritmik ticaret platformu |

## İletişim

- mehmetatila128@gmail.com
- [linkedin.com/in/mehmet-atila](https://www.linkedin.com/in/mehmet-atila-11b8b9283/)

---

> **Yasal uyarı:** Bu araç yalnızca kendi sisteminiz veya yazılı izin aldığınız ağlar üzerinde kullanın. İzinsiz port taraması birçok ülkede yasadışıdır.
