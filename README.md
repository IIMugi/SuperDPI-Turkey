<p align="center">
  <img src="docs/banner.svg" alt="SuperDPI-Turkey" width="100%">
</p>

<p align="center">
  <a href="https://github.com/IIMugi/SuperDPI-Turkey/releases/latest"><img src="https://img.shields.io/github/v/release/IIMugi/SuperDPI-Turkey?style=flat-square&color=10b981&label=s%C3%BCr%C3%BCm" alt="Sürüm"></a>
  <a href="https://github.com/IIMugi/SuperDPI-Turkey/releases"><img src="https://img.shields.io/github/downloads/IIMugi/SuperDPI-Turkey/total?style=flat-square&color=6366f1&label=indirme" alt="İndirme"></a>
  <a href="https://github.com/IIMugi/SuperDPI-Turkey/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/IIMugi/SuperDPI-Turkey/release.yml?style=flat-square&label=derleme" alt="Derleme"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-0ea5e9?style=flat-square&logo=windows&logoColor=white" alt="Windows 10 | 11">
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-MIT-64748b?style=flat-square" alt="MIT"></a>
</p>

<p align="center">
  <b>VPN kullanmadan, normal sitelere dokunmadan Türkiye'deki DPI tabanlı erişim engellerini aşan,<br>
  engelli siteyi kendi bulup doğru yöntemi öğrenen masaüstü uygulaması.</b><br>
  <sub>Turkcell Superonline · Türk Telekom · Türksat Kablonet · Vodafone Net · TurkNet</sub>
</p>

<p align="center">
  <a href="#-kurulum">Kurulum</a> ·
  <a href="#%EF%B8%8F-nas%C4%B1l-%C3%A7al%C4%B1%C5%9F%C4%B1r">Nasıl çalışır</a> ·
  <a href="#-ekran-g%C3%B6r%C3%BCnt%C3%BCleri">Ekran görüntüleri</a> ·
  <a href="#-gizlilik">Gizlilik</a> ·
  <a href="#-s%C4%B1k-sorulan-sorular">SSS</a>
</p>

<p align="center">
  <img src="docs/screenshots/01-ogrenilen-siteler.png" alt="Öğrenilen Siteler ekranı" width="760">
</p>

---

## ✨ Neler yapar?

- **🧠 Akıllı Oto-Pilot** — Bir siteye ilk kez girdiğinde önce normal bağlantıyı dener. İSS engeline takılırsa tarayıcıya hata göstermeden *Hızlı SNI Bölme* ve *2-Bayt Mikro* yöntemlerini sırayla dener, işe yarayanı o site için hatırlar.
- **🚫 Normal sitelere dokunmaz** — Instagram, YouTube, bankalar gibi engelsiz siteler doğrudan (`DIRECT`) geçer; hızlarına ve bağlantılarına müdahale edilmez.
- **🔌 Sürücü şart değil** — Varsayılan mod tamamen kullanıcı alanında, yerel bir proxy olarak çalışır; yönetici izni ve çekirdek sürücüsü gerekmez.
- **🔐 Parçalı-TLS DoH** — DNS sorgularını Cloudflare'e şifreli (DoH) gönderir; TLS el sıkışmasını parçalayarak DoH bağlantısının kendisinin engellenmesini de aşar.
- **🎮 Oyun Koruması** — Valorant (Vanguard), FACEIT, EasyAntiCheat gibi anti-cheat yazılımları açıldığında WinDivert sürücüsünü kapatıp sürücüsüz moda geçer.
- **🎙️ Discord ses desteği** — İsteğe bağlı *Oto-Pilot Pro* profili, web trafiğini Oto-Pilot'a bırakırken yalnızca Discord ses paketleri (UDP) için Zapret çalıştırır.
- **📡 Modem aktarıcı** — Öğrenilen siteleri Keenetic (Entware) ve OpenWrt için hazır kurulum betiğine çevirir; evdeki telefon, TV ve konsollar da faydalanır.

## 🆚 Klasik `.cmd` betiklerinden farkı

| | Klasik GoodbyeDPI / Zapret betiği | SuperDPI-Turkey |
| :--- | :--- | :--- |
| **Engelsiz siteler** | Tüm trafik bölünür, bazı sitelerde kopma olabilir | Doğrudan geçer, müdahale yok |
| **Yeni engelli site** | Tek sabit parametre | Normal → Hızlı Bölme → 2-Bayt Mikro sırasıyla dener, öğrenir |
| **Sahte paket (`md5sig`)** | Bazı sunucularda `ERR_SSL_PROTOCOL_ERROR` | Varsayılan modda sahte paket yok |
| **DNS engeli** | Ayrı ayar gerekir | Gömülü Parçalı-TLS DoH |
| **Anti-cheat oyunlar** | WinDivert çakışabilir | Oyun açılınca otomatik sürücüsüz mod |
| **Uygulama kapanınca** | Proxy açık kalırsa internet gidebilir | PAC dosyası `; DIRECT` yedekli: uygulama yoksa Windows normal bağlantıya döner |
| **Arayüz** | Komut satırı | Öğrenilen siteler tablosu, tek tıkla kural, test ve modem aktarımı |

## ⚙️ Nasıl çalışır?

```mermaid
flowchart LR
    A[Tarayıcı] -->|PAC| B("SuperDPI<br>127.0.0.1:8881")
    B --> C{Site hafızada mı?}
    C -->|Evet| D[Öğrenilen yöntemle bağlan]
    C -->|Hayır| E[Normal bağlantı dene]
    E -->|Açıldı| F[DIRECT olarak kaydet]
    E -->|DPI engeli| G[Hızlı SNI Bölme]
    G -->|Açıldı| I[Yöntemi kaydet]
    G -->|Olmadı| H[2-Bayt Mikro Bölme]
    H -->|Açıldı| I
```

DPI cihazları, HTTPS bağlantısının başındaki TLS *ClientHello* paketinde açık yazan site adını (SNI) okuyarak engeller. SuperDPI bu paketi küçük TCP parçalarına bölerek gönderir; sunucu parçaları birleştirip normal şekilde yanıt verir, ama tek parçaya bakan DPI site adını göremez. Şifreleme bozulmaz, sahte paket gönderilmez.

Sistem proxy'si doğrudan değil, `PROXY 127.0.0.1:8881; DIRECT` döndüren bir **PAC dosyası** üzerinden ayarlanır. Böylece uygulama çalışmıyorsa tarayıcılar normal bağlantıya geri döner.

## 📸 Ekran görüntüleri

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/02-motor-stratejiler.png" alt="Motor ve stratejiler"><br><sub><b>Motor & Stratejiler</b> — günlük kullanım için Oto-Pilot, ileri kullanıcılar için Zapret / GoodbyeDPI profilleri</sub></td>
    <td width="50%"><img src="docs/screenshots/03-dns-test.png" alt="DNS ve test"><br><sub><b>DNS & Test</b> — İSS DNS zehirlenmesi kontrolü, sistem geneli DoH kalkanı ve hızlı erişim testi</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/04-modem-aktar.png" alt="Modem aktarıcı"><br><sub><b>Keenetic / Modem Aktar</b> — öğrenilen siteleri modem kurulum betiğine çevirir</sub></td>
    <td width="50%"><img src="docs/screenshots/05-sistem-oyun.png" alt="Sistem ve oyun koruması"><br><sub><b>Sistem & Oyun Koruması</b> — otomatik başlatma, tepsi, anti-cheat koruması, servis temizliği</sub></td>
  </tr>
</table>

## 📦 Kurulum

### Hazır sürüm (önerilen — Python gerekmez)

1. [**Releases**](https://github.com/IIMugi/SuperDPI-Turkey/releases/latest) sayfasından `SuperDPI-Turkey-v1.0.1-win64-Portable.zip` dosyasını indirip bir klasöre çıkarın.
2. `SuperDPI-Turkey.exe` dosyasını çalıştırın.
3. **▶ BAŞLAT** düğmesine basın. Hepsi bu.

> [!NOTE]
> Uygulama dijital olarak imzalı olmadığı için Windows SmartScreen *"Windows bilgisayarınızı korudu"* uyarısı gösterebilir. **Ek bilgi → Yine de çalıştır** ile açabilirsiniz. İndirdiğiniz dosyanın değiştirilmediğini, sürümle gelen `SHA256SUMS.txt` ile karşılaştırarak doğrulayabilirsiniz:
> ```powershell
> Get-FileHash .\SuperDPI-Turkey-v1.0.1-win64-Portable.zip -Algorithm SHA256
> ```

Discord masaüstü ses odaları için üstteki **Yönetici Olarak Yeniden Başlat** düğmesine basıp *Akıllı Oto-Pilot Pro + Discord Ses UDP* profilini seçin.

### Kaynak koddan

```powershell
git clone https://github.com/IIMugi/SuperDPI-Turkey.git
cd SuperDPI-Turkey
uv sync
uv run python -m superdpi

# Testler
uv run pytest -k "not live"

# Taşınabilir .exe paketi
uv run python build_exe.py
```

Gereksinimler: Windows 10/11, [uv](https://docs.astral.sh/uv/), Python 3.12.

## 🔄 Kapatma ve geri alma

- Pencerenin **X** düğmesi uygulamayı sistem tepsisine küçültür. Tamamen kapatmak için tepsi simgesine sağ tıklayıp **Tamamen Çıkış Yap**'ı seçin; proxy ayarı, motorlar ve DNS kalkanı geri alınır.
- **DNS kalkanı** uygulanmadan önce bağdaştırıcıların DNS ayarları (statik adresler dahil) yedeklenir ve çıkışta geri yüklenir. Uygulama çökerse bir sonraki açılışta, bilgisayar yeniden başlatılırsa açılışta çalışan tek seferlik bir görevle geri alınır.
- Uygulama Görev Yöneticisi'nden zorla kapatılırsa internet kesilmez; ancak PAC ayarı kaldığı için tarayıcıda ilk istekler birkaç saniye gecikebilir. Uygulamayı açıp **Tamamen Çıkış** ile kapatmak bunu temizler.

## 🔒 Gizlilik

- Öğrenilen siteler (`config/learned_domains.json`, `config/auto_blocked_hosts.txt`) **yalnızca bilgisayarınızda** kalır, hiçbir yere gönderilmez.
- Hesap, telemetri veya analitik yoktur.
- Açılışta İSS adını göstermek için `ipinfo.io` adresine tek bir HTTPS isteği gider (servis IP adresinizi doğal olarak görür). İstemiyorsanız **Sistem & Oyun Koruması** sekmesinden kapatabilirsiniz.
- DoH sorguları Cloudflare'e (`mozilla.cloudflare-dns.com`) gider.

## 🛡️ Güvenlik

- Yerel proxy yalnızca `127.0.0.1` üzerinde dinler; ağdaki başka cihazlara açık değildir.
- İsteğe bağlı çekirdek motorlar (Zapret, GoodbyeDPI) **sabit sürümden** indirilir ve her dosya **SHA256** ile doğrulanır; hash tutmazsa kurulmaz ve çalıştırılmaz.
- Çekirdek profilleri, Microsoft imzalı açık kaynak **WinDivert** sürücüsünü kullanır. Bazı antivirüsler WinDivert'i "RiskTool" olarak işaretleyebilir. Varsayılan Oto-Pilot modu sürücü kullanmaz.
- Sürüm paketleri **GitHub Actions** üzerinde bu depodaki koddan derlenir ([`release.yml`](.github/workflows/release.yml)).

## ❓ Sık sorulan sorular

<details>
<summary><b>VPN'den farkı ne?</b></summary>

Trafiğiniz başka bir ülkedeki sunucuya gitmez; bağlantı doğrudan sitenin kendisine yapılır. Bu yüzden hız ve ping düşmez, IP adresiniz değişmez. Yalnızca DPI'ın site adını okumasını engeller. Sitenin IP adresinin tamamen engellendiği durumlarda işe yaramaz.
</details>

<details>
<summary><b>Bir site hâlâ açılmıyor, ne yapmalıyım?</b></summary>

**Öğrenilen Siteler** sekmesinde siteyi bulup **Hızlı** veya **2B-Mikro** düğmesiyle yöntemini elle değiştirin. Olmazsa **DNS & Test** sekmesinden İSS DNS zehirlenmesini kontrol edin. Hâlâ açılmıyorsa bir [issue](https://github.com/IIMugi/SuperDPI-Turkey/issues) açabilirsiniz (site adı ve İSS'nizi yazmanız yeterli).
</details>

<details>
<summary><b>Oyunlarda ban riski var mı?</b></summary>

Varsayılan Oto-Pilot modu çekirdek sürücüsü kullanmaz. Çekirdek profilleri açıkken *Oyun Koruması* desteklenen anti-cheat'leri görünce sürücüyü otomatik kapatır. Yine de hiçbir oyun şirketi adına garanti verilemez.
</details>

<details>
<summary><b>Bilgisayarı açınca otomatik başlasın istiyorum.</b></summary>

**Sistem & Oyun Koruması** sekmesindeki *Windows Açılışında Otomatik Başlat* kutusunu işaretleyin. Sürücüsüz modda bunun için yönetici izni gerekmez.
</details>

## ⚖️ Sorumluluk reddi

Bu yazılım eğitim, araştırma ve kişisel kullanım amacıyla, **olduğu gibi** ve hiçbir garanti verilmeden sunulmaktadır. Kullanımından doğabilecek her türlü sonuç ve yerel mevzuata uygunluk **kullanıcının sorumluluğundadır**. Geliştiriciler; yazılımın kullanımından, kötüye kullanılmasından veya üçüncü parti hizmetlerde yaşanabilecek sorunlardan sorumlu tutulamaz. Bu proje hiçbir İSS, kurum veya oyun şirketiyle bağlantılı değildir.

## 🙏 Teşekkür

SuperDPI-Turkey; [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) (ValdikSS), [GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) (cagritaskn), [zapret](https://github.com/bol-van/zapret) (bol-van) ve [WinDivert](https://github.com/basil00/Divert) (basil00) projelerinin üzerine kurulmuştur. Ayrıntılar için [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## 📄 Lisans

[MIT](LICENSE)
