# ⚡ SuperDPI-Turkey

<p align="center">
  <b>VPN kullanmadan, hız düşürmeden ve oyunlarda ping artırmadan Türkiye'deki erişim engellerini aşan yeni nesil Akıllı Oto-Pilot DPI & Şifreli DoH Çözücü.</b><br>
  <i>Turkcell Superonline • Türk Telekom • Türksat Kablonet • Vodafone Net • TurkNet ile tam uyumlu</i>
</p>

---

## 🧠 Neden Klasik GoodbyeDPI / Zapret Betiklerinden Farklı?

Mevcut `.cmd` betikleri bilgisayardaki **tüm internet trafiğini** körü körüne parçalar veya sahte paket (`md5sig`) ekler. Bu da sosyal medyada kopmalara, bazı yabancı sitelerde `ERR_SSL_PROTOCOL_ERROR` hatalarına ve oyunlarda anti-cheat çakışmalarına yol açar.

| Özellik | Klasik GoodbyeDPI / Zapret `.cmd` | ⚡ SuperDPI-Turkey v1.0 |
| :--- | :---: | :---: |
| **Instagram, YouTube, Bankalar** | Tüm paketleri böler (kopma yapabilir) | **%100 Dokunulmaz (`DIRECT`)** — Sıfır etki |
| **Bilinmeyen Engelli Siteye Giriş** | Tek sabit parametre dener | **Canlı Keşif:** Normal -> Hızlı Bölme -> 2-Bayt Mikro sırasıyla kendi bulup öğrenir |
| **`ERR_SSL_PROTOCOL_ERROR` Sorunu** | `md5sig` yüzünden özel sunucularda bozulur | **Sıfır Sahte Paketli Mikro-Bölme** ile tüm sunucularda %100 uyum |
| **Superonline `1253` & `1.1.1.1` Engeli** | Yandex `1253` zaman aşımına düşebilir | **Parçalı-TLS Cloudflare DoH + Port 443 DNS** hibrit kalkanı |
| **Valorant Vanguard / Faceit Anti-Cheat** | `WinDivert` sürücüsü çakışabilir | **🎮 Oyun Koruması:** Oyun açılınca sürücüyü kapatıp otomatik Sürücüsüz Moda geçer |
| **PC Kapatılınca İnternet Kilitlenmesi** | Proxy açık kalırsa internet kesilir | **Akıllı PAC (`; DIRECT`):** Uygulama kapalıyken 0.5 ms'de normal internete düşer |
| **Keenetic & OpenWrt Modem Desteği** | Manuel SSH / parametre arama gerekir | **Tek Tıkla Dışa Aktar:** Öğrenilen siteleri hazır modem kurulum koduna çevirir |

---

## 🚀 Öne Çıkan Özellikler

1. **🧠 Akıllı Oto-Pilot (Canlı Öğrenen Motor):**
   Başlangıçta tarama yapmanıza bile gerek kalmaz! Tarayıcıda ilk kez girdiğiniz bir sitede isteği havada tutar; önce normal interneti dener, İSS engeli görürse **tarayıcıya hata düşürmeden** arkada en uygun SNI parçalama yöntemini bulup siteyi açar ve hafızaya kaydeder.
2. **📊 Öğrenilen Siteler Tablosu:**
   Hangi sitenin normal geçtiğini, hangisinin *Hızlı Bölme* veya *2-Bayt Mikro* ile açıldığını arayüzden canlı izleyebilir ve istediğiniz siteye tek tıkla özel kural atayabilirsiniz.
3. **🌐 Gizlilik Dostu Otomatik İSS Algılama:**
   IP adresinizi kaydetmeden veya göstermeden altyapınızı (*Turkcell Superonline*, *Türk Telekom*, *Kablonet*, *TurkNet*) otomatik tanır.
   *Not:* Bunun için açılışta `ipinfo.io` adresine tek bir HTTPS isteği gider (servis IP adresinizi doğal olarak görür). İstemiyorsanız **Sistem & Oyun Koruması** sekmesinden kapatabilirsiniz. Öğrenilen siteler (`config/learned_domains.json`, `config/auto_blocked_hosts.txt`) yalnızca bilgisayarınızda kalır.
4. **📡 Keenetic (OPKG Entware) & OpenWrt Aktarıcı:**
   Bilgisayarda keşfettiğiniz engelli siteleri ve Sıfır-SSL-Hatalı `nfqws` parametrelerini tek tıkla modeminize aktararak evdeki telefon, TV ve konsollarda da tüm engelleri kaldırabilirsiniz.
5. **🛡️ Çift Motorlu Çekirdek Hibrit Seçeneği:**
   Discord masaüstü ses odaları (UDP/RTC) gerektiğinde web trafiğini Oto-Pilot yönetirken arka planda Zapret yalnızca Discord ses paketlerini açar.

---

## 📦 Kurulum ve Kullanım

### Yöntem 1: Hazır Taşınabilir Sürüm (Python Gerektirmez — Önerilen)
1. Sağ taraftaki **Releases** bölümünden güncel `SuperDPI-Turkey-v1.0.0-win64-Portable.zip` dosyasını indirin ve bir klasöre çıkartın.
2. **`SuperDPI-Turkey.exe`** dosyasına çift tıklayın.
3. Seçili gelen **`🧠 Akıllı Oto-Pilot`** modunda **"▶ BAŞLAT"** butonuna basın!
   *(Discord masaüstü ses odalarını da kullanacaksanız üstteki "Yönetici Olarak Yeniden Başlat" butonuna tıklayıp 2. sıradaki `Akıllı Oto-Pilot Pro + Discord Ses UDP` profilini seçebilirsiniz.)*

### Yöntem 2: Kaynak Koddan Çalıştırma / Derleme
```powershell
git clone https://github.com/KULLANICI_ADIN/SuperDPI-Turkey.git
cd SuperDPI-Turkey

# uv ile bağımlılıkları kur ve başlat
uv sync
uv run python -m superdpi

# Kendi taşınabilir .exe paketini derlemek için:
uv run python build_exe.py
```

---

## ⚠️ Antivirüs / Güvenlik Notu
* Varsayılan **`🧠 Akıllı Oto-Pilot`** modu tamamen kullanıcı alanında (sürücüsüz) çalışır; çekirdek sürücüsü yüklemez ve antivirüs uyarısı tetiklemez.
* İsteğe bağlı çekirdek profilleri (`Zapret` / `GoodbyeDPI`), ağ paketlerini işlemek için Microsoft imzalı açık kaynaklı **`WinDivert64.sys`** sürücüsünü kullanır. Kaspersky gibi bazı antivirüsler `WinDivert` aracını "RiskTool" olarak işaretleyebilir; çekirdek modunu kullanacaksanız klasörü istisnalara ekleyebilirsiniz.
* İndirilen tüm resmi `.exe` paketleri **GitHub Actions** üzerinde el değmeden açık kaynak koddan otomatik derlenir (`.github/workflows/release.yml`).

---

## 📄 Lisans
Bu proje [MIT Lisansı](LICENSE) altında açık kaynak olarak sunulmaktadır. Üçüncü parti bileşen bildirimleri için [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) dosyasına göz atabilirsiniz.
