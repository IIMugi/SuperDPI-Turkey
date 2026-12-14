# SuperDPI-Turkey Rust

## Kararlar

- Dört crate. core güvenli ayrıştırıcılar, ayarlar, kurallar ve sabit uyum verisini taşır. net Tokio üzerinden soket ve TLS işlerini yürütür. win işletim sistemi sınırıdır. app komut satırını, durum geçişlerini ve Türkçe arayüzü yönetir. unsafe yalnız win içinde ve her kullanımın yaşam süresi gerekçesi yanında.
- egui/eframe ve Glow seçildi. Koyu kartlar, anlık değişen listeler ve Türkçe metin tek exe içinde çizilebilir. Slint'in bildirimsel görünümü bu ekranda ikinci bir durum bağlama katmanı gerektirirdi. Tauri/WebView2 kurulu web çalışma zamanına bağlı kalacaktı. eframe için çalışan bir OpenGL sürücüsü gerekir. Windows'un Segoe UI yazı tipi varsa yüklenir, gömülü yazı tipi yedektir.
- Sürüm 1.0.2 veri uyumunu ifade eder. spec ekindeki sabit listeler ve komut vektörleri JSON olarak derlemeye gömülür. Yürütme sırasında Python veya Node çağrılmaz. Exe yanında config ve engines. Var olan geçerli kayıtları koru, geçici rotayı kalıcıların üstüne ayrı katmanda koy, yazma hatasını görünür yap. Disk işlemlerini tek yazıcıda birleştir.
- Tokio görev ömrü dinleyiciye bağlıdır. TCP kurulum ve ilk TLS yanıtı ayrı süreler alır. Tam hedefler birbirini bekletmez. X.509 görünür yaprak incelemesi sadece engel sezgisidir. Tarayıcı TLS doğrulamasına müdahale edilmez. DoH ve testler rustls ile kök doğrular. DNS paketi için hickory-proto kullanılır. Trafik kaydında yalnız doğrulanmış alan, sınırlı neden ve ms tutulur.
- Sistem erişimi trait ile ayrılır. Kuru çalıştırma aynı planı sahte arka uçta gösterir. Öz sınama erken ayrılır ve geçici loopback portu dışında gerçek sistem kaynağı istemez. Normal açılışta tek örnek ve PAC sahipliği ayrı denetlenir. Başka manuel proxy veya PAC varsa üzerine yazılmaz. Temizlik yalnız tam URL ve kendi RunOnce değeriyle yapılır.
- DNS işleminde önce yedek ve kurtarma güvencesi, ardından uygulama gelir. Kısmi hatada doğrulanmış geri dönüşten önce yedek silinmez. Kullanıcının düzenleyebileceği betik SYSTEM olarak çalıştırılmaz. Yüksek yetkili otomatik başlatma yalnız korunan dizinde. Otomatik toplu süreç sonlandırma yapılmaz. Kullanıcının kendi başlattığı başka bir uygulama kapatılmaz.
- Motor dosyaları doğrulanmadan hedefe geçmez. Modem çıktısına yalnız doğrulanmış alan adları girer. Keenetic çıktısı kullanıcı istemeden uzaktan betik indirmez. Port 443 UDP yedeği şifresizdir. İSS sorgusu ayara bağlıdır. Telemetri yoktur.

## Derleme

```powershell
cd rust
cargo build --release --locked
.\target\release\SuperDPI-Turkey.exe --self-test
.\target\release\SuperDPI-Turkey.exe --dry-run
```

MSVC x64 ve Windows SDK ile derlenir. Testler yönetici izni istemez. Yerel ölçüm kipi sistem proxy ayarını değiştirmez.
