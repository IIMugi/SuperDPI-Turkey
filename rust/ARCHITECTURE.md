# SuperDPI-Turkey Rust

## Kararlar

- Dört crate. core güvenli ayrıştırıcılar, ayarlar, kurallar ve sabit uyum verisini taşır. net Tokio üzerinden soket ve TLS işlerini yürütür. win işletim sistemi sınırıdır. app komut satırını, durum geçişlerini ve Türkçe arayüzü yönetir. unsafe yalnız win içinde ve her kullanımın yaşam süresi gerekçesi yanında.
- egui/eframe ve Glow seçildi. Koyu kartlar, anlık değişen listeler ve Türkçe metin tek exe içinde çizilebilir. Slint'in bildirimsel görünümü bu ekranda ikinci bir durum bağlama katmanı gerektirirdi. Tauri/WebView2 kurulu web çalışma zamanına bağlı kalacaktı. eframe için çalışan bir OpenGL sürücüsü gerekir. Windows'un Segoe UI yazı tipi varsa yüklenir, gömülü yazı tipi yedektir.
- Sürüm 1.0.2 veri uyumunu ifade eder. spec ekindeki sabit listeler ve komut vektörleri JSON olarak derlemeye gömülür. Yürütme sırasında Python veya Node çağrılmaz. Exe yanında config ve engines. Var olan geçerli kayıtları koru, geçici rotayı kalıcıların üstüne ayrı katmanda koy, yazma hatasını görünür yap. Disk işlemlerini tek yazıcıda birleştir.
- Tokio görev ömrü dinleyiciye bağlıdır. TCP kurulum ve ilk TLS yanıtı ayrı süreler alır. Tam hedefler birbirini bekletmez. X.509 görünür yaprak incelemesi sadece engel sezgisidir. Tarayıcı TLS doğrulamasına müdahale edilmez. DoH ve testler rustls ile kök doğrular. DNS paketi için hickory-proto kullanılır. Trafik kaydında yalnız doğrulanmış alan, sınırlı neden ve ms tutulur.
- Sistem erişimi trait ile ayrılır. Kuru çalıştırma aynı planı sahte arka uçta gösterir. Öz sınama erken ayrılır ve geçici loopback portu dışında gerçek sistem kaynağı istemez. Normal açılışta tek örnek ve PAC sahipliği ayrı denetlenir. Başka manuel proxy veya PAC varsa üzerine yazılmaz. Temizlik yalnız tam URL ve kendi RunOnce değeriyle yapılır.
- DNS işleminde önce yedek ve kurtarma güvencesi, ardından uygulama gelir. Kısmi hatada doğrulanmış geri dönüşten önce yedek silinmez. Kullanıcının düzenleyebileceği betik SYSTEM olarak çalıştırılmaz. Yüksek yetkili otomatik başlatma yalnız korunan dizinde. Otomatik toplu süreç sonlandırma yapılmaz. Kullanıcının kendi başlattığı başka bir uygulama kapatılmaz.
- Motor dosyaları doğrulanmadan hedefe geçmez. Modem çıktısına yalnız doğrulanmış alan adları girer. Keenetic çıktısı kullanıcı istemeden uzaktan betik indirmez. Port 443 UDP yedeği şifresizdir. İSS sorgusu ayara bağlıdır. Telemetri yoktur.

### Uyumluluk ve hata sınırları

- `rust/.cargo/config.toml` x64 MSVC hedefini açıkça seçer. Uygulamanın C çalışma zamanı statik bağlanır. Derleme betikleri ve derleyici eklentileri ana sistem hedefinde kalır. Böylece kurulumda ayrıca VCRUNTIME140.dll gerekmez. Normal ağ ve masaüstü API'leri Windows'a aittir. Taşınabilir pakette yalnız exe bulunur. Gömülü başlangıç verileri ilk açılışta eksik listeleri oluşturur. İsteğe bağlı motorlar mevcut dosyalardan doğrulanır ya da onarım yoluyla indirilir.
- `--self-test` önceliklidir. Sahte kanal ve bellek deposuyla beş sekmeyi egui içinde çizer, yerel TCP üzerinden PAC alır, kapatıp aynı portu tekrar bağlar. Tek örnek kilidi, sistem bekçisi, motor, DNS değişimi veya tepsi kurmaz. `--dry-run` değişiklik yapmadan tipik etkinleştirme ve geri alma planını gösterir. Gerçek sistem durumunu okumaz. `--benchmark` her çağrıda exe yanında yeni geçici dizin ve işletim sisteminin seçtiği loopback portu kullanır. Standart giriş kapanınca durur.
- 2 Tokio çalışanı, en çok 64 bloklayıcı iş parçacığı, 16 eşzamanlı proxy DNS sorgusu, 1024 TCP oturumu. UDP için 32 üst sorgu, en çok 512 bekleyen istek ve 4096 önbellek kaydı. DNS anahtarında yalnızca işlem kimliği çıkarılır. Yanıtın soru, kimlik, bayrak ve hata kodları denetlenir.
- DIRECT ile DoH ilk ziyarette birlikte başlar. 650 ms sonra diğer deneme yarışabilir. TCP için 4500 ms, ServerHello için stratejinin ayrı süresi vardır. MICRO_2B yazımlarında TCP_NODELAY kullanılır. İki yazımda bir Tokio'ya sıra verilir. İlk ölçümde küçük uyumaların birikmesi gecikmeyi artırdı. İşletim sisteminin zamanlayıcı çözünürlüğünü değiştirmiyoruz. Ağ sürücüsü küçük yazımları birleştirebilir.
- Sertifika doğrulayan istemciler rustls ve webpki köklerini kullanır. DoH ve tarayıcı testlerinde ring açıkça seçilir. MSVC araçlarına CMake eklememek için seçilen bu sağlayıcı klasik anahtar değişimi sunar. Kullanımdan kaldırma uyarısı yalnız bu çağrıda gerekçesiyle sınırlanır. Proxy, tarayıcı TLS oturumunu sonlandırmaz.
- HTTP'de ikinci istek ve kimlik sızıntısı önlenir. Çelişen Host, çift uzunluk veya aynı anda uzunluk ve chunked taşıma reddedilir. İlk TLS kaydının eksik başlığı da tamamlanır. Proxy günlüğü hedef IP, sorgu yolu veya içerik tutmaz. Tepsideki günlük RAM'dedir.
- Yazıcı değişiklikleri 200 ms boyunca birleştirir. Son durumu geçici dosyaya yazıp hedefe taşır. Geçici MICRO kararı önceki kesin stratejiden ayrı saklanır. Bilinmeyen alanlar korunur. Bozuk öğrenme dosyası üzerine yazılmaz. Yenileme önce bekleyen yazımı bitirir, sonra diski okur. Yazma hatası görünür, bozuk dosya tek başına çıkışı engellemez.
- PAC için tek mutex altında oku, değiştir ve kaldır sıralanır. Bekçi elle açılmış bir proxy'ye dokunmaz. Kapanış bildirimi görünmeyen ayrı üst pencereye gelir. GUI alt sistemi kullandığımız için Python'un konsol kapatma kancası yoktur. Aynı isimdeki yabancı işlem topluca durdurulmaz. Çocuk süreçler tanıtıcılarıyla izlenir. stderr ve stdout NUL'a gider. Motor hata metni dosyaya kaydolmaz.
- Mevcut DNS yedeği varken yeni kurulum önce geri yükleme ister. Geri yükleme dar kapsamlıdır. GUID eşleşmiyorsa başka kartın yeniden kullanılmış indeksine yazılmaz. ONSTART komutu tam 127.0.0.1 ve 8.8.8.8 çiftini arar, eşleşen kartın iki ailesini sıfırlar. Görev, görülen her yerel çözümleyiciyi temizlemez. Statik adreslerin tam geri dönüşü uygulamadaki yedekten yapılır. Etkin kalkan geri alınamazsa dinleyici korunur. Korunan dizin denetimi standart Program Files köklerine dayanır, özel NTFS izinlerini çözümlemez.

## Derleme

```powershell
cd rust
cargo build --release --locked
$exe = ".\target\x86_64-pc-windows-msvc\release\SuperDPI-Turkey.exe"
& $exe --self-test | Out-String
& $exe --dry-run | Out-String
```

MSVC x64 ve Windows SDK ile derlenir. Testler yönetici izni istemez. Yerel ölçüm kipi sistem proxy ayarını değiştirmez.
