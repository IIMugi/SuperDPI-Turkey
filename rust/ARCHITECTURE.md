# SuperDPI-Turkey Rust

## Kararlar

- Dört crate. core güvenli ayrıştırıcılar, ayarlar, kurallar ve sabit uyum verisini taşır. net Tokio üzerinden soket ve TLS işlerini yürütür. win işletim sistemi sınırıdır. app komut satırını, durum geçişlerini ve Türkçe arayüzü yönetir. unsafe yalnız win içinde ve her kullanımın yaşam süresi gerekçesi yanında.
- egui/eframe ve Glow seçildi. Koyu kartlar, anlık değişen listeler ve Türkçe metin tek exe içinde çizilebilir. Slint'in bildirimsel görünümü bu ekranda ikinci bir durum bağlama katmanı gerektirirdi. Tauri/WebView2 kurulu web çalışma zamanına bağlı kalacaktı. eframe için çalışan bir OpenGL sürücüsü gerekir. Windows'un Segoe UI yazı tipi varsa yüklenir, gömülü yazı tipi yedektir. Profil adlarından yalnız görüntüleme sırasında desteklenmeyen emoji önekleri kaldırılır. Durum noktası şekil olarak çizilir. Böylece gömülü yazı tipinde de görünür ve profil verisi değişmez.
- Ayar ve öğrenilen site dosyaları 1.0.x ile uyumludur. spec ekindeki sabit listeler ve komut vektörleri JSON olarak derlemeye gömülür. Yürütme sırasında Python veya Node çağrılmaz. Exe yanında config ve engines. Var olan geçerli kayıtları koru, geçici rotayı kalıcıların üstüne ayrı katmanda koy, yazma hatasını görünür yap. Disk işlemlerini tek yazıcıda birleştir.
- Tokio görev ömrü dinleyiciye bağlıdır. TCP kurulum ve ilk TLS yanıtı ayrı süreler alır. Tam hedefler birbirini bekletmez. X.509 görünür yaprak incelemesi sadece engel sezgisidir. Tarayıcı TLS doğrulamasına müdahale edilmez. DoH ve testler rustls ile kök doğrular. DNS paketi için hickory-proto kullanılır. Trafik kaydında yalnız doğrulanmış alan, sınırlı neden ve ms tutulur.
- Sistem erişimi trait ile ayrılır. Kuru çalıştırma aynı planı sahte arka uçta gösterir. Öz sınama erken ayrılır ve geçici loopback portu dışında gerçek sistem kaynağı istemez. Normal açılışta tek örnek ve PAC sahipliği ayrı denetlenir. Başka manuel proxy veya PAC varsa üzerine yazılmaz. Temizlik yalnız tam URL ve kendi RunOnce değeriyle yapılır.
- DNS işleminde önce yedek ve kurtarma güvencesi, ardından uygulama gelir. Kısmi hatada doğrulanmış geri dönüşten önce yedek silinmez. Kullanıcının düzenleyebileceği betik SYSTEM olarak çalıştırılmaz. Yüksek yetkili otomatik başlatma yalnız korunan dizinde. Otomatik toplu süreç sonlandırma yapılmaz. Kullanıcının kendi başlattığı başka bir uygulama kapatılmaz.
- Motor dosyaları doğrulanmadan hedefe geçmez. Modem çıktısına yalnız doğrulanmış alan adları girer. Keenetic çıktısı kullanıcı istemeden uzaktan betik indirmez. Port 443 UDP yedeği şifresizdir. İSS sorgusu ayara bağlıdır. Telemetri yoktur.

### Uyumluluk ve hata sınırları

- `rust/.cargo/config.toml` x64 MSVC hedefini açıkça seçer. Uygulamanın C çalışma zamanı statik bağlanır. Derleme betikleri ve derleyici eklentileri ana sistem hedefinde kalır. Böylece kurulumda ayrıca VCRUNTIME140.dll gerekmez. Normal ağ ve masaüstü API'leri Windows'a aittir. Taşınabilir pakette yalnız exe bulunur. Gömülü başlangıç verileri ilk açılışta eksik listeleri oluşturur. İsteğe bağlı motorlar mevcut dosyalardan doğrulanır ya da onarım yoluyla indirilir.
- `--self-test` önceliklidir. Sahte kanal ve bellek deposuyla beş sekmeyi egui içinde çizer, yerel TCP üzerinden PAC alır, kapatıp aynı portu tekrar bağlar. Tek örnek kilidi, sistem bekçisi, motor, DNS değişimi veya tepsi kurmaz. `--dry-run` değişiklik yapmadan tipik etkinleştirme ve geri alma planını gösterir. Gerçek sistem durumunu okumaz. `--benchmark` her çağrıda exe yanında yeni geçici dizin ve işletim sisteminin seçtiği loopback portu kullanır. Standart giriş kapanınca durur.
- 2 Tokio çalışanı, en çok 64 bloklayıcı iş parçacığı, 16 eşzamanlı proxy DNS sorgusu, 1024 TCP oturumu. UDP için 32 üst sorgu, en çok 512 bekleyen istek ve 4096 önbellek kaydı. DNS anahtarında yalnızca işlem kimliği çıkarılır. Yanıtın soru, kimlik, bayrak ve hata kodları denetlenir.
- DIRECT ile DoH ilk ziyarette birlikte başlar. 650 ms sonra diğer deneme yarışabilir. Çözümleme ve TCP kurulumu birlikte 4500 ms, düz HTTP için 5000 ms ile sınırlıdır. ServerHello süresi ayrıdır. Proxy DoH sorgusunda sıra dahil 2800 ms sınırı sistem çözümlemesine ve TCP’ye zaman bırakır. Aynı sorguyu hemen yinelememek için hatalar mevcut sınırlı önbellekte 3 sn tutulur. UDP yönlendiricisinin hata yanıtları bu kuralın dışındadır. MICRO_2B yazımlarında TCP_NODELAY kullanılır. İki yazımda bir Tokio'ya sıra verilir. İlk ölçümde küçük uyumaların birikmesi gecikmeyi artırdı. İşletim sisteminin zamanlayıcı çözünürlüğünü değiştirmiyoruz. Ağ sürücüsü küçük yazımları birleştirebilir.
- Sertifika doğrulayan istemciler rustls ve webpki köklerini kullanır. DoH ve tarayıcı testlerinde ring açıkça seçilir. MSVC araçlarına CMake eklememek için seçilen bu sağlayıcı klasik anahtar değişimi sunar. Kullanımdan kaldırma uyarısı yalnız bu çağrıda gerekçesiyle sınırlanır. Proxy, tarayıcı TLS oturumunu sonlandırmaz. Ayrıştırılamayan veya ad çıkarılamayan bir yaprak kendi başına engel kanıtı sayılmaz. Görünen ad uyuşmazlığı ve kendinden imzalı yaprak denetimi korunur.
- HTTP'de ikinci istek ve kimlik sızıntısı önlenir. Çift Host, çelişen uzunluk veya aynı anda uzunluk ve chunked taşıma reddedilir. Aynı uzunluk tek alana indirilir. Başlık değerleri bayt olarak taşınır, yalnız yanıttaki katlanmış satırlar birleştirilir. İki yönde de ilerleme olmayan 300 sn sonunda aktarım kapanır. İlk TLS kaydının eksik başlığı da tamamlanır. Proxy günlüğü hedef IP, sorgu yolu veya içerik tutmaz. Tepsideki günlük RAM'dedir.
- Yazıcı değişiklikleri 200 ms boyunca birleştirir. Son durumu geçici dosyaya yazıp hedefe taşır. Geçici MICRO kararı önceki kesin stratejiden ayrı saklanır. Bilinmeyen alanlar korunur. Bozuk öğrenme dosyası üzerine yazılmaz. Yenileme önce bekleyen yazımı bitirir, sonra diski okur. Yazma hatası görünür, bozuk dosya tek başına çıkışı engellemez.
- PAC için tek mutex altında oku, değiştir ve kaldır sıralanır. Geçişte yalnız aynı port için tam Python veya Rust RunOnce metni kabul edilir. Yeni kayıt tam yerel URL’yi denetler. Bekçi elle açılmış bir proxy'ye dokunmaz. Kapanış bildirimi görünmeyen ayrı üst pencereye gelir. GUI alt sistemi kullandığımız için Python'un konsol kapatma kancası yoktur. Aynı isimdeki yabancı işlem topluca durdurulmaz. Çocuk süreçler tanıtıcılarıyla izlenir. stderr ve stdout NUL'a gider. Motor hata metni dosyaya kaydolmaz.
- Mevcut DNS yedeği varken yeni kurulum önce geri yükleme ister. Geri yükleme sırasında önce GUID, bulunamazsa Python uyumu için yedek indeks kullanılır. Windows indeksi yeniden atamışsa başka bir kartın seçilmesi mümkündür. İki eşleşme de yoksa kart atlanır ve sayısı bildirilir. Her kartın sonucu ayrı doğrulanır. Bir kartın hatası diğerlerini durdurmaz, fakat görev ile yedek korunur. ONSTART komutu tam 127.0.0.1 ve 8.8.8.8 çiftini arar, eşleşen kartın iki ailesini sıfırlar. Görev, görülen her yerel çözümleyiciyi temizlemez. Statik adreslerin tam geri dönüşü uygulamadaki yedekten yapılır. Geri yükleme hatasında uygulama çalışırken dinleyici korunur. Çıkışta dinleyici durur, uyarı dört saniye açık kalır ve pencere kapanır. Korunan dizin denetimi standart Program Files köklerine dayanır, özel NTFS izinlerini çözümlemez.

## Derleme

```powershell
cd rust
cargo build --release --locked
$exe = ".\target\x86_64-pc-windows-msvc\release\SuperDPI-Turkey.exe"
& $exe --self-test | Out-String
& $exe --dry-run | Out-String
```

MSVC x64 ve Windows SDK ile derlenir. Testler yönetici izni istemez. Yerel ölçüm kipi sistem proxy ayarını değiştirmez.

## 2.0.0 ile değişenler

- Sıra DIRECT, MICRO_2B, TLS_RECORD, SPLIT_FAST. TLS_RECORD, ClientHello'yu site adının ortasından iki TLS kaydına böler. Kayıt sınırları el sıkışma özetine girmediği için sunucu aynı baytları görür. Bazı sunucular bölünmüş ClientHello'yu reddeder, bu yüzden yalnız MICRO_2B başarısız olunca denenir.
- DNS yalnız şifreli gider. Sıra Cloudflare (iki adres) ve OpenDNS, hepsi DoH. Yanıt 700 ms gecikirse sonraki sağlayıcı da sorulur. Hiçbiri yanıt vermezse arayüz bunu söyler. Vekil bu durumda Windows'un DNS'ini kullanır.
- DNS kalkanı Windows'a ikinci sunucu olarak 8.8.8.8 yazar. Uygulama çökerse internet kesilmesin diyedir ve şifresizdir. Arayüz ve README bunu açıkça belirtir.
- GoodbyeDPI profilleri kaldırıldı. Ölçümde engelli sitelerin hiçbirini açmadılar ve DNS'i şifresiz yönlendiriyorlardı. Kalan Zapret profilleri 6 yerine çok sayıda noktadan böler. Aynı ölçümde 6 nokta 0/8, yeni ayarlar 8/8 verdi (tek hat, 2026-12-31).
- Motor durunca, yüklü WinDivert sürücüsü bizim klasörümüzdense o da durdurulur. Başka programın sürücüsüne dokunulmaz.
