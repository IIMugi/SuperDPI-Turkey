# SuperDPI-Turkey 1.0.2 davranış sözleşmesi

> Python sürümünden Rust'a geçişte kullanılan sözleşmedir. Dosya ve satır numaraları `39eb67d` kaydındaki Python koduna aittir.
> 2.0.0 iki yerde bilerek ayrılır. NET-04: MICRO sonrasında önce TLS_RECORD (2,5), sonra SPLIT_FAST (1,8) denenir. DNS-02: şifresiz OpenDNS (UDP 443) kaldırıldı, yerine DoH üzerinden OpenDNS geldi.

Kaynak kökü `src/superdpi`, revizyon 39eb67d. Satırlar bu revizyona aittir. Süreler aksi yazılmadıkça saniye. Bu envanter Python'un fiilî davranışını tarif eder. Bilinen hata durumlarında Rust kararları ARCHITECTURE ve TEST-MAP içinde önceliklidir.

## Dosyalar ve yapılandırma

- APP-01 __init__.py:9–48. Donmuş pakette exe yanı, kaynakta parents[2]. config ve engines (zapret, goodbyedpi) açılır, OSError yutulur. auto_blocked_hosts.txt yoksa auto_blocked_hosts.default.txt, o da okunamazsa 11 alanlık gömülü liste yazılır. Var olan dosyaya dokunulmaz.
- APP-02 __init__.py:51–66, __main__.py:11–31. Windows Shell32.IsUserAnAdmin, hatada false. main tembel yüklenir. --minimized, --autostart-connect, --self-test bayrakları. Sonuncusu GUI kurar, 900 ms sonra tamamen çıkar. Hata yoksa kod 0. Diğer argümanlar argparse hatası.
- CFG-01 settings.py:12–39. settings.json UTF-8 nesne. active_profile_id=smart_autopilot_proxy, auto_apply_doh, minimize_to_tray, game_guard_enabled, isp_detect_enabled=true. custom_domains=[], last_scan_summary="Akıllı Oto-Pilot hazır — Başlatmanız yeterli!", last_best_latency_ms=0.0, profile_scores={} (kimlik → metin).
- CFG-02 settings.py:40–84. www.roblox.com, www.wattpad.com, discord.com, pastebin.com, newgrounds.com ve özeller sırayla, boşluk ve http(s):// ile yol atılır, küçük harf, tekrarsız. Kontrol www.cloudflare.com ve www.instagram.com. Eksikte oluştur, bozukta varsayılan, bilinmeyen ve null alanları at, liste/sözlük tiplerini denetle. İki boşluk girinti, .tmp ve os.replace. OSError sessiz.
- DOM-01 native_fragmenter.py:37–63,91–123. Küçült, köşeli parantezi ve son noktayı at. IP aynı, kısa ad aynı, normalde son iki etiket, kaynaktaki açık çift uzantılarda son üç. localhost ve altı, loopback ve unspecified adresler yerel.
- DOM-02 native_fragmenter.py:335–367,419–427. safe_direct_hosts.txt satırları küçük harf, boş ve # yorumlar atılır. Güvenli kökler ve .gov.tr .edu.tr .bel.tr .pol.tr .tsk.tr .k12.tr daima DIRECT. learned_domains.json UTF-8 düz alan → DIRECT/SPLIT_FAST/MICRO_2B sözlüğü. Önce tam ad sonra kök, bozuk JSON yok sayılır.
- DOM-03 native_fragmenter.py:369–417,429–492. İstisna olarak engelli kökün açık alt alanı yalnız tam ada yazılır. Engelli alt alan kökü değiştirir ve tam kaydı çıkarır. Geçici kayıt RAM'de kalır. Değişmiş kesin engel listede yoksa kilitle eklenir. Silme tam ve kökü, temizleme tüm sözlüğü etkiler. Tek yazıcı 200 ms birleştirir, boşta 5 sn sonra çıkar. .tmp + replace 5 kere, kilitte 50 × sıra ms bekleme. stop ve atexit flush. Hatalar sessiz.

## Proxy ve PAC

- PAC-01 native_fragmenter.py:509–585. HKCU\\Software\\Microsoft\\Windows\\CurrentVersion altında Internet Settings ve RunOnce (SuperDPI_SafeProxyReset). ES3 FindProxyForURL, düz isim, localhost, *.local, 127.*, 10.*, 192.168.*, sabit 29 son ek ve altları DIRECT. İlk 300 sıralı ek alan için 1–63 karakterlik etiket filtresi, JSON kaçışı. Diğerlerine PROXY 127.0.0.1:8881; DIRECT. Öğrenilmiş DIRECT uç noktaya girmez.
- PAC-02 native_fragmenter.py:588–678. enable ProxyEnable DWORD=0, AutoConfigURL REG_SZ=http://127.0.0.1:8881/proxy.pac yazar, RunOnce 260 karakter altında PowerShell -NoP -NonI -W Hidden -C ile eşleşen son eki siler. Wininet.InternetSetOptionW 39 sonra 37. RLock, istenen port, bekçi 10 sn'de boş PAC'ı ancak manuel proxy kapalıyken yeniler. Windows dışı/hata false, bildirim ve ek temizlik hatası yutulur. Rust aynı port için Python’un tam RunOnce komutunu da tanır ve kendi tam URL denetimiyle değiştirir. Diğer komutları, manuel proxy ve yabancı PAC kayıtlarını korur.
- PAC-03 native_fragmenter.py:599–617,680–803. SetConsoleCtrlHandler 0/1/2/5/6, GetModuleHandleW, RegisterClassW SuperDPISessionEndWatcher_PID, görünmez üst CreateWindowExW, 1 sn hazır beklemesi, GetMessageW/TranslateMessage/DispatchMessageW/DefWindowProcW. WM_ENDSESSION 0x16 wParam doğru ise güncel portu temizle. disable ProxyServer port alt dizisi eşleşirse ProxyEnable=0 yapar, AutoConfigURL ve RunOnce değerleri :port/proxy.pac içeriyorsa siler, değişimde bildirir.
- NET-01 native_fragmenter.py:806–955. 127.0.0.1 varsayılan 8881, port 0 sistem seçimi. smart ve sistem proxy varsayılan açık. start tekrarı etkisiz, 16 DoH, 64 getaddrinfo, hazır 4 sn, hata iletilir. stop hedefi iptal eder, kayıtları yazar, sunucuyu kapatır, tüm tüneller iptal, görevler 1 ve wait_closed 0,5, dış kapanış 2, stop sonucu ve thread join 3'er. Havuz iptal ve en son PAC temizliği.
- NET-02 native_fragmenter.py:957–1066. Aynı yerel uç hem önceden hem peername ile reddedilir. Diğer yerel port serbest. Sistem IPv6/4 aralığı 250 ms, en fazla 4 DoH A adayı için 300 ms veya erken hata. İlk başarı kazanır, kalanlar kapatılır. Aynı tam adın DoH sorgusu ortak, boşsa doh_empty ve sistem DNS. Rust’ta DoH, sistem çözümlemesi ve TCP kurulumu aynı süreyi paylaşır. TLS için 4,5 sn, düz HTTP için 5 sn ayrılır.
- TLS-01 native_fragmenter.py:126–182,1068–1124. 16 03, en az 43 bayt, handshake 01. Kayıt, session id, cipher listesi, sıkıştırma ve uzantı uzunlukları big endian. Tip 0 ilk ad en az 2. DIRECT/uygunsuz tek yazım. SPLIT_FAST kesimler 2 ve SNI ortası (4'ten kısa veya yoksa min(17,n/2)), her parça 4 ms. MICRO_2B sınırı min(n,max(200,SNI sonu+4)), SNI yoksa son min(n,240). İkişer bayt, iki yazımda bir 1 ms, kalanı bütün. TCP_NODELAY, winmm.timeBeginPeriod/EndPeriod(1).
- TLS-02 native_fragmenter.py:185–332. DER uzunluk kısa veya 1–4 bayt. Handshake parçalarını birleştir, tam TLS 1.2 Certificate 0x0b ilk yaprak. issuer=subject veya hedef SAN dNSName, yoksa CN ile eşleşmiyorsa sahte. *. tek etiket. >=43 baytın tipi 02 olmalı. IP, loopback ve eksik sertifika sonucu nötr. TLS 1.3 şifreli içerik görülmez. Rust’ta ayrıştırılamayan yaprak veya kullanılabilir DNS adı ve CN bulunmaması nötrdür. Ayrıştırılan yaprakta issuer ve subject eşitliği önce denetlenir.
- TLS-03 native_fragmenter.py:1126–1248. TCP kurulumu ayrı 4,5. İlk yanıt 16384, gönderim hatasında 50 ms. Handshake öneki ve en az 5 bayt, DIRECT için sertifika kontrolü. connect_timeout, dns_error, connect_refused, connect_rst, connect_error, tls_alert, fake_http (HTTP/ veya ilk 256 içinde html), rst, eof, invalid_tls, fake_cert, server_hello_timeout. Hata/iptal soketi kapanır. İstemci ilk yük 65536 ve 8 sn, eksik TLS kaydı toplam <=16384 ise 2 sn ek.
- NET-03 native_fragmenter.py:1250–1332. Sabit mod DoH+MICRO 4,5. Bilinen DIRECT sistem DNS ve 2,2, diğerleri DoH ve 3,5. Sonuç yoksa tam ad başına 10 sn soğuma (2048 üstünde süresi geçmişleri at), tek keşif, takipçi sonuçla yeni soket 4 sn veya discovery_failed. Alan adı, neden, ms.
- NET-04 native_fragmenter.py:1334–1460. DoH ve DIRECT (3,5) eşzamanlı. Bilinen DIRECT düştüyse atla. DIRECT erken hata veya 650 ms sonunda MICRO (3,8) yarışır, eşitlikte DIRECT. Geçici MICRO kazanırsa bekleyen DIRECT sonucu kesin kararı verir. MICRO kurulum hatasında SPLIT atlanır, diğerinde son çare SPLIT 1,8. Bilinen MICRO geçici SYN kaybında tekrar denenir. Kaybedenler kapanır.
- HTTP-01 native_fragmenter.py:1597–1659. CRLFCRLF 8 sn, bozuk istekte kapat. GET /proxy.pac veya bu son ek için no-cache/no-store/must-revalidate, application/x-ns-proxy-autoconfig, 200, uzunluk ve close. CONNECT varsayılan 443, 200 Connection Established, ilk yük boşsa kapat. TLS dışı doğrudan 5 sn. TLS sonucu ilk sunucu verisi sonra aktarma.
- HTTP-02 native_fragmenter.py:66–88,1462–1595,1660–1703. İlk Host gerekli, port 80. DIRECT sistem, diğerleri DoH + hoSt. Kurulum 5. Upgrade hariç Connection/Proxy-Connection/Keep-Alive çıkar, close ekle. Upgrade veya Transfer-Encoding tünel, diğerlerinde Content-Length kadar yük, ikinci isteği iletme. İlk yanıt 1xx hariç close. 65536 tampon, tünel FIN tek yön, hata iki yön, her 5 sn kontrol, ortak boşta 300 sn. İstisna kapanış. Rust’ta iki yönde okuma veya yazma ilerledikçe ortak 300 sn yeniden başlar. Toplam süre sınırı yoktur. Başlık değerlerinde 0x80–0xFF korunur. Katlanmış yanıt satırları tek boşlukla birleştirilir, katlanmış istek reddedilir. Tekrarlı veya virgülle ayrılmış Content-Length değerlerinin rakamları birebir aynıysa tek alan gönderilir. Çelişki ve Transfer-Encoding ile birlikte uzunluk reddedilir.

## DNS ve Windows kurtarma

- DNS-01 doh_resolver.py:39–180. 162.159.61.4 sonra 172.64.41.4 TCP 443, mozilla.cloudflare-dns.com doğrulamalı TLS MemoryBIO, ClientHello tamamı 2 bayt, TCP_NODELAY. POST /dns-query application/dns-message, Connection close, 200, düz veya chunked. Toplam hedef başına 3 (proxy 2,8), EOF/hata diğerine geçer. Rust proxy’sinde sıra bekleme ve tüm üst sorgular toplam 2,8 sn ile sınırlıdır. Geçerli A adresi alınamazsa başarısız sonuç 3 sn önbellekte tutulur. Bu sürede sistem DNS yedeği kullanılabilir. UDP yönlendiricisi iletişim hatalarını önbelleğe almaz.
- DNS-02 doh_resolver.py:183–320. Son çare 208.67.222.222 sonra 208.67.220.220 UDP 443, 1,5'er sn, TC yok ve NOERROR (NODATA dahil) / NXDOMAIN. A listesi IPv4 sabit girdi, boşta [], 0/127/10/192.168/169.254 hariç, TTL 60–300. Sistem A kümesi boş, yerel, 195.175/212.252 veya ortak /16 yoksa şüpheli, DoH yoksa belirsiz.
- DNS-03 doh_resolver.py:323–507. UDP 127.0.0.1:53 ve isteğe bağlı ::1. Kısa/QR yok say, txid ayrı, anahtar 12 sonrası ve boy. Aynı soru birleşir, 32 çalışan, 512 bekleyen soru, LRU 4096. NOERROR/NXDOMAIN TTL yanıt+yetki min 30–600, boşta 60. Hata/doluluk SERVFAIL, hatalı sorguda başlık yedeği. IPv4 zorunlu, IPv6 başarısızsa devam. stop sunucu ve havuzu kapatır.
- DNS-04 doh_resolver.py:509–589. SuperDPI_DNSRecovery /SC ONSTART /RU SYSTEM /RL HIGHEST /F. Satır içi komut yerel DNS görenleri resetler ve kendini siler. Geri yüklemede GUID → indeks yedeği, reset ardından doğrulanmış statik IPv4/6, eski loopback DHCP, kalıntı yerel DNS temizliği. Clear-DnsClientCache, RESTORED. Rust yalnız yedekli kartları işler. GUID bulunmazsa yedek indeks denenir, iki eşleşme de yoksa atlanan kart sayısı bildirilir. Mevcut kartlar ayrı ayrı geri okunur. Statik adresler ve otomatik ayarlarda yerel DNS kalıntısı denetlenir. Eksik sonuç veya hata varsa görev ve yedek korunur. Tüm sonuçlar doğrulanırsa bulunamayan kartlar temizliği engellemez.
- DNS-05 doh_resolver.py:591–678. PowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command UTF-8 CREATE_NO_WINDOW 60, schtasks 30. Get-NetAdapter Up ve HardwareInterface, Get-DnsClientServerAddress ve HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip veya Tcpip6\\Parameters\\Interfaces\\GUID NameServer. config/dns_backup.json nesne dizisi (Name, InterfaceIndex, InterfaceGuid, ServerAddresses, StaticV4, StaticV6), tmp + replace.
- DNS-06 doh_resolver.py:680–790. RLock, yönetici ve etkin adaptör gerekli. Dinle, eski yedeği koruyarak yeni indeks/GUID ekle, görevi oluştur, Set-DnsClientServerAddress 127.0.0.1,8.8.8.8 ve IPv6 varsa ::1. Kod 0 ve OK. Kısmi hata önce geri yükler. Yalnız başarılı dönüşte dinleyici durur, görev ve dosya silinir. Açılışta kalan yedekte yönetici geri alır, yetkisizse uyarır.

## Motor, tarama, yardımcılar

- ENG-01 engine_manager.py:30–129,208–256. release-0.2.3rc3-turkey ZIP ve caf11b2d799325453e7eb9faa7217f771a268bfb raw. Kaynak 34–61 tam URL ve 16 SHA256 sabitinin sözleşmesidir. HTTPS GET yönlendirme, 60 sn, User-Agent SuperDPI-Turkey. Arşiv önce doğrulanır, tek sarmalayıcı açılır. 7 ve 8 dosya ayrı geçici dizinde doğrulanır, kopyalanır. Mevcut eksik/değişmiş dosyada onarım. Başlatmadan önce ilgili mimari veya tüm Zapret, bilinmeyen yol ret.
- ENG-02 engine_manager.py:159–206,258–426. Başta eski PAC temizliği, atexit stop. Kilitsiz canlılık tüm süreçler ve gerekiyorsa proxy. RLock altında önce dur, yetki denetle, yerel proxy, motor eksikse indir, doğrula. sc stop GoodbyeDPI/zapret/winws1/winws2, taskkill /F /IM goodbyedpi.exe/winws.exe/winws2.exe, istenirse sc stop WinDivert/WinDivert14/windivert. 250 ms bekle, gizli süreç, stdout null, stderr 50 satırlık kuyruk, 750 ms erken çıkış denetimi, hata 180 karakter, hibrit geri alma. terminate, 2 sn, kill.
- ENG-03 engine_manager.py:26–28,131–157,428–552. AutoStart sorgu/silme schtasks /Query veya /Delete /TN SuperDPI_Hybrid_AutoStart /F. HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run değeri SuperDPI-Turkey, tırnaklı exe --minimized --autostart-connect. Kaynakta pythonw -m superdpi veya Baslat.bat. Yönetici + ProgramFiles/ProgramFiles(x86)/ProgramW6432 altı için /Create /SC ONLOGON /RL HIGHEST, aksi Run. Eski görev silinemezse uyar. ShellExecuteW runas >32.
- PRF-01 profiles.py:12–91,94–251,254–363. Öncelikler 1–8. 1 akıllı, 2 akıllı + STUN/Discord, 3 oto liste eşikler 2, 4 evrensel multidisorder, 5 ters Goodbye + UDP, 6 multisplit, 7 ters Goodbye, 8 sabit mikro. 2–7 yönetici, 3/4/6 temiz DNS. Bilinmeyen kimlik 1. Komut dizileri ve çalışma dizinleri aşağıdaki ekte. Varsayılan güvenli liste eksikse 5 ad yazılır.
- SCN-01 scanner.py:28–176. TLS >=1.2 doğrulama, gerçek SNI, HEAD /, Mozilla/5.0 SuperDPIProbe/1.0, yönlendirme yok. HTTP kodu ne olursa olsun erişim. Doğrudan ilk 256 bayt, süre 3,2. Proxy 6,5 bağlantı en fazla 5,5. En fazla 6 eşzamanlı, girdi sırası, gerekirse ilk DoH IP.
- SCN-02 scanner.py:178–338. Durdur, ilk hedef DNS analizi, izin ve seçimle kalkan, öncelik sırası. Yetkisiz/başlatılamayan/kontrol başarısız atlanır (9999 ms). PAC kapalı, 450 ms bekle, iki kontrol ve hedefler. Ortalama yalnız başarılar, 1 ondalık. İki tam ve son <450 ms erken bitiş. İptalde durdur, geçerli en yüksek başarı sonra süre ve öncelik, kazanan PAC açık başlar.
- AUX-01 isp_detector.py:14–111. HTTPS ipinfo.io/json 3 sn trust_env false. org AS ve isim, sıralı 34984/9121/12735/29455/15924/16135/47331/20978 veya anahtar kelime, bilinmeyen 34 karakter ve üç nokta. Hatada çevrimdışı.
- AUX-02 game_guard.py:15–125. 11 süreç adı, Toolhelp32Snapshot(2,0), geçersiz handle reddi, Process32FirstW/NextW ve CloseHandle. 5 sn, kapatılınca ya da oyun bitince tetik sıfırlanır. Yalnız yeni oyunda çağrı.
- AUX-03 modem_exporter.py:20–213. Başlangıç 11 engelli, 17 güvenli, dosyalar ve öğrenilmiş kökler. DIRECT engelden, diğerleri güvenliden çıkarılır. Sıralı tekil listeler, alıntılı EOF, /opt/zapret/ipset, Keenetic opkg ve nfqws ayar/yedek/S90zapret, OpenWrt opkg, uci commit ve iki servis.

## Arayüz

- UI-01 gui.py:38–228. Koyu 980×720 en az 880×640, açılış tepsi/oyun, sıra 80 ms, sağlık 2 sn, otomatik bağlan 400 ms, öğrenme 650 ms birleştirme. İSS tercihi ve başlangıç/güvensiz görev/DNS kurtarma arka planda. Oyun varken yönetici profilinden sürücüsüz ilk profile geç.
- UI-02 gui.py:234–620. Başlık, İSS, yetki, durum, mod, özet, ilerleme, başlat/durdur, tara/iptal, hızlı test. Öğrenilen Siteler sayaçlar, yenile/sıfırla, alan + strateji ekle. Önce engelliler sonra ad sırası. Normal/Hızlı/2B-Mikro/Sil ve modem önizleme güncelleme. Rust profil başlığında, listede ve tepsi açıklamasında beyin ve kalkan emojilerini göstermez. Durum noktasını doğrudan çizer. Öz sınama beş sekmenin ve sekiz profil adının gliflerini denetler.
- UI-03 gui.py:624–831. Motor & Stratejiler renkli rozet, ad, açıklama, puan ve Seç. DNS & Test iki sütun, kontrol/uygula/geri dön, oto DoH, özel hedef ekle/sil ve sonuçlar.
- UI-04 gui.py:835–1021. Keenetic / Modem Aktar iki seçim, salt okunur Consolas, pano geri bildirim 2 sn, openwrt_superdpi.sh veya keenetic_superdpi.sh UTF-8 LF kaydet. Sistem & Oyun Koruması başlangıç/tepsi/oyun/İSS, servis temizle ve onar.
- UI-05 gui.py:1025–1187. 300 satırda 250'ye buda, seçim kaydet, çalışıyorsa yeniden başlat. Taramada seçim ve aç/kapa kilitli. Aktif başlatmada gerekirse DNS kontrolü. Tarama ilerleme en az %5, kart puanları ve kazanan süre/özet kaydı.
- UI-06 gui.py:1189–1391. Hızlı test etkin proxy üzerinden veya doğrudan, sonuçta DNS sekmesi. Özel alanları sakla. Sistem işlemleri arkada. X tercihe göre gizle veya tamamen çık. İptal, izleyici durdur, motor kapat, yönetici DNS geri al, DoH ve tepsi kapat. Rust’ta geri yükleme hatasında normal kullanımda dinleyici açık kalır. Çıkış veya yöneticiye devir sırasında dinleyici kapatılır, varsa uyarı dört saniye gösterilir ve pencere kendiliğinden kapanır.
- UI-07 tray_icon.py:12–121. 64×64 şimşekli kalkan, bekleme gri/aktif yeşil/tarama camgöbeği. Durum değişiminde en çok 120 karakter başlık. Aç, Başlat / Durdur, Otomatik Superonline Taraması, Tamamen Çıkış Yap.

## Sabit veri ve komut eki

Aşağıdaki veriler kaynağın sabitleri ve kullanıcı verisi içermeyen profil çıktılarıdır. Kök dizin yer tutucudur.

### DOM-04 native_fragmenter.py:93–104

```json
[
  "ac.jp",
  "ac.uk",
  "appspot.com",
  "av.tr",
  "bbs.tr",
  "bel.tr",
  "biz.tr",
  "blogspot.com",
  "co.il",
  "co.in",
  "co.jp",
  "co.kr",
  "co.nz",
  "co.uk",
  "co.za",
  "com.ar",
  "com.au",
  "com.br",
  "com.cn",
  "com.hk",
  "com.mx",
  "com.sg",
  "com.tr",
  "com.tw",
  "com.ua",
  "dr.tr",
  "edu.au",
  "edu.tr",
  "firebaseapp.com",
  "gen.tr",
  "github.io",
  "go.jp",
  "gov.au",
  "gov.br",
  "gov.tr",
  "gov.uk",
  "herokuapp.com",
  "info.tr",
  "k12.tr",
  "kep.tr",
  "ltd.uk",
  "me.uk",
  "mil.tr",
  "name.tr",
  "ne.jp",
  "net.au",
  "net.br",
  "net.tr",
  "net.uk",
  "netlify.app",
  "or.jp",
  "org.au",
  "org.br",
  "org.tr",
  "org.uk",
  "pages.dev",
  "plc.uk",
  "pol.tr",
  "tel.tr",
  "tsk.tr",
  "vercel.app",
  "web.app",
  "web.tr"
]
```

### PAC-04 native_fragmenter.py:512–518

```json
[
  "gov.tr",
  "edu.tr",
  "com.tr",
  "net.tr",
  "org.tr",
  "bel.tr",
  "instagram.com",
  "cdninstagram.com",
  "fbcdn.net",
  "facebook.com",
  "whatsapp.com",
  "youtube.com",
  "googlevideo.com",
  "ytimg.com",
  "google.com",
  "gstatic.com",
  "googleapis.com",
  "speedtest.net",
  "ooklaserver.net",
  "hizinitestet.com",
  "fast.com",
  "nflxvideo.net",
  "netflix.com",
  "steampowered.com",
  "steamserver.net",
  "twitch.tv",
  "ttvnw.net",
  "chatgpt.com",
  "openai.com"
]
```

### AUX-04 game_guard.py:15–27

```json
{
  "valorant-win64-shipping.exe": "Valorant (Riot Vanguard)",
  "valorant.exe": "Valorant",
  "faceitclient.exe": "FACEIT Anti-Cheat",
  "faceit.exe": "FACEIT",
  "easyanticheat_eos.exe": "EasyAntiCheat (EOS)",
  "easyanticheat.exe": "EasyAntiCheat",
  "beservice.exe": "BattlEye Anti-Cheat",
  "cs2.exe": "Counter-Strike 2",
  "r5apex.exe": "Apex Legends",
  "rainbowsix.exe": "Rainbow Six Siege",
  "fortniteclient-win64-shipping.exe": "Fortnite"
}
```

### AUX-05 isp_detector.py:21–63

```json
[
  [
    [
      "34984",
      "superonline",
      "turkcell"
    ],
    "Turkcell Superonline",
    "Yüksek (Durum Bilgili DPI + Port 1253/DoH Filtresi)"
  ],
  [
    [
      "9121",
      "turk telekom",
      "ttnet",
      "turktelekom"
    ],
    "Türk Telekom",
    "Orta-Yüksek (SNI + Port 53 DNS Filtresi)"
  ],
  [
    [
      "12735",
      "turknet",
      "turk net"
    ],
    "TurkNet",
    "Düşük (Çoğunlukla DNS Seviyesi Kısıtlama)"
  ],
  [
    [
      "29455",
      "turksat",
      "kablonet",
      "uydunet"
    ],
    "Türksat Kablonet",
    "Yüksek (SNI + Şeffaf DNS Yakalama)"
  ],
  [
    [
      "15924",
      "vodafone"
    ],
    "Vodafone Net",
    "Yüksek (Derin Paket İnceleme)"
  ],
  [
    [
      "16135",
      "millenicom",
      "doping"
    ],
    "Millenicom",
    "Orta (Altyapıya Bağlı DPI)"
  ],
  [
    [
      "47331",
      "comnet"
    ],
    "Comnet",
    "Düşük-Orta"
  ],
  [
    [
      "20978",
      "netspeed"
    ],
    "Netspeed",
    "Orta (Türk Telekom VAE Altyapısı)"
  ]
]
```

### ENG-04 engine_manager.py:34–61

```json
{
  "GOODBYEDPI_TAG": "release-0.2.3rc3-turkey",
  "GOODBYEDPI_ZIP_URL": "https://github.com/cagritaskn/GoodbyeDPI-Turkey/releases/download/release-0.2.3rc3-turkey/goodbyedpi-0.2.3rc3-turkey.zip",
  "GOODBYEDPI_ZIP_SHA256": "b1f93b2e9434d93c5321275c4a3d0a87f3b822c552eceabdbeb1610c879e1863",
  "GOODBYEDPI_FILES": {
    "x86_64/goodbyedpi.exe": "8d412b094bb9c137ff25ba9a794d1122ecc84bb776debff6c249723a13cc31cd",
    "x86_64/WinDivert.dll": "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
    "x86_64/WinDivert64.sys": "e69b5ba3f0cd6cfb2983e442636e7f0b342b61b15264b0328317d4559c82cf50",
    "x86/goodbyedpi.exe": "66e202c9fce9e769e2bc791b7fd6f56f21eab59f607f4ed0724e0c68c430dd1f",
    "x86/WinDivert.dll": "625ffdd95bfabff32d0e8a95beabcd303c01c8bba73b90402d4e84d6e15dd8e5",
    "x86/WinDivert32.sys": "29ca5ceb59c9c6993a349e82b1fd46078e6f8a302764153ab84fa22e382fcdca",
    "x86/WinDivert64.sys": "e69b5ba3f0cd6cfb2983e442636e7f0b342b61b15264b0328317d4559c82cf50"
  },
  "ZAPRET_COMMIT": "caf11b2d799325453e7eb9faa7217f771a268bfb",
  "ZAPRET_RAW_BASE": "https://raw.githubusercontent.com/bol-van/zapret-win-bundle/caf11b2d799325453e7eb9faa7217f771a268bfb/zapret-winws/",
  "ZAPRET_FILES": {
    "winws.exe": "2da71e80878dc270ac83f5893ecbb841f9752a57f1da8ff9325636b4346bc632",
    "cygwin1.dll": "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    "WinDivert.dll": "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
    "WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    "windivert.filter/windivert_part.discord_media.txt": "2f2deaf49ed68eb684258497134181753188f2b475161deb244488a53872b7c5",
    "windivert.filter/windivert_part.stun.txt": "2a14f470b00cd9704003e0cade500086398f9222c858d9ae944bdeb89f520595",
    "windivert.filter/windivert_part.quic_initial_ietf.txt": "f243ddc22758b9e04838211a3815e43fb3abe615e6be29e6a812ae4c72b392e0",
    "files/quic_initial_www_google_com.bin": "f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a"
  }
}
```

### PRF-02 profiles.py:67–355

```json
[
  {
    "id": "smart_autopilot_proxy",
    "name": "🧠 Akıllı Oto-Pilot (Sadece Engelli Siteleri Otomatik Bulur & Yöntem Seçer)",
    "badge": "OTO-PİLOT",
    "description": "HAYAL ETTİĞİN MOD! Instagram, YouTube, Google ve tüm normal sitelere HİÇ DOKUNMAZ (%100 ham hız). Açılmayan bir siteye girdiğinde engeli anında algılar, hangi yöntemle (Hızlı Bölme vs 2-Bayt Mikro) açıldığını kendi bulup hafızaya alır! Yönetici izni ve sürücü bile gerektirmez.",
    "requires_admin": false,
    "needs_clean_dns": false,
    "uses_native_proxy": true,
    "smart_autopilot": true,
    "priority": 1,
    "commands": []
  },
  {
    "id": "smart_autopilot_plus_voice",
    "name": "🧠 Akıllı Oto-Pilot Pro + Discord Ses UDP (Web Oto-Pilot + Çekirdek Ses)",
    "badge": "OTO-PİLOT",
    "description": "Web trafiğinde Akıllı Oto-Pilot (Instagram/normal sitelere sıfır müdahale, engelli sitede otomatik yöntem seçimi) çalışırken, arka planda Zapret YALNIZCA Discord ses paketlerini (UDP) açar!",
    "requires_admin": true,
    "needs_clean_dns": false,
    "uses_native_proxy": true,
    "smart_autopilot": true,
    "priority": 2,
    "commands": [
      {
        "executable": "engines/zapret/winws.exe",
        "args": [
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.discord_media.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.stun.txt",
          "--filter-l7=stun,discord",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=2"
        ],
        "cwd": "engines/zapret"
      }
    ]
  },
  {
    "id": "kernel_smart_autohostlist",
    "name": "🛡️ Çekirdek Akıllı Oto-Liste (Zapret Auto-Hostlist — Instagram Korumalı)",
    "badge": "HİBRİT",
    "description": "Çekirdek seviyesinde çalışır ama Instagram, YouTube, Bankalar ve normal siteleri dışarıda tutar; sadece engelli listedeki veya bağlantı hatası veren yeni sitelere otomatik müdahale eder.",
    "requires_admin": true,
    "needs_clean_dns": true,
    "uses_native_proxy": false,
    "smart_autopilot": false,
    "priority": 3,
    "commands": [
      {
        "executable": "engines/zapret/winws.exe",
        "args": [
          "--wf-tcp=80,443",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.discord_media.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.stun.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.quic_initial_ietf.txt",
          "--filter-tcp=80",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--hostlist-auto=config/auto_blocked_hosts.txt",
          "--hostlist-auto-fail-threshold=2",
          "--hostlist-auto-retrans-threshold=2",
          "--hostcase",
          "--methodeol",
          "--dpi-desync=multidisorder",
          "--dpi-desync-split-pos=1,host+1,midsld",
          "--new",
          "--filter-tcp=443",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--hostlist-auto=config/auto_blocked_hosts.txt",
          "--hostlist-auto-fail-threshold=2",
          "--hostlist-auto-retrans-threshold=2",
          "--dpi-desync=multidisorder",
          "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
          "--new",
          "--filter-l7=quic",
          "--hostlist=config/auto_blocked_hosts.txt",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=6",
          "--dpi-desync-fake-quic=engines/zapret/files/quic_initial_www_google_com.bin",
          "--new",
          "--filter-l7=stun,discord",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=2"
        ],
        "cwd": "engines/zapret"
      }
    ]
  },
  {
    "id": "hybrid_universal_multidisorder",
    "name": "Hibrit Evrensel Sıfır-Hata (Zapret 6-Parça Multidisorder — Sosyal Medya Hariç)",
    "badge": "HİBRİT",
    "description": "Instagram/YouTube hariç tüm trafiğe sahte paketsiz 6-parça ters SNI bölme ve Discord Ses/QUIC uygular.",
    "requires_admin": true,
    "needs_clean_dns": true,
    "uses_native_proxy": false,
    "smart_autopilot": false,
    "priority": 4,
    "commands": [
      {
        "executable": "engines/zapret/winws.exe",
        "args": [
          "--wf-tcp=80,443",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.discord_media.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.stun.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.quic_initial_ietf.txt",
          "--filter-tcp=80",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--hostcase",
          "--methodeol",
          "--dpi-desync=multidisorder",
          "--dpi-desync-split-pos=1,host+1,midsld",
          "--new",
          "--filter-tcp=443",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--dpi-desync=multidisorder",
          "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
          "--new",
          "--filter-l7=quic",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=6",
          "--dpi-desync-fake-quic=engines/zapret/files/quic_initial_www_google_com.bin",
          "--new",
          "--filter-l7=stun,discord",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=2"
        ],
        "cwd": "engines/zapret"
      }
    ]
  },
  {
    "id": "hybrid_dual_nativefrag",
    "name": "Hibrit Çift Motor Evrensel (GoodbyeDPI Saf Ters-SNI + Zapret Ses/QUIC)",
    "badge": "HİBRİT",
    "description": "GoodbyeDPI saf ters-SNI parçalama (--native-frag --reverse-frag) + Port 443 DNSRedir ile Zapret UDP ses/QUIC motorunu aynı anda çalıştırır.",
    "requires_admin": true,
    "needs_clean_dns": false,
    "uses_native_proxy": false,
    "smart_autopilot": false,
    "priority": 5,
    "commands": [
      {
        "executable": "engines/goodbyedpi/x86_64/goodbyedpi.exe",
        "args": [
          "-f",
          "2",
          "-e",
          "2",
          "--native-frag",
          "--reverse-frag",
          "--frag-by-sni",
          "--max-payload",
          "1200",
          "--dns-addr",
          "208.67.222.222",
          "--dns-port",
          "443",
          "--dnsv6-addr",
          "2620:119:35::35",
          "--dnsv6-port",
          "443"
        ],
        "cwd": "engines/goodbyedpi/x86_64"
      },
      {
        "executable": "engines/zapret/winws.exe",
        "args": [
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.discord_media.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.stun.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.quic_initial_ietf.txt",
          "--filter-l7=quic",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=6",
          "--dpi-desync-fake-quic=engines/zapret/files/quic_initial_www_google_com.bin",
          "--new",
          "--filter-l7=stun,discord",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=2"
        ],
        "cwd": "engines/zapret"
      }
    ]
  },
  {
    "id": "zapret_universal_multisplit",
    "name": "Zapret Evrensel Mikro-Bölme (6-Parça Multisplit — Sosyal Medya Hariç)",
    "badge": "ZAPRET",
    "description": "Instagram/YouTube gibi siteleri hariç tutarak 6 noktadan düz TCP parçalama uygular.",
    "requires_admin": true,
    "needs_clean_dns": true,
    "uses_native_proxy": false,
    "smart_autopilot": false,
    "priority": 6,
    "commands": [
      {
        "executable": "engines/zapret/winws.exe",
        "args": [
          "--wf-tcp=80,443",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.discord_media.txt",
          "--wf-raw-part=@engines/zapret/windivert.filter/windivert_part.stun.txt",
          "--filter-tcp=80",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--hostcase",
          "--dpi-desync=multisplit",
          "--dpi-desync-split-pos=1,host+1,midsld",
          "--new",
          "--filter-tcp=443",
          "--hostlist-exclude=config/safe_direct_hosts.txt",
          "--dpi-desync=multisplit",
          "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
          "--dpi-desync-split-seqovl=1",
          "--new",
          "--filter-l7=stun,discord",
          "--dpi-desync=fake",
          "--dpi-desync-repeats=2"
        ],
        "cwd": "engines/zapret"
      }
    ]
  },
  {
    "id": "gdpi_so_nativefrag",
    "name": "GoodbyeDPI Saf Ters-SNI (Sahte Paketsiz + Port 443 DNS)",
    "badge": "GOODBYEDPI",
    "description": "Sadece web siteleri için sıfır sahte paketli saf TCP ters parçalama + OpenDNS Port 443.",
    "requires_admin": true,
    "needs_clean_dns": false,
    "uses_native_proxy": false,
    "smart_autopilot": false,
    "priority": 7,
    "commands": [
      {
        "executable": "engines/goodbyedpi/x86_64/goodbyedpi.exe",
        "args": [
          "-f",
          "2",
          "-e",
          "2",
          "--native-frag",
          "--reverse-frag",
          "--frag-by-sni",
          "--max-payload",
          "1200",
          "--dns-addr",
          "208.67.222.222",
          "--dns-port",
          "443",
          "--dnsv6-addr",
          "2620:119:35::35",
          "--dnsv6-port",
          "443"
        ],
        "cwd": "engines/goodbyedpi/x86_64"
      }
    ]
  },
  {
    "id": "native_anticheat_proxy",
    "name": "Sürücüsüz Tüm-Trafik Modu (Her Siteyi 2-Bayt Parçalar)",
    "badge": "SÜRÜCÜSÜZ",
    "description": "Oto-pilot olmadan tüm siteleri doğrudan 2-bayt mikro parçalama ile açar.",
    "requires_admin": false,
    "needs_clean_dns": false,
    "uses_native_proxy": true,
    "smart_autopilot": false,
    "priority": 8,
    "commands": []
  }
]
```
