# Python testleri ile Rust sınamalarının eşlemesi

Python testleri 2.0.0 ile depodan kaldırıldı, `39eb67d` kaydında durur. Kaynak 39eb67d, `tests/`. Parametreler ayrı sayılır. 96 satırın bazıları aynı Rust testinde birden çok örnekle sınanır. “Kısmi” işaretli satırlar, kapsamı veya uygulanma biçimi değişen kontrolleri gösterir. “Canlı” satırları ağ gerektirir. Gerçek sistem ayarı ve motor çalıştırma kapsam dışındadır.

```powershell
cd rust
cargo test --workspace
cargo test --workspace --features live-tests --no-fail-fast live_
```

Testler `core/tests/contract.rs`, `core/src/tls.rs`, `net/src/{tests,resolver_tests,strategy}.rs`, `net/tests/{proxy,live}.rs`, `win/src/{dns,engine,native}.rs`, `win/tests/{system,live}.rs` ve `app/src/{tests,worker,ui}.rs` içindedir.

| # | Python dosyası ve satırı | Python testi | Rust testi | Durum ve kapsam |
|---|---|---|---|---|
|1|`test_audit_gemini.py:51`|`test_pac_endpoint_does_not_bypass_proxy_for_learned_direct`|`local_pac`|Geçti|
|2|`test_audit_gemini.py:74`|`test_unblocked_subdomain_does_not_downgrade_blocked_base_domain`|`delete_exception`|Geçti|
|3|`test_audit_gemini.py:92`|`test_dead_subdomain_cooldown_does_not_block_main_domain`|`discovery_isolation`|Geçti|
|4|`test_audit_gemini.py:124`|`test_failing_subdomain_leader_does_not_abort_sibling_follower`|`discovery_isolation`|Geçti|
|5|`test_audit_gemini.py:165`|`test_doh_tries_secondary_ip_when_first_ip_is_dead`|`secondary_ip`|Geçti|
|6|`test_audit_gemini.py:215`|`test_dead_ip_chain_skips_redundant_split_fast_connect_timeout`|`dead_chain`|Geçti|
|7|`test_audit_gemini.py:247`|`test_known_direct_failure_skips_second_direct_wait`|`dead_chain`|Geçti|
|8|`test_audit_gemini.py:285`|`test_failed_https_logs_distinct_reasons_and_respects_privacy`|`privacy`|Geçti|
|9|`test_audit_gemini.py:414`|`test_provisional_strategy_not_persisted_to_disk_if_stopped_early`|`provisional_keeps_previous`, `on_disk_compatibility`|Geçti|
|10|`test_audit_gemini.py:431`|`test_fake_cert_tls_block_page_is_not_learned_as_direct`|`fake_cert`, `fake_cert_not_learned`, `malformed_leaf_is_neutral`, `nameless_leaf_is_neutral`, `self_issued_leaf_still_detected`|Geçti — Yerel sokette yanlış adlı sertifika DIRECT olarak kaydedilmedi.|
|11|`test_audit_gemini.py:499`|`test_session_end_watcher_isolated_from_foreign_window_and_tracks_port`|`shutdown`, `session_messages`|Kısmi — Kimlik, port ve kendi penceremize sentetik mesaj. Başka pencere yaratılmadı.|
|12|`test_audit_gemini.py:563`|`test_disable_if_ours_preserves_other_ports_runonce`|`shutdown`|Geçti|
|13|`test_audit_gemini.py:613`|`test_ensure_enabled_does_not_clobber_manual_proxy_enable`|`watcher_stop`, `foreign_proxy`|Geçti|
|14|`test_audit_gemini.py:653`|`test_stop_never_leaves_pac_reenabled_by_inflight_watchdog`|`watcher_stop`, `watchdog_race`|Geçti — Bekçi kilidi almışken başka iş parçacığı durdurmayı bekler.|
|15|`test_audit_gemini.py:738`|`test_run_ps_decodes_turkish_adapter_names_under_create_no_window`|`turkish_utf8`|Geçti|
|16|`test_audit_gemini.py:798`|`test_apply_doh_failure_restores_adapters_then_cleans_up`|`rollback`|Geçti|
|17|`test_audit_gemini.py:810`|`test_apply_doh_failure_keeps_backup_when_restore_also_fails`|`rollback_double`, `restore_requires_all_results`|Geçti|
|18|`test_audit_gemini.py:821`|`test_restore_dns_keeps_backup_and_forwarder_when_not_admin_or_ps_fails`|`rollback_double`, `failed_backup_closes_forwarder`, `quit_after_restore_error`|Kısmi — Geri yükleme hatası sahte. Gerçek yerel UDP portu yedekleme hatasıyla kapatıldı.|
|19|`test_audit_gemini.py:852`|`test_port443_fallback_preserves_nodata_and_nxdomain`|`nodata`|Geçti|
|20|`test_audit_gemini.py:877`|`test_cli_entry_point_resolves_without_import_error`|`self_test_precedence`, `five_tabs_with_glyphs`, `embedded_glyphs`|Geçti — Rust argüman çözümü ve derlenmiş exe ile ölçüldü.|
|21|`test_audit_gemini.py:894`|`test_game_guard_handles_invalid_and_64bit_snapshot_handles`|`handles`|Kısmi — 64 bit tanıtıcı ve ad tablosu. Gerçek oyun açılmadı.|
|22|`test_audit_gemini.py:953`|`test_hybrid_profile_stops_native_proxy_when_kernel_engine_fails`|`hybrid_failure`, `hybrid_closes_listener`|Geçti — Sahte motor hatası ve gerçek geçici dinleyici.|
|23|`test_audit_gemini.py:980`|`test_cancelled_scan_does_not_activate_profile`|`cancelled`|Geçti|
|24|`test_audit_gemini.py:1017`|`test_settings_load_and_save_survive_readonly_dir_and_null_fields`|`mixed_settings`, `save_error`|Geçti — Yazılamayan yol için klasör yerine dosya kullanılır.|
|25|`test_audit_gemini.py:1052`|`test_known_micro_retries_after_transient_connect_timeout`|`retry_known`|Geçti|
|26|`test_regressions_v1.py:190`|`test_listens_only_on_loopback`|`local_pac`|Geçti|
|27|`test_regressions_v1.py:206`|`test_http_request_to_proxy_itself_does_not_loop`|`no_loop`|Geçti|
|28|`test_regressions_v1.py:216`|`test_connect_to_proxy_itself_does_not_loop[localhost]`|`no_loop`|Geçti|
|29|`test_regressions_v1.py:216`|`test_connect_to_proxy_itself_does_not_loop[127.0.0.1]`|`no_loop`|Geçti|
|30|`test_regressions_v1.py:216`|`test_connect_to_proxy_itself_does_not_loop[127.0.0.2]`|`no_loop`|Geçti|
|31|`test_regressions_v1.py:225`|`test_loopback_host_classifier`|`loopback`|Geçti|
|32|`test_regressions_v1.py:232`|`test_tunnels_to_other_local_ports_still_work`|`half_close`|Geçti|
|33|`test_regressions_v1.py:251`|`test_rewrite_forces_connection_close_and_strips_hop_by_hop`|`strip_proxy_auth`, `http_opaque_values`, `http_repeated_length`|Geçti|
|34|`test_regressions_v1.py:264`|`test_rewrite_obfuscates_host_only_when_asked`|`strict_http`, `strip_proxy_auth`|Geçti|
|35|`test_regressions_v1.py:270`|`test_rewrite_keeps_websocket_upgrade_intact`|`upgrade`|Geçti|
|36|`test_regressions_v1.py:277`|`test_second_http_request_never_reaches_first_host[rfc-uyumlu-sunucu]`|`http_one`|Geçti|
|37|`test_regressions_v1.py:277`|`test_second_http_request_never_reaches_first_host[close-yok-sayan-sunucu]`|`http_one`|Geçti|
|38|`test_regressions_v1.py:333`|`test_engine_is_running_does_not_block_during_start`|`nonblocking_status`, `five_tabs_with_glyphs`|Kısmi — Arayüz try_recv ile çalışıyor. Gerçek motorun açılışı ölçülmedi.|
|39|`test_regressions_v1.py:358`|`test_installed_engines_match_pinned_manifest`|`live_manifest`|Canlı — Geçici kurulum, doğrulama, çalıştırma yok.|
|40|`test_regressions_v1.py:365`|`test_download_sources_are_pinned`|`integrity`|Geçti|
|41|`test_regressions_v1.py:374`|`test_tampered_zapret_download_installs_nothing`|`reject_tampered`|Geçti|
|42|`test_regressions_v1.py:382`|`test_tampered_goodbyedpi_zip_installs_nothing`|`reject_tampered`|Geçti — Geçersiz arşiv ve temiz hedef. Başarılı indirme ayrıca canlı testte.|
|43|`test_regressions_v1.py:393`|`test_valid_zapret_download_installs_and_verifies`|`live_manifest`|Canlı|
|44|`test_regressions_v1.py:403`|`test_tampered_installed_engine_is_refused_before_launch`|`live_manifest`, `staged`|Kısmi — Bozuk dosya ortak doğrulayıcıda reddedildi. Başlatma komutu çalıştırılmadı.|
|45|`test_regressions_v1.py:427`|`test_restore_script_restores_static_dns_and_resets_dhcp`|`static_dns`, `restore_each_adapter`|Geçti — Üretilen betik sahte PowerShell işlevleriyle çalıştı.|
|46|`test_regressions_v1.py:439`|`test_restore_script_treats_our_own_settings_as_dhcp_and_catches_leftovers`|`static_dns`, `recovery`|Kısmi — Sahipsiz ağ kartlarına dokunulmaz. Yedek ve birebir yerel DNS çifti esas alınır.|
|47|`test_regressions_v1.py:451`|`test_restore_script_is_injection_safe`|`dns_injection`|Geçti|
|48|`test_regressions_v1.py:461`|`test_recovery_task_command_fits_schtasks_limit_and_only_touches_our_dns`|`dns_injection`, `recovery`|Kısmi — Komut uzunluğu ve eşleşme. ONSTART görevi kaydedilmedi.|
|49|`test_regressions_v1.py:503`|`test_apply_writes_backup_and_recovery_task_then_restore_cleans_up`|`preserve_backup`|Geçti|
|50|`test_regressions_v1.py:521`|`test_apply_does_not_overwrite_pre_superdpi_backup`|`backup_kept`|Geçti — Mevcut yedek varsa yeni kurulum durur.|
|51|`test_regressions_v1.py:528`|`test_recover_after_crash`|`recovery`, `restore_requires_all_results`|Kısmi — Yedekle geri alma planı sahte. Yeniden başlatma yapılmadı.|
|52|`test_regressions_v1.py:539`|`test_forwarder_serves_ipv4_and_ipv6`|`udp_dual`|Geçti — IPv6 soketi açılabiliyorsa iki aile birlikte.|
|53|`test_regressions_v1.py:565`|`test_personal_files_are_gitignored[config/auto_blocked_hosts.txt]`|`git_privacy`|Geçti|
|54|`test_regressions_v1.py:565`|`test_personal_files_are_gitignored[config/learned_domains.json]`|`git_privacy`|Geçti|
|55|`test_regressions_v1.py:565`|`test_personal_files_are_gitignored[config/settings.json]`|`git_privacy`|Geçti|
|56|`test_regressions_v1.py:565`|`test_personal_files_are_gitignored[config/dns_backup.json]`|`git_privacy`|Geçti|
|57|`test_regressions_v1.py:569`|`test_personal_files_are_not_tracked`|`git_privacy`|Geçti|
|58|`test_regressions_v1.py:576`|`test_auto_blocked_file_seeded_from_default`|`seeded`|Geçti|
|59|`test_regressions_v1.py:587`|`test_pyproject_has_no_email`|`git_privacy`|Geçti — Kişisel adres denetimi Cargo paketine taşındı.|
|60|`test_regressions_v1.py:591`|`test_isp_detection_uses_https_only`|`isp_https`|Geçti|
|61|`test_regressions_v1.py:618`|`test_autostart_method_selection`|`startup`|Geçti|
|62|`test_regressions_v1.py:630`|`test_elevated_autostart_from_user_folder_never_creates_highest_task`|`startup`|Geçti|
|63|`test_regressions_v1.py:650`|`test_sni_parser_fuzz_never_raises`|`wire_fuzz`|Geçti|
|64|`test_regressions_v1.py:662`|`test_pac_learned_domain_escaped_and_valid_js`|`pac_in_js`, `pac_rules`|Geçti — Bu makinede Node ile çalıştı. Değerlendirici yoksa statik kontrol yapılır.|
|65|`test_regressions_v1.py:671`|`test_pac_learned_direct_applies_to_subdomains`|`pac_in_js`|Geçti|
|66|`test_regressions_v1.py:676`|`test_pac_wildcards_do_not_overmatch`|`pac_in_js`|Geçti|
|67|`test_regressions_v1.py:681`|`test_base_domain_keeps_ip_addresses`|`names`|Geçti|
|68|`test_regressions_v1.py:685`|`test_learned_store_concurrent_saves_lose_nothing`|`concurrent_store`|Geçti|
|69|`test_regressions_v1.py:694`|`test_parallel_discovery_not_serialized_by_domain_lock`|`discovery_isolation`|Geçti — Aynı alan ve kardeşleri karşılaştırılır.|
|70|`test_regressions_v1.py:724`|`test_half_close_preserves_response`|`half_close`|Geçti|
|71|`test_regressions_v1.py:755`|`test_stop_closes_live_tunnels`|`closes_tunnels`|Geçti|
|72|`test_regressions_v1.py:788`|`test_default_executor_starvation_delays_known_direct_sites`|`separate_work`, `short_failure_cache`|Geçti — 16 DoH izni doluyken sistem çözümleyicisi yanıt veriyor.|
|73|`test_regressions_v1.py:817`|`test_forwarder_thread_count_is_bounded`|`bounded_cache`, `udp_dual`|Kısmi — İş sayacı, sınırlı kuyruk ve UDP yükü. Windows iş parçacığı sayılmadı.|
|74|`test_regressions_v1.py:834`|`test_forwarder_dedups_identical_inflight_queries`|`udp_dual`|Geçti|
|75|`test_regressions_v1.py:847`|`test_forwarder_cache_is_bounded`|`bounded_cache`|Geçti|
|76|`test_regressions_v1.py:862`|`test_forwarder_answers_servfail_on_upstream_failure`|`udp_failure`|Geçti|
|77|`test_regressions_v1.py:877`|`test_doh_fragmented_tls_has_total_deadline`|`total_deadline`, `stalled_resolution_budget`|Geçti|
|78|`test_regressions_v1.py:912`|`test_slow_but_open_site_is_learned_as_direct`|`slow_only`|Geçti|
|79|`test_regressions_v1.py:938`|`test_micro_wins_race_but_slow_direct_still_decides_learning`|`slow_direct`|Geçti|
|80|`test_regressions_v1.py:977`|`test_idle_tunnel_is_closed`|`idle`, `http_idle_both_ways`|Geçti|
|81|`test_regressions_v1.py:1004`|`test_base_domain_suffixes_and_ipv6`|`names`|Geçti|
|82|`test_regressions_v1.py:1014`|`test_pac_static_suffixes_cover_bare_and_subdomains`|`pac_in_js`|Geçti|
|83|`test_regressions_v1.py:1021`|`test_runonce_cleanup_removes_only_our_pac`|`runonce_exact`, `python_runonce_migration`|Geçti|
|84|`test_regressions_v1.py:1028`|`test_windows_shutdown_message_removes_pac`|`session_messages`, `shutdown`|Geçti — Test penceresi ve sahte PAC. Gerçek oturum açık kaldı.|
|85|`test_regressions_v1.py:1052`|`test_engine_stderr_is_drained_so_engine_never_blocks`|`stderr_does_not_block`|Geçti — stderr NUL hedefine gider. 2 milyon karakterlik üretici tamamlandı.|
|86|`test_regressions_v1.py:1066`|`test_forwarder_does_not_cache_servfail`|`udp_failure`, `only_proxy_caches_errors`|Geçti|
|87|`test_regressions_v1.py:1083`|`test_forwarder_reply_keeps_each_clients_txid`|`udp_dual`|Geçti|
|88|`test_regressions_v1.py:1105`|`test_live_forwarder_resolves_through_fragmented_doh`|`live_forwarder`|Canlı|
|89|`test_regressions_v1.py:1117`|`test_upstream_survives_two_lost_syns`|`two_syn`|Kısmi — Sanal saatte 3050 ms ve 4500 ms bütçesi. Canlı ölçümde uzun TCP kurulumu ayrıca raporlandı.|
|90|`test_superdpi.py:45`|`test_engines_and_profiles_valid`|`profile_contract`, `live_manifest`|Canlı|
|91|`test_superdpi.py:70`|`test_tls_sni_split_lands_inside_hostname`|`sni_split`|Geçti|
|92|`test_superdpi.py:84`|`test_isp_classifier_and_modem_exporter`|`isp_modem`|Geçti — İki betik metni denetlendi. Modeme gönderilmedi.|
|93|`test_superdpi.py:101`|`test_game_guard_and_tray_icons`|`tray_states`|Geçti — Simge pikselleri ve oyun adı. Gerçek tepsi tıklanmadı.|
|94|`test_superdpi.py:113`|`test_pac_endpoint_has_direct_fallback`|`local_pac`|Geçti|
|95|`test_superdpi.py:127`|`test_doh_and_isp_live`|`live_resolve`, `live_isp`|Canlı|
|96|`test_superdpi.py:139`|`test_smart_autopilot_live`|`live_routes`|Canlı — Bu ağdaki öğrenme sonuçlarına bağlı.|

## Yeni denetim bulguları

| # | Başlık | Önem | Durum | Python dosya:satır | Rust testi |
|---|---|---|---|---|---|
|A1|Tek sayılı mikro sınırında bir bayt iki kez gidiyor|Yüksek|kanıtlandı|native_fragmenter.py:1109–1117|`odd_micro`|
|A2|Proxy kimlik başlığı hedefe iletiliyor|Yüksek|kanıtlandı|native_fragmenter.py:62–88|`strip_proxy_auth`|
|A3|Uzak sitenin /proxy.pac isteği yerel karşılık alıyor|Orta|kanıtlandı|native_fragmenter.py:1611|`pac_origin`|
|A4|Köşeli parantezli IPv6 CONNECT ayrıştırılamıyor|Orta|kanıtlandı|native_fragmenter.py:1628–1630|`ipv6_authority`|
|A5|Özel test listesindeki null arayüzü düşürüyor|Orta|kanıtlandı|settings.py:41–51|`mixed_settings`|
|A6|Başka sunucunun PAC ve manuel proxy kaydı kapanışta bozuluyor|Yüksek|kanıtlandı|native_fragmenter.py:776–795|`foreign_proxy`|
|A7|Kurtarma görevi oluşturulamazken DNS kurulumu başarılı sayılıyor|Yüksek|kanıtlandı|doh_resolver.py:716–738|`task_required`|
|A8|Yedek yazılamayınca DNS dinleyicisi açık kalıyor|Yüksek|kanıtlandı|doh_resolver.py:690–700|`backup_required`|
|A9|Başlatılamayan tarama galibi etkin gösteriliyor|Orta|kanıtlandı|scanner.py:335–338|`activation_failure`|
|A10|DNS bayrakları farklı iki istek aynı yanıtı paylaşıyor|Orta|kanıtlandı|doh_resolver.py:410–420|`dns_flags`|
|A11|Alt alan istisnasını silmek ana kuralı da siliyor|Orta|kanıtlandı|native_fragmenter.py:478–483|`delete_exception`|
|A13|Geçici deneme eski kalıcı kuralı diskten siliyor|Yüksek|kanıtlandı|native_fragmenter.py:395–399|`provisional_keeps_previous`|

Ek kontrollerde `failed_backup_closes_forwarder` gerçek yerel UDP portunun bırakıldığını, `split_records` kısa ilk TLS okumalarının birleştirildiğini, `malformed_store_is_not_overwritten` bozuk JSON'un korunmasını ve `refresh_safe` diskteki değişikliklerin okunmasını sınar. `dry_description` sistem planını, `dry_actions` işlem sırasına giren eylemleri kontrol eder. `--self-test` tepsi veya kayıt defteri erişimi olmadan çizim ve TCP üzerinden PAC yanıtını birlikte denetler.

## Düzeltme turu 1

Bu kontroller yukarıdaki 96 Python örneğinin kapsamını genişletir. Tümü yerel çalışır.

| Madde | Testler | Doğrulanan davranış |
|---|---|---|
| F1 | `restore_each_adapter`, `restore_requires_all_results`, `quit_after_restore_error` | GUID, indeks, eksik kart, CIM istisnası ve sessiz statik ya da DHCP hatasında diğer kartlara devam. Eksik çıktıda temizlik yok. Çıkışta yedek, uyarı, kapanış ve port kontrolü. |
| F2 | `http_idle_both_ways` | Yerel HTTP üzerinden 720 sn boyunca iki yönde aktarım, son bayttan sonra 299 sn açık ve 301 sn sonunda kapalı. |
| F3 | `http_opaque_values`, `http_repeated_length`, `strict_http` | Tüm 0x80–0xFF değerleri, katlanmış yanıt, tekilleştirilen uzunluk, çelişki ve belirsiz çerçeve reddi. |
| F4 | `python_runonce_migration`, `foreign_proxy` | Python komutu aynı portta devralınır. Değişik komut, farklı port ve manuel ayar korunur. |
| F5 | `malformed_leaf_is_neutral`, `nameless_leaf_is_neutral`, `self_issued_leaf_still_detected`, `fake_cert` | Yetersiz veriyle engel kararı verilmez. SAN, CN ve kendinden imzalı yaprak kontrolleri sürer. |
| F6 | `stalled_resolution_budget`, `short_failure_cache`, `only_proxy_caches_errors` | Sahte üst sorgu beklerken 4,5 sn bağlantı sınırı, 2,8 sn çözümleme, 3 sn sonra yeni deneme. UDP hataları saklanmaz. |
| F7 | `five_tabs_with_glyphs`, `embedded_glyphs` | Beş sekmedeki çizim metinleri ve sekiz profil adı seçili yazı tipiyle denetlenir. Gömülü yedek de ayrı çalışır. |
