use super::*;
pub const DNS_TASK: &str = "SuperDPI_DNSRecovery";
// Reset both families only on the adapter carrying our exact IPv4 server pair.
pub const RECOVERY: &str = r"powershell -NoP -NonI -C Get-DnsClientServerAddress|?{($_.ServerAddresses -join ',') -eq '127.0.0.1,8.8.8.8'}|%{Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses -EA Stop};schtasks /Delete /TN SuperDPI_DNSRecovery /F";
pub fn recover(m: &mut impl Machine, backed_up: bool) -> Result<String> {
    if backed_up {
        return restore(m);
    }
    Ok(String::new())
}
pub fn restore(m: &mut impl Machine) -> Result<String> {
    m.perform(Action::Admin)?;
    let report = m.perform(Action::Restore)?;
    m.perform(Action::Recovery(false))?;
    m.perform(Action::DropBackup)?;
    Ok(report)
}
pub fn shield(m: &mut impl Machine, v6: bool) -> Result<()> {
    m.perform(Action::Admin)?;
    m.perform(Action::Backup)?;
    if let Err(e) = m.perform(Action::Recovery(true)) {
        m.perform(Action::DropBackup)?;
        return Err(e);
    }
    if let Err(e) = m.perform(Action::Apply(v6)) {
        let report = restore(m)?;
        if !report.is_empty() {
            bail!("{e} {report}");
        }
        return Err(e);
    }
    Ok(())
}
pub(crate) fn ps(script: &str) -> Result<String> {
    cmd(
        r"WindowsPowerShell\v1.0\powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='Stop'; {script}"
            ),
        ],
        60,
    )
}
#[derive(Deserialize)]
struct Adapter {
    #[serde(rename = "InterfaceIndex")]
    index: u32,
    #[serde(rename = "InterfaceGuid", default)]
    guid: String,
    #[serde(rename = "StaticV4", default)]
    v4: String,
    #[serde(rename = "StaticV6", default)]
    v6: String,
}
fn entries(text: &str) -> Result<Vec<Adapter>> {
    let data: Vec<Adapter> = serde_json::from_str(text)?;
    ensure!(!data.is_empty(), "Etkin ağ bağdaştırıcısı bulunamadı");
    for a in &data {
        ensure!(a.index > 0);
        if !a.guid.is_empty() {
            let g = a.guid.trim_matches(['{', '}']);
            ensure!(
                g.len() == 36
                    && g.bytes()
                        .enumerate()
                        .all(|(i, x)| if matches!(i, 8 | 13 | 18 | 23) {
                            x == b'-'
                        } else {
                            x.is_ascii_hexdigit()
                        }),
                "Geçersiz bağdaştırıcı"
            );
        }
    }
    Ok(data)
}
fn select(a: &Adapter) -> String {
    if a.guid.is_empty() {
        format!("$i={};", a.index)
    } else {
        format!(
            "$i=(Get-NetAdapter -IncludeHidden | Where-Object {{ $_.InterfaceGuid -eq '{}' }}).ifIndex; if (!$i) {{throw 'Adapter'}};",
            a.guid
        )
    }
}
pub fn restore_script(text: &str) -> Result<String> {
    script_for(&entries(text)?)
}
fn script_for(adapters: &[Adapter]) -> Result<String> {
    let mut s = String::from("$ErrorActionPreference='Stop';$rows=@(\n");
    for a in adapters {
        let ips = [&a.v4, &a.v6]
            .into_iter()
            .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
            .filter(|s| !s.is_empty())
            .map(str::parse::<std::net::IpAddr>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let own = matches!(ips.as_slice(),[a,b,..] if a.to_string()=="127.0.0.1" && b.to_string()=="8.8.8.8");
        let list = if own {
            String::new()
        } else {
            ips.iter()
                .map(|ip| format!("'{ip}'"))
                .collect::<Vec<_>>()
                .join(",")
        };
        s += &format!(
            "[pscustomobject]@{{idx={};guid='{}';servers=@({list})}}\n",
            a.index,
            a.guid.trim_matches(['{', '}'])
        );
    }
    s += r#")
$cards=@(Get-NetAdapter -IncludeHidden)
$results=foreach ($row in $rows) {
  try {
    $card=$null
    if ($row.guid) {
      $card=$cards | Where-Object { ([string]$_.InterfaceGuid).Trim('{}') -eq $row.guid }
    }
    if (!$card) { $card=$cards | Where-Object { $_.ifIndex -eq $row.idx } }
    if (!$card) { 'MISSING'; continue }
    $i=$card.ifIndex
    Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses
    if ($row.servers.Count) {
      Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses $row.servers
    }
    $dns=@(Get-DnsClientServerAddress -InterfaceIndex $i)
    if (!$dns.Count) { throw 'CIM' }
    $actual=@($dns.ServerAddresses | Where-Object { $_ } | ForEach-Object { [ipaddress]$_ })
    foreach ($family in 'InterNetwork','InterNetworkV6') {
      $want=@($row.servers | ForEach-Object { [ipaddress]$_ } | Where-Object { $_.AddressFamily -eq $family })
      $got=@($actual | Where-Object { $_.AddressFamily -eq $family })
      if ($want.Count) {
        if (($want -join ',') -ne ($got -join ',')) { throw 'Static' }
      } else {
        if ($got | Where-Object { [ipaddress]::IsLoopback($_) }) { throw 'Reset' }
        $v4=$family -eq 'InterNetwork'
        $af=if ($v4) { 2 } else { 23 }
        if ($dns.AddressFamily -contains $af) {
          $service=if ($v4) { 'Tcpip' } else { 'Tcpip6' }
          $key='HKLM:\SYSTEM\CurrentControlSet\Services\'+$service+'\Parameters\Interfaces\'+$card.InterfaceGuid
          if ((Get-ItemProperty -LiteralPath $key).NameServer) { throw 'DHCP' }
        }
      }
    }
    'OK'
  } catch { 'FAILED' }
}
Clear-DnsClientCache
$results
if ($results -notcontains 'FAILED') { 'RESTORED' }
"#;
    Ok(s)
}
fn restore_report(count: usize, output: &str) -> Result<String> {
    let mut lines = output.lines();
    let mut missing = 0;
    let mut failed = 0;
    for _ in 0..count {
        match lines.next() {
            Some("OK") => (),
            Some("MISSING") => missing += 1,
            _ => failed += 1,
        }
    }
    let report = if missing > 0 {
        format!("{missing} ağ kartı bulunamadığı için atlandı.")
    } else {
        String::new()
    };
    ensure!(
        failed == 0,
        "{failed} kartın DNS ayarları doğrulanamadı. Yedek korundu. {report}"
    );
    ensure!(
        lines.eq(["RESTORED"]),
        "DNS geri yüklemesi doğrulanamadı. Yedek korundu."
    );
    Ok(report)
}
pub(crate) fn restore_dns(path: &Path) -> Result<String> {
    let cards = entries(&fs::read_to_string(path)?)?;
    restore_report(cards.len(), &ps(&script_for(&cards)?)?)
}
pub(crate) fn backup(path: &Path) -> Result<()> {
    ensure!(
        !path.try_exists()?,
        "Önce mevcut DNS yedeğini geri yükleyin."
    );
    let text = ps(
        r#"$items=@(Get-NetAdapter | Where-Object {$_.Status -eq 'Up' -and $_.HardwareInterface} | ForEach-Object {
 $i=$_.ifIndex; $g=$_.InterfaceGuid; $base='HKLM:\SYSTEM\CurrentControlSet\Services\';
 $v4=(Get-ItemProperty ($base+'Tcpip\Parameters\Interfaces\'+$g) -ErrorAction SilentlyContinue).NameServer
 $v6=(Get-ItemProperty ($base+'Tcpip6\Parameters\Interfaces\'+$g) -ErrorAction SilentlyContinue).NameServer
 [PSCustomObject]@{Name=$_.Name;InterfaceIndex=$i;InterfaceGuid=[string]$g;ServerAddresses=@((Get-DnsClientServerAddress -InterfaceIndex $i).ServerAddresses);StaticV4=[string]$v4;StaticV6=[string]$v6}
 });ConvertTo-Json -InputObject $items -Compress"#,
    )?;
    restore_script(&text)?;
    atomic(path, text.as_bytes())?;
    Ok(())
}
pub(crate) fn apply_dns(path: &Path, v6: bool) -> Result<()> {
    let mut s = String::new();
    for a in entries(&fs::read_to_string(path)?)? {
        s += &select(&a);
        s += &format!(
            "Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses @('127.0.0.1','8.8.8.8'{});",
            if v6 { ",'::1'" } else { "" }
        )
    }
    s += "Clear-DnsClientCache;Write-Output 'OK'";
    ensure!(ps(&s)? == "OK", "DNS uygulanamadı");
    Ok(())
}

#[test]
fn restore_requires_all_results() {
    assert!(
        restore_report(2, "OK\r\nMISSING\r\nRESTORED")
            .unwrap()
            .contains("atlandı")
    );
    for output in [
        "RESTORED",
        "OK\nRESTORED",
        "OK\nFAILED",
        "OK\nFAILED\nRESTORED",
        "OK\nOK",
    ] {
        assert!(restore_report(2, output).is_err());
    }
}
#[test]
fn restore_each_adapter() {
    // Shadow every system command. No adapter, cache or registry access.
    let fake = r#"
function Get-NetAdapter { param([switch]$IncludeHidden)
  foreach ($n in 2,3,4,5,7,8) {
    [pscustomobject]@{ifIndex=$n;InterfaceGuid=([guid]::new([int]$n,0,0,(New-Object byte[] 8))).ToString()}
  }
}
function Set-DnsClientServerAddress { param($InterfaceIndex,[switch]$ResetServerAddresses,$ServerAddresses)
  if ($InterfaceIndex -eq 3) {throw 'CIM'}
  if ($InterfaceIndex -ne 4) { $state[$InterfaceIndex]=$ServerAddresses }
}
function Get-DnsClientServerAddress { param($InterfaceIndex)
  [pscustomobject]@{AddressFamily=2;ServerAddresses=$state[$InterfaceIndex]}
}
function Get-ItemProperty { param($LiteralPath)
  if ($LiteralPath -like '*00000007-*') { [pscustomobject]@{NameServer='1.1.1.1'} }
}
function Clear-DnsClientCache {}
$state=@{4=@('127.0.0.1','8.8.8.8')}
"#;
    let data = r#"[
        {"InterfaceIndex":1,"InterfaceGuid":"00000001-0000-0000-0000-000000000000"},
        {"InterfaceIndex":2,"InterfaceGuid":"00000009-0000-0000-0000-000000000000","StaticV4":"9.9.9.9"},
        {"InterfaceIndex":3},{"InterfaceIndex":4,"StaticV4":"1.1.1.1"},
        {"InterfaceIndex":6,"InterfaceGuid":"00000005-0000-0000-0000-000000000000","StaticV4":"1.0.0.1"},
        {"InterfaceIndex":7},{"InterfaceIndex":8}
    ]"#;
    let out = ps(&format!(
        "{fake}{}; $state[2]; $state[5]",
        restore_script(data).unwrap()
    ))
    .unwrap();
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        [
            "MISSING", "OK", "FAILED", "FAILED", "OK", "FAILED", "OK", "9.9.9.9", "1.0.0.1"
        ]
    );
}
#[test]
fn turkish_utf8() {
    assert_eq!(
        ps("Write-Output 'Yerel Ağ Bağlantısı'").unwrap(),
        "Yerel Ağ Bağlantısı"
    );
}
#[test]
fn backup_kept() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("backup");
    fs::write(&p, "original").unwrap();
    assert!(backup(&p).is_err());
    assert_eq!(fs::read_to_string(p).unwrap(), "original");
}
