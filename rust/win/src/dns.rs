use super::*;
pub const DNS_TASK: &str = "SuperDPI_DNSRecovery";
// Reset both families only on the adapter carrying our exact IPv4 server pair.
pub const RECOVERY: &str = r"powershell -NoP -NonI -C Get-DnsClientServerAddress|?{($_.ServerAddresses -join ',') -eq '127.0.0.1,8.8.8.8'}|%{Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses -EA Stop};schtasks /Delete /TN SuperDPI_DNSRecovery /F";
pub fn recover(m: &mut impl Machine, backed_up: bool) -> Result<()> {
    if backed_up {
        restore(m)?;
    }
    Ok(())
}
pub fn restore(m: &mut impl Machine) -> Result<()> {
    m.perform(Action::Admin)?;
    m.perform(Action::Restore)?;
    m.perform(Action::Recovery(false))?;
    m.perform(Action::DropBackup)?;
    Ok(())
}
pub fn shield(m: &mut impl Machine, v6: bool) -> Result<()> {
    m.perform(Action::Admin)?;
    m.perform(Action::Backup)?;
    if let Err(e) = m.perform(Action::Recovery(true)) {
        m.perform(Action::DropBackup)?;
        return Err(e);
    }
    if let Err(e) = m.perform(Action::Apply(v6)) {
        restore(m)?;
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
    let mut s = String::from("$ErrorActionPreference='Stop';");
    for a in entries(text)? {
        let ips = [&a.v4, &a.v6]
            .into_iter()
            .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
            .filter(|s| !s.is_empty())
            .map(str::parse::<std::net::IpAddr>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        s += &select(&a);
        s += "Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses;";
        let own = matches!(ips.as_slice(),[a,b,..] if a.to_string()=="127.0.0.1" && b.to_string()=="8.8.8.8");
        if !ips.is_empty() && !own {
            let list = ips
                .iter()
                .map(|ip| format!("'{ip}'"))
                .collect::<Vec<_>>()
                .join(",");
            s += &format!(
                "Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses @({list});"
            )
        }
    }
    s += "Clear-DnsClientCache;Write-Output 'RESTORED'";
    Ok(s)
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
