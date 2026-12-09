//! Filtro de anuncios y rastreadores (y, opcionalmente, contenido adulto) por DNS.
//!
//! Cambia el DNS de los adaptadores físicos activos y guarda el DNS anterior de cada uno (automático/DHCP
//! o fijo, por familia IPv4/IPv6) para devolverlo tal cual al desactivar. No toca el archivo hosts.
use crate::clam;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Anuncios, rastreadores y dominios maliciosos.
    Ads,
    /// Lo anterior más contenido adulto.
    Family,
}

impl Mode {
    fn v4(self) -> [&'static str; 2] {
        match self {
            Mode::Ads => ["94.140.14.14", "94.140.15.15"],
            Mode::Family => ["94.140.14.15", "94.140.15.16"],
        }
    }
    fn v6(self) -> [&'static str; 2] {
        match self {
            Mode::Ads => ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
            Mode::Family => ["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
        }
    }
    fn doh(self) -> &'static str {
        match self {
            Mode::Ads => "https://dns.adguard-dns.com/dns-query",
            Mode::Family => "https://family.adguard-dns.com/dns-query",
        }
    }
    fn name(self) -> &'static str {
        match self {
            Mode::Ads => "ads",
            Mode::Family => "family",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdapterBackup {
    index: u32,
    alias: String,
    /// None = automático (DHCP); Some = lista fija exacta, en su orden.
    v4: Option<Vec<String>>,
    v6: Option<Vec<String>>,
    /// Si se cambió el DNS IPv6 de este adaptador.
    v6_set: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Backup {
    #[serde(default)]
    mode: String,
    adapters: Vec<AdapterBackup>,
}

fn load_backup() -> Option<Backup> {
    serde_json::from_str(&fs::read_to_string(backup_path()).ok()?).ok()
}

fn save_backup(b: &Backup) {
    let _ = fs::create_dir_all(clam::config_dir());
    let _ = fs::write(backup_path(), serde_json::to_string_pretty(b).unwrap_or_default());
}

pub fn current_mode() -> Option<Mode> {
    load_backup().map(|b| if b.mode == "family" { Mode::Family } else { Mode::Ads })
}

fn backup_path() -> PathBuf {
    clam::config_dir().join("dns-backup.json")
}

pub fn restore_script_path() -> PathBuf {
    clam::config_dir().join("restore-dns.ps1")
}

/// ¿Hay un filtro de DNS aplicado por Valkorguard?
pub fn is_active() -> bool {
    backup_path().is_file()
}

fn ps(script: &str) -> Option<String> {
    let mut c = Command::new("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(clam::CREATE_NO_WINDOW);
    }
    let out = c.output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == ' ' || c == ';')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Lee el DNS actual de los adaptadores físicos activos (sin permisos de administrador).
fn read_adapters() -> Result<Vec<AdapterBackup>, String> {
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$r = @()
foreach ($a in (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface })) {
  $i = $a.ifIndex; $g = $a.InterfaceGuid
  $s4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -Name NameServer).NameServer
  $s6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -Name NameServer).NameServer
  $d6 = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv6).ServerAddresses).Count
  $g6 = @(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 | Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -ne '::1' }).Count
  $r6 = @(Get-NetRoute -InterfaceIndex $i -AddressFamily IPv6 -DestinationPrefix '::/0').Count
  $r += [pscustomobject]@{ index = [int]$i; alias = [string]$a.Name; s4 = [string]$s4; s6 = [string]$s6; has6 = [bool](($g6 -gt 0) -and ($r6 -gt 0)) }
}
ConvertTo-Json -Compress -InputObject @($r)
"#;
    let out = ps(script).ok_or_else(|| "No se pudo leer los adaptadores de red.".to_string())?;
    let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|e| format!("No se pudo leer los adaptadores de red ({e})."))?;
    let mut res = Vec::new();
    for a in v.as_array().cloned().unwrap_or_default() {
        let index = a["index"].as_u64().unwrap_or(0) as u32;
        if index == 0 {
            continue;
        }
        let s4 = split_list(a["s4"].as_str().unwrap_or(""));
        let s6 = split_list(a["s6"].as_str().unwrap_or(""));
        res.push(AdapterBackup {
            index,
            alias: a["alias"].as_str().unwrap_or("").to_string(),
            v4: if s4.is_empty() { None } else { Some(s4) },
            v6: if s6.is_empty() { None } else { Some(s6) },
            v6_set: a["has6"].as_bool().unwrap_or(false),
        });
    }
    Ok(res)
}

fn set_cmds(index: u32, family: &str, addrs: &[String]) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "netsh interface {family} set dnsservers name={index} static {} primary validate=no | Out-Null; ",
        addrs[0]
    ));
    for (i, a) in addrs.iter().enumerate().skip(1) {
        s.push_str(&format!(
            "netsh interface {family} add dnsservers name={index} address={a} index={} validate=no | Out-Null; ",
            i + 1
        ));
    }
    s
}

fn restore_cmds(b: &Backup) -> String {
    let mut s = String::new();
    for a in &b.adapters {
        match &a.v4 {
            None => s.push_str(&format!("netsh interface ipv4 set dnsservers name={} source=dhcp | Out-Null; ", a.index)),
            Some(list) => s.push_str(&set_cmds(a.index, "ipv4", list)),
        }
        if a.v6_set {
            match &a.v6 {
                None => s.push_str(&format!("netsh interface ipv6 set dnsservers name={} source=dhcp | Out-Null; ", a.index)),
                Some(list) => s.push_str(&set_cmds(a.index, "ipv6", list)),
            }
        }
    }
    s.push_str(&doh_remove_cmds());
    s.push_str("ipconfig /flushdns | Out-Null");
    s
}

/// DNS cifrado (DoH): Windows lo usa solo si el servidor está registrado. Se registra al activar y se quita al desactivar.
fn doh_add_cmds(mode: Mode, with_v6: bool) -> String {
    let mut ips: Vec<&str> = mode.v4().to_vec();
    if with_v6 {
        ips.extend(mode.v6());
    }
    let mut s = String::from("try { ");
    for ip in ips {
        s.push_str(&format!(
            "Remove-DnsClientDohServerAddress -ServerAddress {ip} -ErrorAction SilentlyContinue | Out-Null; Add-DnsClientDohServerAddress -ServerAddress {ip} -DohTemplate '{}' -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction SilentlyContinue | Out-Null; ",
            mode.doh()
        ));
    }
    s.push_str("} catch { }; ");
    s
}

fn doh_remove_cmds() -> String {
    let mut s = String::from("try { ");
    for m in [Mode::Ads, Mode::Family] {
        for ip in m.v4().iter().chain(m.v6().iter()) {
            s.push_str(&format!("Remove-DnsClientDohServerAddress -ServerAddress {ip} -ErrorAction SilentlyContinue | Out-Null; "));
        }
    }
    s.push_str("} catch { }; ");
    s
}

fn write_restore_script(b: &Backup) {
    let body = format!("$ErrorActionPreference='SilentlyContinue'\r\n{}\r\nRemove-Item -LiteralPath '{}' -Force\r\n",
        restore_cmds(b).replace("; ", "\r\n"),
        backup_path().display().to_string().replace('\'', "''"));
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(body.as_bytes());
    let _ = fs::write(restore_script_path(), bytes);
}

fn resolves(host: &str) -> bool {
    use std::net::ToSocketAddrs;
    (host, 80).to_socket_addrs().map(|mut i| i.next().is_some()).unwrap_or(false)
}

fn mode_cmds(b: &Backup, mode: Mode) -> String {
    let v4: Vec<String> = mode.v4().iter().map(|s| s.to_string()).collect();
    let v6: Vec<String> = mode.v6().iter().map(|s| s.to_string()).collect();
    let mut cmds = doh_add_cmds(mode, b.adapters.iter().any(|a| a.v6_set));
    for a in &b.adapters {
        cmds.push_str(&set_cmds(a.index, "ipv4", &v4));
        if a.v6_set {
            cmds.push_str(&set_cmds(a.index, "ipv6", &v6));
        }
    }
    cmds
}

/// Pone el DNS del modo pedido en cada adaptador activo. La primera vez respalda el DNS anterior.
/// `extra_ps` se ejecuta en el mismo permiso de administrador (un solo aviso UAC).
pub fn apply(mode: Mode, extra_ps: &str) -> Result<String, String> {
    let existing = load_backup();
    let fresh = existing.is_none();
    let mut backup = match existing {
        Some(b) => b,
        None => {
            let adapters = read_adapters()?;
            if adapters.is_empty() {
                return Err("No encontré un adaptador de red activo para configurar el filtro.".into());
            }
            Backup { mode: String::new(), adapters }
        }
    };
    if !fresh && backup.mode == mode.name() && extra_ps.trim().is_empty() {
        return Ok(String::new());
    }
    if fresh {
        // El respaldo se guarda antes de tocar nada.
        backup.mode = mode.name().to_string();
        save_backup(&backup);
        write_restore_script(&backup);
    }
    let mut cmds = mode_cmds(&backup, mode);
    cmds.push_str(extra_ps);
    cmds.push_str("ipconfig /flushdns | Out-Null");
    if let Err(e) = crate::behavior::elevated(&cmds) {
        if fresh {
            // Puede haber quedado a medias: devolver lo que había.
            let _ = crate::behavior::elevated(&restore_cmds(&backup));
            let _ = fs::remove_file(backup_path());
            let _ = fs::remove_file(restore_script_path());
        }
        return Err(e);
    }
    backup.mode = mode.name().to_string();
    save_backup(&backup);
    crate::applog(&format!("filtro de DNS: aplicado ({}) en {} adaptador(es)", mode.name(), backup.adapters.len()));
    std::thread::sleep(std::time::Duration::from_millis(500));
    Ok("Filtro de DNS aplicado.".into())
}

/// Devuelve el DNS exacto que tenía cada adaptador y borra la copia. `extra_ps` va en el mismo permiso.
pub fn disable(extra_ps: &str) -> Result<(), String> {
    match load_backup() {
        Some(backup) => {
            let mut cmds = restore_cmds(&backup);
            cmds.push_str("; ");
            cmds.push_str(extra_ps);
            crate::behavior::elevated(&cmds)?;
            let _ = fs::remove_file(backup_path());
            let _ = fs::remove_file(restore_script_path());
            crate::applog("filtro de DNS: se restauró el DNS anterior");
            Ok(())
        }
        None => {
            if !extra_ps.trim().is_empty() {
                crate::behavior::elevated(extra_ps)?;
            }
            Ok(())
        }
    }
}

/// ¿El filtro responde? Un dominio de anuncios conocido debe resolver a 0.0.0.0 (o no resolver).
pub fn filtering_works(mode: Mode) -> bool {
    use std::net::ToSocketAddrs;
    let host = if mode == Mode::Family { "pornhub.com" } else { "doubleclick.net" };
    match (host, 80).to_socket_addrs() {
        Err(_) => true,
        Ok(it) => it.into_iter().all(|a| a.ip().is_unspecified() || a.ip().is_loopback()),
    }
}
