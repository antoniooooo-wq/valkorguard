//! Revisión de la red local («Red Wi-Fi»): dispositivos conectados, puertos del router, UPnP y cambios de DNS.
//!
//! Todo ocurre solo cuando el usuario lo pide (o, si lo activa, cada 30 minutos). Se usan consultas ARP
//! (SendARP de Windows), que son ligeras y no necesitan permisos de administrador. Los fabricantes salen de la
//! lista pública de direcciones MAC de la IEEE, en el formato recortado de Wireshark (assets/oui.txt).
use crate::clam::{self, CREATE_NO_WINDOW};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const OUI: &str = include_str!("../assets/oui.txt");
/// DNS que se consideran legítimos siempre: los del bloqueo de anuncios (AdGuard) y el Pi-hole propio.
const ALWAYS_OK_DNS: &[&str] = &[
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    "192.168.1.200",
];

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Saved {
    pub mac: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub known: bool,
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub last_ip: String,
    #[serde(default)]
    pub first_seen: String,
}

#[derive(Clone, Debug, Default)]
pub struct Device {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub host: String,
    pub name: String,
    pub known: bool,
    pub is_new: bool,
    pub is_self: bool,
    pub is_gateway: bool,
    pub private_mac: bool,
}

impl Device {
    /// Nombre para mostrar: el que puso el usuario, luego el de la red, luego el fabricante.
    pub fn title(&self) -> String {
        if !self.name.is_empty() {
            self.name.clone()
        } else if !self.host.is_empty() {
            self.host.clone()
        } else if self.is_gateway {
            if self.vendor.is_empty() {
                "Router".to_string()
            } else {
                format!("Router {}", self.vendor)
            }
        } else if !self.vendor.is_empty() {
            self.vendor.clone()
        } else if self.private_mac {
            "Dispositivo con dirección privada".to_string()
        } else {
            "Dispositivo desconocido".to_string()
        }
    }
}

#[derive(Clone, Debug)]
pub struct PortInfo {
    pub port: u16,
    pub label: &'static str,
    pub open: bool,
}

#[derive(Clone, Debug)]
pub struct DnsInfo {
    pub iface: String,
    pub servers: Vec<String>,
    /// 0 = normal, 1 = de Valkorguard / Pi-hole, 2 = inesperado
    pub state: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub when: String,
    pub subnet: String,
    pub gateway: String,
    pub devices: Vec<Device>,
    pub ports: Vec<PortInfo>,
    pub upnp: bool,
    pub dns: Vec<DnsInfo>,
    /// (nivel 1 = atención, 2 = grave, texto)
    pub warnings: Vec<(u8, String)>,
    pub first_run: bool,
    pub new_count: usize,
}

fn saved_path() -> PathBuf {
    clam::config_dir().join("network-devices.json")
}

fn dns_path() -> PathBuf {
    clam::config_dir().join("network-dns.json")
}

fn load_saved() -> Option<Vec<Saved>> {
    let t = fs::read_to_string(saved_path()).ok()?;
    serde_json::from_str(&t).ok()
}

fn store_saved(v: &[Saved]) {
    let _ = fs::create_dir_all(clam::config_dir());
    if let Ok(t) = serde_json::to_string_pretty(v) {
        let _ = fs::write(saved_path(), t);
    }
}

pub fn set_name(mac: &str, name: &str) {
    let mut v = load_saved().unwrap_or_default();
    if let Some(s) = v.iter_mut().find(|s| s.mac.eq_ignore_ascii_case(mac)) {
        s.name = name.trim().to_string();
        if !s.name.is_empty() {
            s.known = true;
        }
    }
    store_saved(&v);
}

pub fn set_known(mac: &str, known: bool) {
    let mut v = load_saved().unwrap_or_default();
    if let Some(s) = v.iter_mut().find(|s| s.mac.eq_ignore_ascii_case(mac)) {
        s.known = known;
    }
    store_saved(&v);
}

pub fn forget(mac: &str) {
    let mut v = load_saved().unwrap_or_default();
    v.retain(|s| !s.mac.eq_ignore_ascii_case(mac));
    store_saved(&v);
}

/// Acepta estos servidores DNS como normales para esta red.
pub fn accept_dns(servers: &[String]) {
    let mut cur: Vec<String> = fs::read_to_string(dns_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    for s in servers {
        if !cur.contains(s) {
            cur.push(s.clone());
        }
    }
    if let Ok(t) = serde_json::to_string(&cur) {
        let _ = fs::write(dns_path(), t);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Fabricantes

fn parse_oui() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::with_capacity(60_000);
    for l in OUI.lines() {
        if let Some((k, v)) = l.split_once(' ') {
            m.insert(k, v);
        }
    }
    m
}

fn vendor_of(db: &HashMap<&'static str, &'static str>, mac: &str) -> String {
    let h: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
    for n in [9usize, 7, 6] {
        if h.len() >= n {
            if let Some(v) = db.get(&h[..n]) {
                return (*v).to_string();
            }
        }
    }
    String::new()
}

fn is_private_mac(mac: &str) -> bool {
    // Bit de «administrada localmente»: las direcciones aleatorias de móviles lo llevan.
    let first = mac.split(|c| c == ':' || c == '-').next().unwrap_or("00");
    u8::from_str_radix(first, 16).map(|b| b & 0x02 != 0).unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------------------
// Red local

struct Local {
    ip: Ipv4Addr,
    gateway: Ipv4Addr,
    adapters: Vec<(String, Vec<String>)>,
}

fn powershell(script: &str) -> Result<String, String> {
    let mut c = Command::new("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    let out = c.output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn read_local() -> Result<Local, String> {
    let script = "$ErrorActionPreference='SilentlyContinue'; \
        $up = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object Name); \
        $c = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1; \
        if ($c) { 'GW|' + $c.IPv4Address.IPAddress + '|' + $c.IPv4DefaultGateway.NextHop + '|' + $c.InterfaceAlias }; \
        Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -and ($up -contains $_.InterfaceAlias) } | ForEach-Object { 'DNS|' + $_.InterfaceAlias + '|' + ($_.ServerAddresses -join ',') }";
    let text = powershell(script)?;
    let mut ip = None;
    let mut gw = None;
    let mut adapters: Vec<(String, Vec<String>)> = Vec::new();
    for l in text.lines() {
        let p: Vec<&str> = l.trim().split('|').collect();
        match p.as_slice() {
            ["GW", a, g, _] => {
                ip = a.parse::<Ipv4Addr>().ok();
                gw = g.parse::<Ipv4Addr>().ok();
            }
            ["DNS", name, list] => {
                let servers: Vec<String> = list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                adapters.push((name.to_string(), servers));
            }
            _ => {}
        }
    }
    match (ip, gw) {
        (Some(ip), Some(gateway)) => Ok(Local { ip, gateway, adapters }),
        _ => Err("No hay una red conectada.".to_string()),
    }
}

#[cfg(windows)]
fn send_arp(dest: Ipv4Addr, src: Ipv4Addr) -> Option<String> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn SendARP(dest: u32, src: u32, mac: *mut u8, len: *mut u32) -> u32;
    }
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    let r = unsafe { SendARP(u32::from_le_bytes(dest.octets()), u32::from_le_bytes(src.octets()), mac.as_mut_ptr(), &mut len) };
    if r != 0 || len < 6 {
        return None;
    }
    if mac[..6].iter().all(|b| *b == 0) {
        return None;
    }
    Some(format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]))
}
#[cfg(not(windows))]
fn send_arp(_d: Ipv4Addr, _s: Ipv4Addr) -> Option<String> {
    None
}

#[cfg(windows)]
fn reverse_name(ip: Ipv4Addr) -> String {
    #[link(name = "ws2_32")]
    extern "system" {
        fn getnameinfo(sa: *const u8, salen: i32, host: *mut u8, hostlen: u32, serv: *mut u8, servlen: u32, flags: i32) -> i32;
    }
    let mut sa = [0u8; 16];
    sa[0] = 2; // AF_INET
    sa[4..8].copy_from_slice(&ip.octets());
    let mut host = [0u8; 256];
    let r = unsafe { getnameinfo(sa.as_ptr(), 16, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, 4) };
    if r != 0 {
        return String::new();
    }
    let end = host.iter().position(|b| *b == 0).unwrap_or(0);
    let s = String::from_utf8_lossy(&host[..end]).to_string();
    // Sin el sufijo local («equipo.lan» → «equipo»).
    s.split('.').next().unwrap_or("").to_string()
}
#[cfg(not(windows))]
fn reverse_name(_ip: Ipv4Addr) -> String {
    String::new()
}

fn lower_priority() {
    crate::yara::lower_priority();
}

fn probe_ports(gw: Ipv4Addr) -> Vec<PortInfo> {
    let list: [(u16, &'static str); 5] = [
        (23, "Telnet"),
        (80, "Panel web (HTTP)"),
        (443, "Panel web (HTTPS)"),
        (8080, "Panel web alterno"),
        (7547, "Gestión remota del operador (TR-069)"),
    ];
    let handles: Vec<_> = list
        .iter()
        .map(|(p, l)| {
            let (p, l) = (*p, *l);
            std::thread::spawn(move || {
                lower_priority();
                let open = TcpStream::connect_timeout(&SocketAddr::from((gw, p)), Duration::from_millis(700)).is_ok();
                PortInfo { port: p, label: l, open }
            })
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn probe_upnp(gw: Ipv4Addr) -> bool {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return false };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
    let msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n";
    if sock.send_to(msg.as_bytes(), SocketAddr::from((gw, 1900))).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    sock.recv_from(&mut buf).is_ok()
}

fn dns_report(local: &Local, gateway: Ipv4Addr) -> (Vec<DnsInfo>, Vec<(u8, String)>) {
    let baseline_raw: Option<Vec<String>> = fs::read_to_string(dns_path()).ok().and_then(|t| serde_json::from_str(&t).ok());
    let first = baseline_raw.is_none();
    let mut baseline: HashSet<String> = baseline_raw.unwrap_or_default().into_iter().collect();
    let mut out = Vec::new();
    let mut warns = Vec::new();
    let mut learn: Vec<String> = Vec::new();
    for (iface, servers) in &local.adapters {
        let mut state = 0u8;
        let mut bad: Vec<String> = Vec::new();
        for s in servers {
            if ALWAYS_OK_DNS.iter().any(|a| a.eq_ignore_ascii_case(s)) {
                state = state.max(1);
                continue;
            }
            if s == &gateway.to_string() || s == "127.0.0.1" || s == "::1" || s.to_lowercase().starts_with("fec0:") {
                continue;
            }
            if baseline.contains(s) {
                continue;
            }
            if first {
                learn.push(s.clone());
                continue;
            }
            bad.push(s.clone());
        }
        if !bad.is_empty() {
            state = 2;
            warns.push((
                1,
                format!(
                    "El DNS de «{iface}» cambió a {}. Si no lo cambiaste tú, un programa o el router pudo redirigir tus visitas. Si es normal, acéptalo.",
                    bad.join(", ")
                ),
            ));
        }
        out.push(DnsInfo { iface: iface.clone(), servers: servers.clone(), state });
    }
    if first || !learn.is_empty() {
        for l in &learn {
            baseline.insert(l.clone());
        }
        let v: Vec<String> = baseline.into_iter().collect();
        if let Ok(t) = serde_json::to_string(&v) {
            let _ = fs::write(dns_path(), t);
        }
    }
    (out, warns)
}

fn now_local() -> String {
    chrono::Local::now().format("%d/%m/%Y %H:%M").to_string()
}

/// Revisión completa. `progress` sube de 0 a 254 mientras se recorre la red.
pub fn scan(progress: Arc<AtomicUsize>) -> Result<Report, String> {
    lower_priority();
    let local = read_local()?;
    let octets = local.ip.octets();
    let prefix = [octets[0], octets[1], octets[2]];
    let gw = local.gateway;
    // Despierta Winsock antes de resolver nombres.
    let _ = UdpSocket::bind("0.0.0.0:0");

    // Barrido ARP con pocos hilos de baja prioridad.
    let next = Arc::new(AtomicUsize::new(1));
    let found: Arc<std::sync::Mutex<Vec<(Ipv4Addr, String)>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let workers = 32;
    let mut hs = Vec::new();
    for _ in 0..workers {
        let (next, found, progress) = (next.clone(), found.clone(), progress.clone());
        let src = local.ip;
        hs.push(std::thread::spawn(move || {
            lower_priority();
            loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i > 254 {
                    break;
                }
                let dest = Ipv4Addr::new(prefix[0], prefix[1], prefix[2], i as u8);
                if dest != src {
                    if let Some(mac) = send_arp(dest, src) {
                        if let Ok(mut g) = found.lock() {
                            g.push((dest, mac));
                        }
                    }
                }
                progress.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    // Mientras tanto, el router.
    let ports = probe_ports(gw);
    let upnp = probe_upnp(gw);
    for h in hs {
        let _ = h.join();
    }
    let mut list: Vec<(Ipv4Addr, String)> = found.lock().map(|g| g.clone()).unwrap_or_default();
    // Este equipo no responde a su propio ARP: se agrega con la MAC de su adaptador.
    if let Some(mac) = own_mac(local.ip) {
        if !list.iter().any(|(ip, _)| *ip == local.ip) {
            list.push((local.ip, mac));
        }
    }
    list.sort_by_key(|(ip, _)| ip.octets());

    // Nombres de red, en paralelo y con tiempo máximo.
    let (tx, rx) = std::sync::mpsc::channel::<(Ipv4Addr, String)>();
    for (ip, _) in &list {
        let (tx, ip) = (tx.clone(), *ip);
        std::thread::spawn(move || {
            lower_priority();
            let n = reverse_name(ip);
            let _ = tx.send((ip, n));
        });
    }
    drop(tx);
    let mut names: HashMap<Ipv4Addr, String> = HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while names.len() < list.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((ip, n)) => {
                names.insert(ip, n);
            }
            Err(_) => break,
        }
    }

    let db = parse_oui();
    let saved_opt = load_saved();
    let first_run = saved_opt.is_none();
    let mut saved = saved_opt.unwrap_or_default();
    let mut devices = Vec::new();
    let mut new_count = 0usize;
    for (ip, mac) in &list {
        let vendor = vendor_of(&db, mac);
        let private_mac = is_private_mac(mac);
        let pos = saved.iter().position(|s| s.mac.eq_ignore_ascii_case(mac));
        let (name, known, is_new) = match pos {
            Some(i) => {
                saved[i].last_ip = ip.to_string();
                if !vendor.is_empty() {
                    saved[i].vendor = vendor.clone();
                }
                (saved[i].name.clone(), saved[i].known, false)
            }
            None => {
                let known = first_run || *ip == local.ip || *ip == gw;
                saved.push(Saved {
                    mac: mac.clone(),
                    name: String::new(),
                    known,
                    vendor: vendor.clone(),
                    last_ip: ip.to_string(),
                    first_seen: chrono::Local::now().to_rfc3339(),
                });
                (String::new(), known, !known)
            }
        };
        if is_new {
            new_count += 1;
        }
        devices.push(Device {
            ip: ip.to_string(),
            mac: mac.clone(),
            vendor,
            host: names.get(ip).cloned().unwrap_or_default(),
            name,
            known,
            is_new: is_new || (!known),
            is_self: *ip == local.ip,
            is_gateway: *ip == gw,
            private_mac,
        });
    }
    store_saved(&saved);

    let mut warnings: Vec<(u8, String)> = Vec::new();
    for p in &ports {
        if !p.open {
            continue;
        }
        match p.port {
            23 => warnings.push((
                2,
                "El router tiene Telnet abierto (puerto 23). Es un acceso sin cifrar que usan los ataques a routers: desactívalo en el panel del router.".to_string(),
            )),
            7547 => warnings.push((
                1,
                "El router responde en el puerto 7547 (gestión remota del operador). Es normal en algunos routers de operadora; si no la usas, desactívala.".to_string(),
            )),
            _ => {}
        }
    }
    let http_only = ports.iter().any(|p| (p.port == 80 || p.port == 8080) && p.open) && !ports.iter().any(|p| p.port == 443 && p.open);
    if http_only {
        warnings.push((1, "El panel del router solo usa HTTP sin cifrar: la clave de administración viaja sin protección dentro de tu red.".to_string()));
    }
    if upnp {
        warnings.push((
            1,
            "UPnP está activo en el router: los programas de tu red pueden abrir puertos hacia Internet sin pedirte permiso. Si no lo necesitas, desactívalo.".to_string(),
        ));
    }
    let (dns, dns_warn) = dns_report(&local, gw);
    warnings.extend(dns_warn);
    warnings.sort_by(|a, b| b.0.cmp(&a.0));

    if new_count > 0 && !first_run {
        let body = if new_count == 1 {
            "Hay un dispositivo nuevo en tu red Wi-Fi. Revisa si lo conoces.".to_string()
        } else {
            format!("Hay {new_count} dispositivos nuevos en tu red Wi-Fi. Revisa si los conoces.")
        };
        crate::tray::toast(&body);
    }
    Ok(Report {
        when: now_local(),
        subnet: format!("{}.{}.{}.0/24", prefix[0], prefix[1], prefix[2]),
        gateway: gw.to_string(),
        devices,
        ports,
        upnp,
        dns,
        warnings,
        first_run,
        new_count,
    })
}

fn own_mac(ip: Ipv4Addr) -> Option<String> {
    let script = format!(
        "(Get-NetIPAddress -IPAddress '{ip}' -ErrorAction SilentlyContinue | ForEach-Object {{ (Get-NetAdapter -InterfaceIndex $_.InterfaceIndex).MacAddress }}) | Select-Object -First 1"
    );
    let t = powershell(&script).ok()?;
    let m = t.trim().replace('-', ":").to_uppercase();
    if m.len() == 17 {
        Some(m)
    } else {
        None
    }
}

#[allow(dead_code)]
fn _unused(_: &mut dyn Write) {}
