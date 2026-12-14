//! Privacidad › Conexiones: procesos con conexiones TCP/UDP, país y ASN/organización
//! (DB-IP Lite, CC BY 4.0), avisos de conexiones sospechosas y bloqueo por Firewall de Windows.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

fn data_dir() -> PathBuf {
    let d = crate::clam::config_dir().join("netdata");
    let _ = std::fs::create_dir_all(&d);
    d
}

// ---------------------------------------------------------------- conexiones

#[derive(Clone, Debug)]
pub struct Conn {
    pub proto: &'static str,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub local: String,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: u16,
    pub state: &'static str,
    pub country: String,
    pub asn: String,
    pub flags: Vec<String>,
}

impl Conn {
    pub fn suspicious(&self) -> bool {
        !self.flags.is_empty()
    }
}

fn port_of(dw: u32) -> u16 {
    u16::from_be((dw & 0xFFFF) as u16)
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        2 => "Escuchando",
        3 => "Conectando",
        5 => "Establecida",
        6 | 7 | 8 | 9 | 10 | 11 => "Cerrando",
        _ => "",
    }
}

#[cfg(windows)]
mod sys {
    use super::*;
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(t: *mut u8, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
        fn GetExtendedUdpTable(t: *mut u8, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn QueryFullProcessImageNameW(h: isize, flags: u32, buf: *mut u16, len: *mut u32) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }

    fn table(udp: bool, af: u32) -> Vec<u8> {
        let class = if udp { 1 } else { 5 }; // UDP_TABLE_OWNER_PID / TCP_TABLE_OWNER_PID_ALL
        let mut size = 0u32;
        unsafe {
            if udp {
                GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0);
            } else {
                GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, af, class, 0);
            }
        }
        for _ in 0..4 {
            if size == 0 {
                return Vec::new();
            }
            let mut buf = vec![0u8; size as usize + 64];
            let mut sz = buf.len() as u32;
            let r = unsafe {
                if udp {
                    GetExtendedUdpTable(buf.as_mut_ptr(), &mut sz, 0, af, class, 0)
                } else {
                    GetExtendedTcpTable(buf.as_mut_ptr(), &mut sz, 0, af, class, 0)
                }
            };
            if r == 0 {
                return buf;
            }
            if r == 122 {
                size = sz;
                continue;
            }
            return Vec::new();
        }
        Vec::new()
    }

    fn rd32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }

    pub fn process_path(pid: u32) -> String {
        if pid == 0 {
            return String::new();
        }
        if pid == 4 {
            return "Sistema".into();
        }
        unsafe {
            let h = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
            if h == 0 {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..len as usize])
        }
    }

    pub fn collect() -> Vec<Conn> {
        let mut out = Vec::new();
        let mut names: HashMap<u32, String> = HashMap::new();
        let mut pname = |pid: u32, names: &mut HashMap<u32, String>| -> String {
            names.entry(pid).or_insert_with(|| process_path(pid)).clone()
        };
        // TCP IPv4: filas de 24 bytes
        let b = table(false, 2);
        if b.len() >= 4 {
            let n = rd32(&b, 0) as usize;
            for i in 0..n {
                let o = 4 + i * 24;
                if o + 24 > b.len() {
                    break;
                }
                let state = rd32(&b, o);
                let la = Ipv4Addr::from(rd32(&b, o + 4).to_le_bytes());
                let lp = port_of(rd32(&b, o + 8));
                let ra = Ipv4Addr::from(rd32(&b, o + 12).to_le_bytes());
                let rp = port_of(rd32(&b, o + 16));
                let pid = rd32(&b, o + 20);
                let remote = if state == 2 || ra.is_unspecified() { None } else { Some(IpAddr::V4(ra)) };
                let path = pname(pid, &mut names);
                out.push(Conn {
                    proto: "TCP",
                    pid,
                    process: file_name(&path),
                    path,
                    local: format!("{la}:{lp}"),
                    remote_ip: remote,
                    remote_port: if remote.is_some() { rp } else { 0 },
                    state: tcp_state(state),
                    country: String::new(),
                    asn: String::new(),
                    flags: Vec::new(),
                });
            }
        }
        // TCP IPv6: 56 bytes (16 local, scope, port, 16 remote, scope, port, state, pid)
        let b = table(false, 23);
        if b.len() >= 4 {
            let n = rd32(&b, 0) as usize;
            for i in 0..n {
                let o = 4 + i * 56;
                if o + 56 > b.len() {
                    break;
                }
                let la = Ipv6Addr::from(<[u8; 16]>::try_from(&b[o..o + 16]).unwrap());
                let lp = port_of(rd32(&b, o + 20));
                let ra = Ipv6Addr::from(<[u8; 16]>::try_from(&b[o + 24..o + 40]).unwrap());
                let rp = port_of(rd32(&b, o + 44));
                let state = rd32(&b, o + 48);
                let pid = rd32(&b, o + 52);
                let remote = if state == 2 || ra.is_unspecified() { None } else { Some(IpAddr::V6(ra)) };
                let path = pname(pid, &mut names);
                out.push(Conn {
                    proto: "TCP",
                    pid,
                    process: file_name(&path),
                    path,
                    local: format!("[{la}]:{lp}"),
                    remote_ip: remote,
                    remote_port: if remote.is_some() { rp } else { 0 },
                    state: tcp_state(state),
                    country: String::new(),
                    asn: String::new(),
                    flags: Vec::new(),
                });
            }
        }
        // UDP IPv4: 12 bytes
        let b = table(true, 2);
        if b.len() >= 4 {
            let n = rd32(&b, 0) as usize;
            for i in 0..n {
                let o = 4 + i * 12;
                if o + 12 > b.len() {
                    break;
                }
                let la = Ipv4Addr::from(rd32(&b, o).to_le_bytes());
                let lp = port_of(rd32(&b, o + 4));
                let pid = rd32(&b, o + 8);
                let path = pname(pid, &mut names);
                out.push(Conn {
                    proto: "UDP",
                    pid,
                    process: file_name(&path),
                    path,
                    local: format!("{la}:{lp}"),
                    remote_ip: None,
                    remote_port: 0,
                    state: "",
                    country: String::new(),
                    asn: String::new(),
                    flags: Vec::new(),
                });
            }
        }
        // UDP IPv6: 28 bytes
        let b = table(true, 23);
        if b.len() >= 4 {
            let n = rd32(&b, 0) as usize;
            for i in 0..n {
                let o = 4 + i * 28;
                if o + 28 > b.len() {
                    break;
                }
                let la = Ipv6Addr::from(<[u8; 16]>::try_from(&b[o..o + 16]).unwrap());
                let lp = port_of(rd32(&b, o + 20));
                let pid = rd32(&b, o + 24);
                let path = pname(pid, &mut names);
                out.push(Conn {
                    proto: "UDP",
                    pid,
                    process: file_name(&path),
                    path,
                    local: format!("[{la}]:{lp}"),
                    remote_ip: None,
                    remote_port: 0,
                    state: "",
                    country: String::new(),
                    asn: String::new(),
                    flags: Vec::new(),
                });
            }
        }
        out
    }
}

fn file_name(p: &str) -> String {
    if p == "Sistema" {
        return p.into();
    }
    p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
}

// ---------------------------------------------------------------- geolocalización (DB-IP Lite)

struct Geo {
    countries: Vec<String>,
    c_rows: Vec<(u32, u32, u8)>,
    orgs: Vec<String>,
    a_rows: Vec<(u32, u32, u32, u32)>,
}

static GEO: Mutex<Option<Arc<Geo>>> = Mutex::new(None);

fn load_geo() -> Option<Arc<Geo>> {
    if let Ok(g) = GEO.lock() {
        if g.is_some() {
            return g.clone();
        }
    }
    let d = data_dir();
    let c = std::fs::read(d.join("country.bin")).ok()?;
    let a = std::fs::read(d.join("asn.bin")).ok().unwrap_or_default();
    let mut geo = Geo { countries: vec![], c_rows: vec![], orgs: vec![], a_rows: vec![] };
    let mut o = 4;
    if c.len() < 8 || &c[..4] != b"VGC1" {
        return None;
    }
    let n = u32::from_le_bytes(c[o..o + 4].try_into().ok()?) as usize;
    o += 4;
    for _ in 0..n {
        geo.countries.push(String::from_utf8_lossy(&c[o..o + 2]).trim_end_matches('\0').to_string());
        o += 2;
    }
    let n = u32::from_le_bytes(c[o..o + 4].try_into().ok()?) as usize;
    o += 4;
    for _ in 0..n {
        if o + 9 > c.len() {
            break;
        }
        let s = u32::from_le_bytes(c[o..o + 4].try_into().ok()?);
        let e = u32::from_le_bytes(c[o + 4..o + 8].try_into().ok()?);
        geo.c_rows.push((s, e, c[o + 8]));
        o += 9;
    }
    if a.len() >= 8 && &a[..4] == b"VGA1" {
        let mut o = 4;
        let n = u32::from_le_bytes(a[o..o + 4].try_into().ok()?) as usize;
        o += 4;
        for _ in 0..n {
            if o + 2 > a.len() {
                break;
            }
            let l = u16::from_le_bytes(a[o..o + 2].try_into().ok()?) as usize;
            o += 2;
            geo.orgs.push(String::from_utf8_lossy(&a[o..(o + l).min(a.len())]).to_string());
            o += l;
        }
        if o + 4 <= a.len() {
            let n = u32::from_le_bytes(a[o..o + 4].try_into().ok()?) as usize;
            o += 4;
            for _ in 0..n {
                if o + 15 > a.len() {
                    break;
                }
                let s = u32::from_le_bytes(a[o..o + 4].try_into().ok()?);
                let e = u32::from_le_bytes(a[o + 4..o + 8].try_into().ok()?);
                let asn = u32::from_le_bytes(a[o + 8..o + 12].try_into().ok()?);
                let org = u32::from_le_bytes([a[o + 12], a[o + 13], a[o + 14], 0]);
                geo.a_rows.push((s, e, asn, org));
                o += 15;
            }
        }
    }
    let g = Arc::new(geo);
    if let Ok(mut s) = GEO.lock() {
        *s = Some(g.clone());
    }
    Some(g)
}

fn find<T, F: Fn(&T) -> (u32, u32)>(rows: &[T], ip: u32, f: F) -> Option<&T> {
    let i = rows.partition_point(|r| f(r).0 <= ip);
    if i == 0 {
        return None;
    }
    let r = &rows[i - 1];
    if ip <= f(r).1 { Some(r) } else { None }
}

pub fn country_name(code: &str) -> String {
    let n = match code {
        "CL" => "Chile", "AR" => "Argentina", "PE" => "Perú", "BO" => "Bolivia", "BR" => "Brasil", "CO" => "Colombia",
        "EC" => "Ecuador", "UY" => "Uruguay", "PY" => "Paraguay", "VE" => "Venezuela", "MX" => "México", "US" => "Estados Unidos",
        "CA" => "Canadá", "ES" => "España", "DE" => "Alemania", "FR" => "Francia", "GB" => "Reino Unido", "IT" => "Italia",
        "NL" => "Países Bajos", "IE" => "Irlanda", "PT" => "Portugal", "CH" => "Suiza", "SE" => "Suecia", "RU" => "Rusia",
        "CN" => "China", "JP" => "Japón", "KR" => "Corea del Sur", "IN" => "India", "AU" => "Australia", "SG" => "Singapur",
        "HK" => "Hong Kong", "TW" => "Taiwán", "ZA" => "Sudáfrica", "PL" => "Polonia", "BE" => "Bélgica", "AT" => "Austria",
        "FI" => "Finlandia", "NO" => "Noruega", "DK" => "Dinamarca", "CZ" => "Chequia", "RO" => "Rumanía", "UA" => "Ucrania",
        "TR" => "Turquía", "IL" => "Israel", "AE" => "Emiratos Árabes", "NZ" => "Nueva Zelanda", "ZZ" => "",
        other => other,
    };
    n.to_string()
}

fn geo_lookup(ip: Ipv4Addr) -> (String, String) {
    let Some(g) = load_geo() else { return (String::new(), String::new()) };
    let v = u32::from(ip);
    let c = find(&g.c_rows, v, |r| (r.0, r.1)).map(|r| g.countries.get(r.2 as usize).cloned().unwrap_or_default()).unwrap_or_default();
    let a = find(&g.a_rows, v, |r| (r.0, r.1))
        .map(|r| {
            let org = g.orgs.get(r.3 as usize).cloned().unwrap_or_default();
            if org.is_empty() { format!("AS{}", r.2) } else { format!("AS{} · {org}", r.2) }
        })
        .unwrap_or_default();
    (country_name(&c), a)
}

// ---------------------------------------------------------------- listas abiertas de bloqueo

#[derive(Default)]
struct Lists {
    bad: Vec<(u32, u32, &'static str)>, // rangos ordenados
    tor: HashSet<u32>,
}

static LISTS: Mutex<Option<Arc<Lists>>> = Mutex::new(None);

fn parse_ip_or_cidr(s: &str) -> Option<(u32, u32)> {
    let s = s.trim();
    let (ip, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()?),
        None => (s, 32),
    };
    let a: Ipv4Addr = ip.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let v = u32::from(a);
    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((v & mask, (v & mask) | !mask))
}

fn load_lists() -> Arc<Lists> {
    if let Ok(g) = LISTS.lock() {
        if let Some(l) = g.as_ref() {
            return l.clone();
        }
    }
    let d = data_dir();
    let mut l = Lists::default();
    if let Ok(t) = std::fs::read_to_string(d.join("feodo.txt")) {
        for line in t.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            if let Some((s, e)) = parse_ip_or_cidr(line) {
                l.bad.push((s, e, "Feodo Tracker"));
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string(d.join("drop.txt")) {
        for line in t.lines().filter(|l| !l.starts_with(';') && !l.trim().is_empty()) {
            let ip = line.split(';').next().unwrap_or("");
            if let Some((s, e)) = parse_ip_or_cidr(ip) {
                l.bad.push((s, e, "Spamhaus DROP"));
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string(d.join("tor.txt")) {
        for line in t.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            if let Ok(ip) = line.trim().parse::<Ipv4Addr>() {
                l.tor.insert(u32::from(ip));
            }
        }
    }
    l.bad.sort();
    let a = Arc::new(l);
    if let Ok(mut g) = LISTS.lock() {
        *g = Some(a.clone());
    }
    a
}

fn list_hit(l: &Lists, ip: u32) -> Option<&'static str> {
    // rangos pueden solaparse; mirar hacia atrás un poco
    let i = l.bad.partition_point(|r| r.0 <= ip);
    for r in l.bad[..i].iter().rev().take(16) {
        if ip <= r.1 {
            return Some(r.2);
        }
    }
    None
}

// ---------------------------------------------------------------- firmas (caché, en segundo plano)

static SIGS: OnceLock<Mutex<HashMap<String, Option<bool>>>> = OnceLock::new();

fn sig_cache() -> &'static Mutex<HashMap<String, Option<bool>>> {
    SIGS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// None = desconocido / pendiente.
fn signed(path: &str) -> Option<bool> {
    sig_cache().lock().ok().and_then(|m| m.get(&path.to_lowercase()).copied()).flatten()
}

fn queue_signatures(paths: Vec<String>) {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let mut todo: Vec<String> = Vec::new();
    {
        let mut m = sig_cache().lock().unwrap();
        if m.len() > 500 {
            m.clear(); // tope de memoria; se vuelve a consultar lo que haga falta
        }
        for p in paths {
            let k = p.to_lowercase();
            if !p.is_empty() && p != "Sistema" && !m.contains_key(&k) {
                m.insert(k, None);
                todo.push(p);
            }
        }
    }
    todo.dedup();
    if todo.is_empty() || BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let pb: Vec<PathBuf> = todo.iter().map(PathBuf::from).collect();
        let res = crate::behavior::signatures(&pb);
        if let Ok(mut m) = sig_cache().lock() {
            for p in &todo {
                let st = res.get(&p.to_lowercase()).map(|s| s.status.clone()).unwrap_or_default();
                let v = match st.as_str() {
                    "Valid" => Some(true),
                    "NotSigned" | "HashMismatch" | "NotTrusted" => Some(false),
                    _ => None,
                };
                m.insert(p.to_lowercase(), v);
            }
        }
        BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

// ---------------------------------------------------------------- evaluación

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified() || a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]),
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80 || a.is_multicast(),
    }
}

const COMMON_PORTS: &[u16] = &[
    20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 1194, 3389, 3478, 5222, 5223, 5228, 8080, 8443, 19302,
];

fn user_writable(path: &str) -> bool {
    let p = path.to_lowercase();
    // AppData\Local\Programs es la carpeta normal de instalación por usuario (Cursor, VS Code…): no cuenta.
    let appdata = p.contains("\\appdata\\") && !p.contains("\\appdata\\local\\programs\\");
    appdata || p.contains("\\temp\\") || p.contains("\\tmp\\") || p.contains("\\downloads\\") || p.contains("\\users\\public\\")
}

pub fn snapshot() -> Vec<Conn> {
    #[cfg(windows)]
    let mut v = sys::collect();
    #[cfg(not(windows))]
    let mut v: Vec<Conn> = Vec::new();
    let lists = load_lists();
    let mut paths = Vec::new();
    #[allow(unused_mut)]
    let mut procs: Option<Vec<(u32, u32, String)>> = None;
    for c in &mut v {
        if !c.path.is_empty() {
            paths.push(c.path.clone());
        }
        if c.process.is_empty() {
            c.process = if c.pid == 0 {
                "Sistema".to_string()
            } else {
                // Procesos protegidos: se lee el nombre de la lista de procesos (no necesita permisos).
                #[cfg(windows)]
                {
                    if procs.is_none() {
                        procs = Some(crate::behavior::snapshot());
                    }
                    procs
                        .as_ref()
                        .and_then(|l| l.iter().find(|x| x.0 == c.pid).map(|x| x.2.clone()))
                        .filter(|n| !n.is_empty())
                        .unwrap_or_else(|| "Proceso del sistema".to_string())
                }
                #[cfg(not(windows))]
                {
                    "Proceso del sistema".to_string()
                }
            };
        }
        let Some(ip) = c.remote_ip else { continue };
        if is_private(ip) {
            c.country = "Red local".into();
            continue;
        }
        if let IpAddr::V4(a) = ip {
            let (co, asn) = geo_lookup(a);
            c.country = co;
            c.asn = asn;
            let n = u32::from(a);
            if let Some(src) = list_hit(&lists, n) {
                c.flags.push(format!("IP en lista de bloqueo ({src})"));
            }
            if lists.tor.contains(&n) {
                c.flags.push("Nodo de salida Tor".into());
            }
        }
        if c.remote_port != 0 && !COMMON_PORTS.contains(&c.remote_port) {
            c.flags.push(format!("Puerto poco común ({})", c.remote_port));
        }
        if user_writable(&c.path) {
            c.flags.push("En carpeta de usuario (Temp/AppData)".into());
        }
        if signed(&c.path) == Some(false) {
            c.flags.push("Sin firma digital".into());
        }
    }
    queue_signatures(paths);
    // ordenar: sospechosas primero, luego por proceso
    v.sort_by(|a, b| {
        b.suspicious()
            .cmp(&a.suspicious())
            .then(b.remote_ip.is_some().cmp(&a.remote_ip.is_some()))
            .then(a.process.to_lowercase().cmp(&b.process.to_lowercase()))
            .then(a.remote_port.cmp(&b.remote_port))
    });
    v.dedup_by(|a, b| a.pid == b.pid && a.proto == b.proto && a.local == b.local && a.remote_ip == b.remote_ip && a.remote_port == b.remote_port);
    v
}

// ---------------------------------------------------------------- actualización mensual de datos

fn curl_download(url: &str, dest: &PathBuf) -> bool {
    let mut c = std::process::Command::new("curl.exe");
    c.args(["-sSL", "--fail", "--connect-timeout", "10", "--max-time", "180", "-A", "Valkorguard", "-o"]).arg(dest).arg(url);
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    matches!(c.status(), Ok(s) if s.success())
}

fn gunzip(p: &PathBuf) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(p).ok()?;
    let mut s = String::new();
    flate2::read::GzDecoder::new(f).read_to_string(&mut s).ok()?;
    Some(s)
}

fn v4(s: &str) -> Option<u32> {
    s.parse::<Ipv4Addr>().ok().map(u32::from)
}

/// Convierte el CSV de DB-IP en binario compacto (solo IPv4).
fn convert_country(csv: &str) -> Vec<u8> {
    let mut codes: Vec<String> = Vec::new();
    let mut rows: Vec<(u32, u32, u8)> = Vec::new();
    for line in csv.lines() {
        let mut it = line.split(',');
        let (Some(a), Some(b), Some(c)) = (it.next(), it.next(), it.next()) else { continue };
        let (Some(s), Some(e)) = (v4(a.trim_matches('"')), v4(b.trim_matches('"'))) else { continue };
        let c = c.trim_matches('"');
        let idx = match codes.iter().position(|x| x == c) {
            Some(i) => i,
            None => {
                codes.push(c.to_string());
                codes.len() - 1
            }
        };
        rows.push((s, e, idx as u8));
    }
    rows.sort();
    let mut out = Vec::with_capacity(12 + codes.len() * 2 + rows.len() * 9);
    out.extend_from_slice(b"VGC1");
    out.extend_from_slice(&(codes.len() as u32).to_le_bytes());
    for c in &codes {
        let mut b = [0u8; 2];
        for (i, ch) in c.bytes().take(2).enumerate() {
            b[i] = ch;
        }
        out.extend_from_slice(&b);
    }
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for (s, e, i) in rows {
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&e.to_le_bytes());
        out.push(i);
    }
    out
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for ch in line.chars() {
        match ch {
            '"' => q = !q,
            ',' if !q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    out.push(cur);
    out
}

fn convert_asn(csv: &str) -> Vec<u8> {
    let mut orgs: Vec<String> = Vec::new();
    let mut index: HashMap<String, u32> = HashMap::new();
    let mut rows: Vec<(u32, u32, u32, u32)> = Vec::new();
    for line in csv.lines() {
        let f = split_csv(line);
        if f.len() < 4 {
            continue;
        }
        let (Some(s), Some(e)) = (v4(&f[0]), v4(&f[1])) else { continue };
        let asn: u32 = f[2].parse().unwrap_or(0);
        let org = f[3].trim().to_string();
        let idx = *index.entry(org.clone()).or_insert_with(|| {
            orgs.push(org.clone());
            (orgs.len() - 1) as u32
        });
        rows.push((s, e, asn, idx));
    }
    rows.sort();
    let mut out = Vec::new();
    out.extend_from_slice(b"VGA1");
    out.extend_from_slice(&(orgs.len() as u32).to_le_bytes());
    for o in &orgs {
        let b = o.as_bytes();
        let b = &b[..b.len().min(250)];
        out.extend_from_slice(&(b.len() as u16).to_le_bytes());
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for (s, e, a, i) in rows {
        out.extend_from_slice(&s.to_le_bytes());
        out.extend_from_slice(&e.to_le_bytes());
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&i.to_le_bytes()[..3]);
    }
    out
}

fn older_than(p: &PathBuf, days: u64) -> bool {
    let Ok(m) = std::fs::metadata(p).and_then(|m| m.modified()) else { return true };
    SystemTime::now().duration_since(m).map(|d| d > Duration::from_secs(days * 86400)).unwrap_or(true)
}

/// Descarga y actualiza datos (DB-IP mensual; listas abiertas cada 3 días). En segundo plano.
pub fn ensure_data(ctx_notify: impl Fn() + Send + 'static) {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if let Ok(mut l) = LAST.lock() {
        if l.map(|t| t.elapsed() < Duration::from_secs(3600)).unwrap_or(false) {
            return;
        }
        *l = Some(Instant::now());
    }
    if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(move || {
        let d = data_dir();
        let month = chrono::Local::now().format("%Y-%m").to_string();
        let prev = (chrono::Local::now() - chrono::Duration::days(31)).format("%Y-%m").to_string();
        let stamp = d.join("dbip.month");
        let have = std::fs::read_to_string(&stamp).unwrap_or_default();
        let need_geo = !d.join("country.bin").exists() || (have.trim() != month && older_than(&stamp, 20));
        if need_geo {
            for m in [&month, &prev] {
                let tmp = d.join("c.csv.gz");
                if curl_download(&format!("https://download.db-ip.com/free/dbip-country-lite-{m}.csv.gz"), &tmp) {
                    if let Some(csv) = gunzip(&tmp) {
                        let bin = convert_country(&csv);
                        if bin.len() > 1000 {
                            let _ = std::fs::write(d.join("country.bin"), bin);
                            let _ = std::fs::write(&stamp, m);
                        }
                    }
                    let _ = std::fs::remove_file(&tmp);
                    let tmp = d.join("a.csv.gz");
                    if curl_download(&format!("https://download.db-ip.com/free/dbip-asn-lite-{m}.csv.gz"), &tmp) {
                        if let Some(csv) = gunzip(&tmp) {
                            let bin = convert_asn(&csv);
                            if bin.len() > 1000 {
                                let _ = std::fs::write(d.join("asn.bin"), bin);
                            }
                        }
                        let _ = std::fs::remove_file(&tmp);
                    }
                    break;
                }
            }
            if let Ok(mut g) = GEO.lock() {
                *g = None;
            }
        }
        let mut lists_changed = false;
        for (url, name) in [
            ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "feodo.txt"),
            ("https://www.spamhaus.org/drop/drop.txt", "drop.txt"),
            ("https://check.torproject.org/torbulkexitlist", "tor.txt"),
        ] {
            let p = d.join(name);
            if older_than(&p, 3) && curl_download(url, &p) {
                lists_changed = true;
            }
        }
        if lists_changed {
            if let Ok(mut g) = LISTS.lock() {
                *g = None;
            }
        }
        BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
        ctx_notify();
    });
}

pub fn data_status() -> String {
    let d = data_dir();
    let m = std::fs::read_to_string(d.join("dbip.month")).unwrap_or_default();
    if d.join("country.bin").exists() {
        format!("Datos de país y ASN: DB-IP Lite {}", m.trim())
    } else {
        "Descargando datos de país y ASN (DB-IP Lite)…".into()
    }
}

// ---------------------------------------------------------------- bloqueo por Firewall de Windows

fn blocked_file() -> PathBuf {
    crate::clam::config_dir().join("blocked-ips.json")
}

pub fn blocked_ips() -> Vec<String> {
    std::fs::read_to_string(blocked_file()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn elevated_ps(script: &str) -> Result<(), String> {
    let f = std::env::temp_dir().join(format!("vg-fw-{}.ps1", std::process::id()));
    std::fs::write(&f, script).map_err(|e| e.to_string())?;
    let cmd = format!(
        "try {{ Start-Process powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{}\"' -EA Stop; 'OK' }} catch {{ 'DENIED' }}",
        f.display()
    );
    let mut c = std::process::Command::new("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &cmd]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&f);
    if String::from_utf8_lossy(&out.stdout).contains("OK") {
        Ok(())
    } else {
        Err("No se aceptó el permiso de administrador.".into())
    }
}

/// Bloquea (o desbloquea) una IP en el Firewall de Windows, en ambos sentidos. Pide UAC.
pub fn set_block(ip: &str, block: bool) -> Result<(), String> {
    if ip.parse::<IpAddr>().is_err() {
        return Err("IP no válida.".into());
    }
    let name = format!("Valkorguard - IP bloqueada {ip}");
    let script = if block {
        format!(
            "Remove-NetFirewallRule -DisplayName '{name}' -EA SilentlyContinue\nNew-NetFirewallRule -DisplayName '{name}' -Direction Outbound -Action Block -RemoteAddress {ip} -Profile Any | Out-Null\nNew-NetFirewallRule -DisplayName '{name}' -Direction Inbound -Action Block -RemoteAddress {ip} -Profile Any | Out-Null\n"
        )
    } else {
        format!("Remove-NetFirewallRule -DisplayName '{name}' -EA SilentlyContinue\n")
    };
    elevated_ps(&script)?;
    let mut v = blocked_ips();
    if block {
        if !v.iter().any(|x| x == ip) {
            v.push(ip.to_string());
        }
    } else {
        v.retain(|x| x != ip);
    }
    let _ = std::fs::write(blocked_file(), serde_json::to_string_pretty(&v).unwrap_or_default());
    Ok(())
}
