#![windows_subsystem = "windows"]

mod adblock;
mod altgr;
mod app;
mod bazaar;
mod behavior;
mod changelog;
mod clam;
mod conn;
mod dnsfilter;
mod exclusions;
mod game;
mod netcheck;
mod pwned;
mod privacy;
mod pwgen;
mod quarantine;
mod ransomware;
mod realtime;
mod scan_cache;
mod schedule;
mod settings;
mod splash;
mod theme;
mod tray;
mod usb;
mod vault;
mod version;
mod yara;

use app::ValkorguardApp;
use eframe::egui::{IconData, ViewportBuilder, Vec2};
use std::fs;
use std::io::Write;
use std::path::PathBuf;

pub(crate) const ICON_RGBA: &[u8] = include_bytes!("../assets/icon.rgba");
pub(crate) const ICON_W: u32 = 256;
pub(crate) const ICON_H: u32 = 256;

fn load_icon() -> IconData {
    IconData {
        rgba: ICON_RGBA.to_vec(),
        width: ICON_W,
        height: ICON_H,
    }
}

pub fn applog(msg: &str) {
    let dir = PathBuf::from(r"C:\ProgramData\Valkorguard\logs");
    let _ = fs::create_dir_all(&dir);
    // Rotación: pasado de 1 MB, el registro se guarda como .old (solo se conserva uno).
    if let Ok(md) = fs::metadata(dir.join("valkorguard-app.log")) {
        if md.len() > 1_000_000 {
            let _ = fs::rename(dir.join("valkorguard-app.log"), dir.join("valkorguard-app.old.log"));
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("valkorguard-app.log"))
    {
        let _ = writeln!(f, "{}  {}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"), msg);
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let dir = PathBuf::from(r"C:\ProgramData\Valkorguard\logs");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("valkorguard-crash.log");
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "panic".to_string()
        };
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let bt = std::backtrace::Backtrace::force_capture();
        let body = format!(
            "---- panic ----\nthread: {name}\nwhere: {loc}\n{payload}\n{bt}\n"
        );
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = f.write_all(body.as_bytes());
            let _ = f.flush();
        }
    }));
}

fn main() -> eframe::Result<()> {
    install_panic_hook();
    applog(&format!("inicio {} args={:?}", crate::version::SEMVER, std::env::args().collect::<Vec<_>>()));
    let _ = fs::create_dir_all(r"C:\ProgramData\Valkorguard\logs");

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--yara-rebuild") {
        let r = yara::rebuild_blocking(None);
        applog(&format!("yara: reconstrucción {:?}", r));
        return Ok(());
    }
    if let Some(i) = args.iter().position(|a| a == "--yara-fp") {
        let out = args.get(i + 1).map(PathBuf::from).unwrap_or_default();
        let roots: Vec<PathBuf> = args.iter().skip(i + 2).map(PathBuf::from).collect();
        yara::fp_report(&out, &roots);
        return Ok(());
    }
    if args.iter().any(|a| a == "--restore-dns") {
        match dnsfilter::disable("") {
            Ok(()) => applog("dns: restaurado desde la línea de comandos"),
            Err(e) => applog(&format!("dns: no se pudo restaurar: {e}")),
        }
        return Ok(());
    }
    if args.iter().any(|a| a == "--update-hosts") {
        match adblock::update_as_system() {
            Ok(n) => applog(&format!("bloqueo semanal: {n} dominios")),
            Err(e) => applog(&format!("bloqueo semanal: {e}")),
        }
        return Ok(());
    }
    let sched = args
        .iter()
        .position(|a| a == "--scheduled-scan")
        .map(|i| args.get(i + 1).map(|k| k == "deep").unwrap_or(false));
    let scan = args
        .iter()
        .position(|a| a == "--scan")
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| args.iter().find_map(|a| a.strip_prefix("--scan=").map(|s| s.to_string())));
    if sched.is_some() {
        let st = settings::load();
        let off = st.protection_off_until;
        let now = chrono::Local::now().timestamp();
        if off == -1 || off == -2 || off > now {
            applog("análisis programado omitido: protección desactivada");
            return Ok(());
        }
    }

    // Clic derecho "Escanear con Valkorguard":
    //  - ventana principal abierta y visible: se manda el análisis a esa ventana;
    //  - app cerrada o solo en la bandeja: ventana de análisis independiente, sin la app completa.
    let mut standalone = false;
    if sched.is_none() {
        if let Some(p) = scan.as_deref() {
            if tray::instance_running() && tray::main_window_visible() {
                tray::request_scan(p);
                return Ok(());
            }
            standalone = true;
        }
    }
    if !standalone && !tray::try_single_instance(sched, scan.as_deref()) {
        return Ok(());
    }

    let start_hidden = !standalone && (sched.is_some() || args.iter().any(|a| a == "--tray" || a == "--minimized"));
    let show_splash = !start_hidden && !standalone && !args.iter().any(|a| a == "--selftest");
    if show_splash {
        splash::show();
    }

    let (title, size) = if standalone {
        ("Valkorguard · Análisis", Vec2::new(620.0, 700.0))
    } else {
        ("Valkorguard", Vec2::new(1100.0, 700.0))
    };
    // Con la bienvenida, la ventana principal nace fuera de la pantalla (una ventana oculta no recibe cuadros
    // y la bienvenida no se cerraría); al terminar se centra y se muestra.
    let mut vb = ViewportBuilder::default()
        .with_title(title)
        .with_inner_size(size)
        .with_min_inner_size(Vec2::new(900.0, 600.0))
        .with_icon(load_icon())
        .with_visible(!start_hidden);
    if show_splash {
        vb = vb.with_position([-32000.0, -32000.0]);
    }
    let options = eframe::NativeOptions {
        viewport: vb,
        centered: !show_splash,
        ..Default::default()
    };

    eframe::run_native(
        title,
        options,
        Box::new(move |cc| Ok(Box::new(ValkorguardApp::new(cc, start_hidden, standalone, show_splash)))),
    )
}

/// Borra informes de análisis (scan-*.log / .lst) con más de 30 días para que la carpeta de registros no crezca sin fin.
pub fn prune_old_logs() {
    let dir = PathBuf::from(r"C:\ProgramData\Valkorguard\logs");
    let limit = std::time::Duration::from_secs(30 * 86400);
    let Ok(rd) = fs::read_dir(&dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if !name.starts_with("scan-") {
            continue;
        }
        if let Ok(age) = e.metadata().and_then(|m| m.modified()).map(|t| t.elapsed().unwrap_or_default()) {
            if age > limit {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}
