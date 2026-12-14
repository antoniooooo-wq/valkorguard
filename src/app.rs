use crate::clam::{
    self, default_scan_targets, format_number, format_when, load_info, newest_log, open_file,
    parse_scan_summary, read_text_lossy, reveal_in_explorer, save_last_scan, sha256_file, start_scan,
    start_update, threats_from_log, threats_from_recent_logs, ClamInfo, Health, JobEvent, JobKind,
    LastScan, RunningJob, Threat,
};
use crate::quarantine::{self, QuarItem};
use crate::theme;
use crate::tray::{self, Tray, TrayCmd, TrayStatus};
use chrono::{Datelike, Local};
use eframe::egui::{
    self, Color32, ColorImage, Context, CornerRadius, FontId, Frame, Margin, Pos2, Rect, RichText,
    FontFamily, ScrollArea, Sense, Stroke, TextureHandle, TextureOptions, Ui, Vec2, ViewportCommand, pos2,
};
use egui_phosphor::regular as ico;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LOGO_RGBA: &[u8] = include_bytes!("../assets/icon.rgba");
const SAD_RGBA: &[u8] = include_bytes!("../assets/sad.rgba");
const SCARED_RGBA: &[u8] = include_bytes!("../assets/scared.rgba");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Scan,
    Realtime,
    Threats,
    Quarantine,
    Settings,
    News,
    About,
    Report,
    Ransomware,
    Behavior,
    Startup,
    Adblock,
    Usb,
    Game,
    Network,
    Passwords,
    Connections,
    Devices,
    Vault,
    Generator,
}

/// Formulario de una entrada de la Bodega de claves (solo en memoria).
#[derive(Clone, Default)]
struct VaultEdit {
    id: Option<String>,
    title: String,
    user: String,
    password: String,
    url: String,
    notes: String,
    show: bool,
}

/// Alerta del monitor de comportamiento.
struct BehAlert {
    ev: crate::behavior::Event,
    when: String,
    /// 0 = pendiente, 1 = permitido, 2 = bloqueado, 3 = en cuarentena, 4 = en proceso
    status: u8,
    note: String,
    /// Veces que se repitió la misma alerta (mismo proceso, regla y ruta) y la última vez que se vio.
    count: u32,
    last: String,
}

type StartupRow = (crate::behavior::AutoEntry, Option<crate::behavior::SigInfo>);

/// Resultado de un análisis puntual (clic derecho o --scan).
#[derive(Clone)]
enum TargetScan {
    Running { path: PathBuf, is_dir: bool },
    Done(TargetResult),
}

#[derive(Clone)]
struct TargetResult {
    path: PathBuf,
    is_dir: bool,
    size: Option<u64>,
    kind: String,
    sha256: Option<String>,
    sha_pending: bool,
    cancelled: bool,
    files: u64,
    duration: std::time::Duration,
    when: chrono::DateTime<Local>,
    /// (nombre amigable, ruta, en cuarentena)
    threats: Vec<(String, String, bool)>,
}


enum Confirm {
    DeleteThreat(usize),
    QuarAll,
    DeleteQuar(String),
    DeleteQuarMany(Vec<String>),
}

struct PendingThreat {
    threat: Threat,
    status: ThreatStatus,
    /// Momento de detección (RFC 3339, hora local).
    found_at: String,
}

#[derive(Clone, PartialEq, Eq)]
enum ThreatStatus {
    Open,
    Ignored,
    Quarantined,
    Deleted,
    Error(String),
}


#[derive(Clone)]
struct ReportView {
    path: String,
    scanned: u64,
    infected: u64,
    data: String,
    duration: String,
    ended: String,
    targets: Vec<String>,
    cancelled: bool,
    threats: Vec<Threat>,
    raw: String,
}

pub struct ValkorguardApp {
    info: ClamInfo,
    tray: Option<Tray>,
    logo: Option<TextureHandle>,
    tab: Tab,
    job: Option<RunningJob>,
    activity: Vec<String>,
    current_file: String,
    files_seen: u64,
    threats_found: u64,
    started_at: Option<Instant>,
    status_message: String,
    last_error: Option<String>,
    pending: Vec<PendingThreat>,
    quar: Vec<QuarItem>,
    confirm: Option<Confirm>,
    report: Option<ReportView>,
    show_report: bool,
    report_back: Tab,
    tech_log: Vec<String>,
    last_log_mtime: Option<std::time::SystemTime>,
    last_refresh: Instant,
    window_visible: bool,
    quit: bool,
    show_whats_new: bool,
    last_auto_update: Option<Instant>,
    last_extra_refresh: Option<Instant>,
    adblock_tip_open: bool,
    splash_preloaded: bool,
    last_prot: Tab,
    /// Última pestaña vista en Privacidad (Red Wi-Fi / Contraseñas filtradas).
    last_priv: Tab,
    last_threat: Tab,
    net_report: Arc<Mutex<Option<Result<crate::netcheck::Report, String>>>>,
    net_busy: Arc<std::sync::atomic::AtomicBool>,
    net_progress: Arc<std::sync::atomic::AtomicUsize>,
    net_edit: Option<(String, String)>,
    net_last_auto: Instant,
    pw_input: String,
    pw_show: bool,
    pw_res: Arc<Mutex<Option<Result<u64, String>>>>,
    pw_busy: Arc<std::sync::atomic::AtomicBool>,
    // Generador de contraseñas (solo en memoria; nunca se guarda ni se anota).
    gen_phrase_mode: bool,
    gen_pw: crate::pwgen::PwOpts,
    gen_ph: crate::pwgen::PhraseOpts,
    gen_value: String,
    gen_show: bool,
    gen_clip: Option<(String, Instant)>,
    gen_clip_cleared: bool,
    gen_res: Arc<Mutex<Option<Result<u64, String>>>>,
    gen_busy: Arc<std::sync::atomic::AtomicBool>,
    // Bodega de claves (solo en memoria; se borra al bloquear).
    vault: Option<crate::vault::Vault>,
    vault_master: String,
    vault_master2: String,
    vault_make_recovery: bool,
    vault_new_phrase: Arc<Mutex<Option<zeroize::Zeroizing<String>>>>,
    vault_phrase_show: Option<zeroize::Zeroizing<String>>,
    vault_phrase_ack: bool,
    vault_recover: bool,
    vault_phrase_input: String,
    vault_confirm_wipe: bool,
    vault_wipe_text: String,
    vault_pw_new: String,
    vault_pw_new2: String,
    vault_settings: bool,
    vault_msg: Option<(String, bool)>,
    vault_busy: Arc<std::sync::atomic::AtomicBool>,
    vault_result: Arc<Mutex<Option<Result<(Option<crate::vault::Vault>, String), String>>>>,
    vault_search: String,
    vault_sel: Option<String>,
    vault_edit: Option<VaultEdit>,
    vault_reveal: bool,
    vault_confirm_delete: bool,
    vault_last_active: Instant,
    vault_clip: Option<(String, Instant)>,
    vault_was_min: bool,
    vault_hibp: Arc<Mutex<Option<(String, Result<u64, String>)>>>,
    vault_hibp_busy: Arc<std::sync::atomic::AtomicBool>,
    conn_list: Vec<crate::conn::Conn>,
    conn_last: Option<Instant>,
    conn_only_susp: bool,
    conn_show_listen: bool,
    conn_search: String,
    conn_open: std::collections::HashSet<String>,
    conn_action: Arc<Mutex<Option<Result<String, String>>>>,
    conn_busy: Arc<std::sync::atomic::AtomicBool>,
    dev_action: Arc<Mutex<Option<Result<String, String>>>>,
    dev_busy: Arc<std::sync::atomic::AtomicBool>,
    mail_input: String,
    mail_xon: Arc<Mutex<Option<Result<Vec<crate::pwned::Breach>, String>>>>,
    mail_hibp: Arc<Mutex<Option<Result<Vec<crate::pwned::Breach>, String>>>>,
    mail_busy: Arc<std::sync::atomic::AtomicBool>,
    mem_cache: (Instant, (u64, Option<u64>)),
    grouped: bool,
    scan_deep: bool,
    sad: Option<TextureHandle>,
    scared: Option<TextureHandle>,
    protection_on: bool,
    confirm_off: bool,
    last_reminder: Instant,
    realtime: Option<crate::realtime::Realtime>,
    rt_checked: u64,
    ransom: Option<crate::ransomware::Monitor>,
    ransom_alert: Option<(String, crate::ransomware::Alert)>,
    cfa: Arc<Mutex<Option<crate::ransomware::CfaState>>>,
    cfa_events: Arc<Mutex<Vec<crate::ransomware::BlockEvent>>>,
    cfa_busy: Arc<std::sync::atomic::AtomicBool>,
    cfa_msg: Arc<Mutex<Option<Result<String, String>>>>,
    cfa_refreshed: Option<Instant>,
    ransom_sig: String,
    behavior: Option<crate::behavior::Monitor>,
    beh_alerts: Vec<BehAlert>,
    beh_on: bool,
    beh_done: (std::sync::mpsc::Sender<(usize, Result<(u8, Option<String>), String>)>, std::sync::mpsc::Receiver<(usize, Result<(u8, Option<String>), String>)>),
    startup_rows: Arc<Mutex<Option<Vec<StartupRow>>>>,
    startup_busy: Arc<std::sync::atomic::AtomicBool>,
    startup_loaded: Option<Instant>,
    startup_msg: Arc<Mutex<Option<Result<String, String>>>>,
    ransom_check: Instant,
    app_start: Instant,
    folder_warning: Option<String>,
    first_frame: bool,
    overlay_collapsed: bool,
    scan_choice: ScanChoice,
    scan_folder: Option<PathBuf>,
    running_label: String,
    cancelled_at: Option<Instant>,
    last_deep: bool,
    selftest: Option<SelfTest>,
    /// Análisis programado pendiente (Some(true) = profundo).
    pending_sched: Option<bool>,
    quar_selected: std::collections::HashSet<String>,
    excl_ext_input: String,
    /// Filtro de Amenazas: 0 = todas, 1 = pendientes, 2 = resueltas.
    threat_filter: u8,
    sched_dirty_at: Option<Instant>,
    sched_result: Arc<Mutex<Option<Result<(), String>>>>,
    last_trim: Instant,
    overlay_dismissed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    usb_known: std::collections::HashSet<String>,
    usb_ready: bool,
    usb_prompt: Option<crate::usb::Drive>,
    usb_check: Instant,
    pending_scan: Option<PathBuf>,
    target_scan: Option<TargetScan>,
    compact_scan: bool,
    /// Ventana de análisis independiente (clic derecho con la app cerrada o en la bandeja).
    standalone: bool,
    launch_rx: Option<std::sync::mpsc::Receiver<Result<clam::RunningJob, String>>>,
    sha_slot: std::sync::Arc<Mutex<Option<(PathBuf, Option<String>)>>>,
    activity_expanded: bool,
    rt_scare_until: Option<Instant>,
    adblock_busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    adblock_msg: std::sync::Arc<Mutex<Option<Result<String, String>>>>,
    adblock_input: String,
    last_clamd_check: Instant,
    usb_drives: Vec<crate::usb::Drive>,
    usb_hist: Vec<crate::usb::HistEntry>,
    usb_pending: Option<(PathBuf, String)>,
    usb_choice: std::sync::Arc<std::sync::atomic::AtomicU8>,
    adblock_allow_open: bool,
    adblock_banner: Option<(bool, String)>,
    awaiting_splash: bool,
    game_tick: crate::game::Ticker,
    last_game_active: bool,
    usb_deferred_scan: Option<(PathBuf, String)>,
    /// Análisis de USB en espera (modo juego, protección en pausa u otro análisis): ruta, etiqueta, "todo".
    usb_queue: Vec<(PathBuf, String, bool)>,
    usb_prompt_next: Vec<crate::usb::Drive>,
    /// Letras que Windows ya muestra como USB pero que aún no están listas: desde cuándo y si ya se avisó.
    usb_notready: std::collections::HashMap<char, (Instant, bool)>,
    /// Unidades que faltaron en un ciclo (ciclos seguidos sin verse).
    usb_missing: std::collections::HashMap<String, u8>,
}

impl ValkorguardApp {
    pub fn new(cc: &eframe::CreationContext<'_>, start_hidden: bool, standalone: bool, awaiting_splash: bool) -> Self {
        crate::altgr::set_ctx(cc.egui_ctx.clone());
        crate::altgr::install();
        if !standalone {
            crate::privacy::start_monitor();
        }
        theme::apply(&cc.egui_ctx);
        let logo = Some(load_logo(&cc.egui_ctx));
        let info = load_info();
        let pending = load_pending(&info);
        let quar = quarantine::load_index();
        let tray = if standalone { None } else { match Tray::new() {
            Ok(mut t) => {
                t.set_status(tray_status(&info, &pending));
                Some(t)
            }
            Err(e) => {
                crate::applog(&format!("tray: error al crear el icono: {e}"));
                None
            }
        } };
        if tray.is_some() {
            crate::applog("tray: icono creado");
        }
        if !standalone {
            tray::attach_context(&cc.egui_ctx);
        }
        let protection_on = {
            let mut s = crate::settings::load();
            if s.protection_off_until == -2 {
                s.protection_off_until = 0;
                let _ = crate::settings::save(&s);
            }
            crate::settings::protection_enabled(&s)
        };
        let show_whats_new = {
            let s = crate::settings::load();
            if s.autostart && !standalone {
                tray::ensure_autostart();
            }
            s.last_seen_version != crate::version::SEMVER && !standalone
        };
        let last_log_mtime = newest_log().and_then(|p| p.metadata().ok()?.modified().ok());

        if !standalone && !pending.is_empty() && pending.iter().any(|p| p.status == ThreatStatus::Open) {
            let n = pending
                .iter()
                .filter(|p| p.status == ThreatStatus::Open)
                .count();
            tray::toast(&format!(
                "Hay {} amenaza{} pendiente{} de revisión.",
                n,
                if n == 1 { "" } else { "s" },
                if n == 1 { "" } else { "s" }
            ));
        }

        Self {
            info,
            tray,
            logo,
            tab: match std::env::args().find_map(|a| a.strip_prefix("--tab=").map(str::to_string)).as_deref() {
                Some("scan") => Tab::Scan,
                Some("realtime") => Tab::Realtime,
                Some("threats") => Tab::Threats,
                Some("quarantine") => Tab::Quarantine,
                Some("settings") => Tab::Settings,
                Some("news") => Tab::News,
                Some("about") => Tab::About,
                Some("ransomware") => Tab::Ransomware,
                Some("behavior") => Tab::Behavior,
                Some("startup") => Tab::Startup,
                Some("adblock") => Tab::Adblock,
                Some("usb") => Tab::Usb,
                _ if pending.iter().any(|p| p.status == ThreatStatus::Open) => Tab::Threats,
                _ => Tab::Home,
            },
            job: None,
            activity: load_activity(),
            current_file: String::new(),
            files_seen: 0,
            threats_found: 0,
            started_at: None,
            status_message: String::new(),
            last_error: None,
            pending,
            quar,
            confirm: None,
            report: None,
            show_report: false,
            report_back: Tab::Scan,
            tech_log: Vec::new(),
            last_log_mtime,
            last_refresh: Instant::now(),
            window_visible: !start_hidden && !awaiting_splash,
            quit: false,
            show_whats_new,
            last_auto_update: None,
            last_extra_refresh: None,
            adblock_tip_open: false,
            splash_preloaded: false,
            last_prot: Tab::Realtime,
            last_priv: Tab::Network,
            vault: None,
            vault_master: String::new(),
            vault_master2: String::new(),
            vault_make_recovery: true,
            vault_new_phrase: Arc::new(Mutex::new(None)),
            vault_phrase_show: None,
            vault_phrase_ack: false,
            vault_recover: false,
            vault_phrase_input: String::new(),
            vault_confirm_wipe: false,
            vault_wipe_text: String::new(),
            vault_pw_new: String::new(),
            vault_pw_new2: String::new(),
            vault_settings: false,
            vault_msg: None,
            vault_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            vault_result: Arc::new(Mutex::new(None)),
            vault_search: String::new(),
            vault_sel: None,
            vault_edit: None,
            vault_reveal: false,
            vault_confirm_delete: false,
            vault_last_active: Instant::now(),
            vault_clip: None,
            vault_was_min: false,
            vault_hibp: Arc::new(Mutex::new(None)),
            vault_hibp_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            conn_list: Vec::new(),
            conn_last: None,
            conn_only_susp: false,
            conn_show_listen: false,
            conn_search: String::new(),
            conn_open: std::collections::HashSet::new(),
            conn_action: Arc::new(Mutex::new(None)),
            conn_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dev_action: Arc::new(Mutex::new(None)),
            dev_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            last_threat: Tab::Threats,
            net_report: Arc::new(Mutex::new(None)),
            net_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            net_progress: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            net_edit: None,
            net_last_auto: Instant::now(),
            pw_input: String::new(),
            pw_show: false,
            pw_res: Arc::new(Mutex::new(None)),
            pw_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            gen_phrase_mode: false,
            gen_pw: crate::pwgen::PwOpts::default(),
            gen_ph: crate::pwgen::PhraseOpts::default(),
            gen_value: String::new(),
            gen_show: true,
            gen_clip: None,
            gen_clip_cleared: false,
            gen_res: Arc::new(Mutex::new(None)),
            gen_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            mail_input: String::new(),
            mail_xon: Arc::new(Mutex::new(None)),
            mail_hibp: Arc::new(Mutex::new(None)),
            mail_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            mem_cache: (Instant::now() - Duration::from_secs(10), (0, None)),
            grouped: false,
            scan_deep: false,
            sad: Some(load_sad(&cc.egui_ctx)),
            scared: Some(load_scared(&cc.egui_ctx)),
            protection_on,
            confirm_off: false,
            last_reminder: Instant::now(),
            realtime: None,
            rt_checked: 0,
            ransom: None,
            ransom_alert: None,
            cfa: Arc::new(Mutex::new(None)),
            cfa_events: Arc::new(Mutex::new(Vec::new())),
            cfa_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cfa_msg: Arc::new(Mutex::new(None)),
            cfa_refreshed: None,
            ransom_sig: String::new(),
            behavior: None,
            beh_alerts: Vec::new(),
            beh_on: false,
            beh_done: std::sync::mpsc::channel(),
            startup_rows: Arc::new(Mutex::new(None)),
            startup_busy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            startup_loaded: None,
            startup_msg: Arc::new(Mutex::new(None)),
            ransom_check: Instant::now() - Duration::from_secs(60),
            app_start: Instant::now(),
            folder_warning: None,
            first_frame: true,
            overlay_collapsed: false,
            scan_choice: ScanChoice::Quick,
            scan_folder: None,
            running_label: String::new(),
            cancelled_at: None,
            last_deep: false,
            selftest: std::env::args().any(|a| a == "--selftest").then(SelfTest::new),
            pending_sched: {
                let args: Vec<String> = std::env::args().collect();
                args.iter()
                    .position(|a| a == "--scheduled-scan")
                    .map(|i| args.get(i + 1).map(|k| k == "deep").unwrap_or(false))
            },
            // Al arrancar, deja la tarea de Windows igual a los ajustes guardados.
            sched_dirty_at: Some(Instant::now() - Duration::from_secs(60)),
            sched_result: Arc::new(Mutex::new(None)),
            quar_selected: std::collections::HashSet::new(),
            excl_ext_input: String::new(),
            threat_filter: 0,
            last_trim: Instant::now(),
            overlay_dismissed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            usb_known: std::collections::HashSet::new(),
            usb_ready: false,
            usb_prompt: None,
            usb_check: Instant::now(),
            pending_scan: {
                let args: Vec<String> = std::env::args().collect();
                args.iter()
                    .position(|a| a == "--scan")
                    .and_then(|i| args.get(i + 1).cloned())
                    .or_else(|| args.iter().find_map(|a| a.strip_prefix("--scan=").map(|s| s.to_string())))
                    .map(PathBuf::from)
            },
            target_scan: None,
            compact_scan: standalone,
            standalone,
            launch_rx: None,
            sha_slot: std::sync::Arc::new(Mutex::new(None)),
            activity_expanded: false,
            rt_scare_until: None,
            adblock_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            adblock_msg: std::sync::Arc::new(Mutex::new(None)),
            adblock_input: String::new(),
            last_clamd_check: Instant::now(),
            usb_drives: Vec::new(),
            usb_hist: crate::usb::history_load(),
            usb_pending: None,
            usb_choice: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
            adblock_allow_open: false,
            adblock_banner: None,
            awaiting_splash,
            game_tick: crate::game::Ticker::new(),
            last_game_active: false,
            usb_deferred_scan: None,
            usb_queue: Vec::new(),
            usb_prompt_next: Vec::new(),
            usb_notready: std::collections::HashMap::new(),
            usb_missing: std::collections::HashMap::new(),
        }
    }

    fn busy(&self) -> bool {
        self.job.is_some() || self.launch_rx.is_some()
    }

    fn open_count(&self) -> usize {
        self.pending
            .iter()
            .filter(|p| p.status == ThreatStatus::Open)
            .count()
    }

    fn show_window(&mut self, ctx: &Context) {
        self.window_visible = true;
        tray::apply_window_icons();
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        tray::native_show_valkorguard_windows();
    }

    fn hide_window(&mut self, ctx: &Context) {
        self.window_visible = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        self.last_trim = Instant::now() - Duration::from_secs(55);
    }

    fn refresh_info(&mut self) {
        self.info = load_info();
        let st = self.effective_tray();
        if let Some(tray) = self.tray.as_mut() {
            tray.set_status(st);
        }
        self.quar = quarantine::load_index();
        self.last_refresh = Instant::now();
    }

    fn merge_threats_from_logs(&mut self, notify: bool) {
        let incoming = threats_from_recent_logs();
        let ignored = quarantine::load_ignored();
        let mut added = 0u32;
        for t in incoming {
            if quarantine::is_quarantined(&t.path) {
                continue;
            }
            if !Path::new(&t.path).is_file() {
                continue;
            }
            if self
                .pending
                .iter()
                .any(|p| p.threat.path.eq_ignore_ascii_case(&t.path))
            {
                continue;
            }
            if ignored
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&t.path))
            {
                continue;
            }
            self.pending.push(PendingThreat {
                threat: t,
                status: ThreatStatus::Open,
                found_at: Local::now().to_rfc3339(),
            });
            added += 1;
        }
        if added > 0 {
            self.auto_handle_threats(notify);
        }
        let added = if added > 0 { self.open_count() as u32 } else { 0 };
        if added > 0 && notify {
            tray::toast(&format!(
                "Se encontraron {} amenaza{}. Ábrelas en Valkorguard para aislarlas o eliminarlas.",
                added,
                if added == 1 { "" } else { "s" }
            ));
            self.tab = Tab::Threats;
            if let Some(tray) = self.tray.as_mut() {
                tray.set_status(TrayStatus::Alert);
            }
        }
    }

    fn start_update_sigs(&mut self) {
        if self.busy() {
            return;
        }
        self.clear_job_view();
        self.push("Actualizando firmas…");
        match start_update() {
            Ok(job) => {
                self.started_at = Some(Instant::now());
                self.job = Some(job);
            }
            Err(e) => {
                self.last_error = Some(e.clone());
                self.push(&e);
            }
        }
    }

    fn maybe_extra_refresh(&mut self) {
        if self.busy() || crate::game::postponing() {
            return;
        }
        if self.last_extra_refresh.map(|t| t.elapsed() < Duration::from_secs(6 * 3600)).unwrap_or(false) {
            return;
        }
        self.last_extra_refresh = Some(Instant::now());
        if crate::settings::load().extra_engine {
            crate::yara::refresh_async(false);
            crate::bazaar::refresh_async(false);
        }
    }

    fn maybe_auto_update(&mut self) {
        self.maybe_extra_refresh();
        let hours = crate::settings::load().auto_update_hours;
        if hours == 0 || self.busy() || !self.info.installed || crate::game::postponing() {
            return;
        }
        if let Some(t) = self.last_auto_update {
            if t.elapsed() < Duration::from_secs(3600) {
                return;
            }
        }
        let due = match self.info.sigs_updated {
            Some(dt) => (Local::now() - dt).num_hours() >= hours as i64,
            None => true,
        };
        if due {
            self.last_auto_update = Some(Instant::now());
            crate::applog("auto-actualización de firmas");
            self.start_update_sigs();
        }
    }

    fn run_selftest(&mut self, ctx: &Context) {
        let Some(mut st) = self.selftest.take() else { return };
        ctx.request_repaint_after(Duration::from_millis(250));
        let t = st.start.elapsed().as_secs_f32();
        let dt = st.last_frame.elapsed().as_millis();
        st.last_frame = Instant::now();
        if t > 2.0 && dt as u128 > st.max_gap_ms {
            st.max_gap_ms = dt;
        }
        let log = |m: &str| crate::applog(&format!("selftest {:>6.1}s  {m}", t));
        let snap = self.scan_snapshot().map(|s| format!("{} vistos={} total={} contando={}", s.headline(), s.seen, s.total, s.counting));
        match st.step {
            0 if t > 1.0 && self.tab != Tab::Scan => {
                self.tab = Tab::Scan;
            }
            0 if t > 8.0 => {
                log("paso 1: análisis rápido");
                self.tab = Tab::Scan;
                self.start_quick_scan();
                st.step = 1;
            }
            1 if t > 35.0 => {
                log(&format!("antes de cancelar: {:?}", snap));
                st.cancel_req = Some(Instant::now());
                self.cancel_job();
                st.step = 2;
            }
            2 => {
                if !self.busy() {
                    let ms = st.cancel_req.map(|c| c.elapsed().as_millis()).unwrap_or(0);
                    log(&format!("cancelado OK en {ms} ms; triste={} max_gap={}ms", self.recently_cancelled(), st.max_gap_ms));
                    self.tab = Tab::Home;
                    st.step = 3;
                    st.mark = Instant::now();
                } else if st.cancel_req.map(|c| c.elapsed() > Duration::from_secs(20)).unwrap_or(false) {
                    log("ERROR: cancelar tardó más de 20 s");
                    st.step = 3;
                    st.mark = Instant::now();
                }
            }
            3 if st.mark.elapsed() > Duration::from_secs(8) => {
                log("paso 2: comandos de bandeja (Abrir)");
                tray::inject_cmd(TrayCmd::Open);
                st.step = 4;
                st.mark = Instant::now();
            }
            4 if st.mark.elapsed() > Duration::from_secs(2) => {
                log(&format!("ventana visible tras Abrir: {}", self.window_visible));
                log("paso 3: análisis profundo largo");
                self.tab = Tab::Settings;
                self.start_deep_scan();
                st.step = 5;
                st.mark = Instant::now();
                st.max_gap_ms = 0;
            }
            5 => {
                let e = st.mark.elapsed().as_secs();
                if e / 10 != st.last_report {
                    st.last_report = e / 10;
                    log(&format!("progreso: {:?} visible={} max_gap={}ms", snap, self.window_visible, st.max_gap_ms));
                }
                if e >= 60 && e < 100 && self.window_visible {
                    log("ocultando ventana para probar la mini ventana");
                    self.hide_window(ctx);
                }
                if e >= 100 && !self.window_visible {
                    log("mostrando ventana de nuevo");
                    self.show_window(ctx);
                }
                if e >= 170 || !self.busy() {
                    log(&format!("fin escaneo largo: {:?} max_gap={}ms", snap, st.max_gap_ms));
                    st.cancel_req = Some(Instant::now());
                    self.cancel_job();
                    st.step = 6;
                }
            }
            6 => {
                if !self.busy() {
                    let ms = st.cancel_req.map(|c| c.elapsed().as_millis()).unwrap_or(0);
                    log(&format!("segundo cancelar OK en {ms} ms; selftest terminado"));
                    self.tab = Tab::Home;
                    return; // selftest done
                }
            }
            _ => {}
        }
        self.selftest = Some(st);
    }

    fn current_logo(&self) -> Option<TextureHandle> {
        if !self.protection_on {
            self.sad.clone().or_else(|| self.logo.clone())
        } else if self.open_count() > 0 || self.ransom_alert.is_some() || self.beh_pending() > 0
            || self.rt_scare_until.map(|t| t.elapsed() < Duration::from_secs(45)).unwrap_or(false)
        {
            self.scared.clone().or_else(|| self.logo.clone())
        } else if self.recently_cancelled() {
            self.sad.clone().or_else(|| self.logo.clone())
        } else {
            self.logo.clone()
        }
    }

    fn recently_cancelled(&self) -> bool {
        !self.busy() && self.cancelled_at.map(|t| t.elapsed() < Duration::from_secs(120)).unwrap_or(false)
    }

    fn set_protection(&mut self, on: bool, off_until: i64, ctx: &Context) {
        let mut st = crate::settings::load();
        st.protection_off_until = if on { 0 } else { off_until };
        let _ = crate::settings::save(&st);
        self.protection_on = on;
        if on {
            crate::applog("protección activada");
            self.restart_realtime(ctx);
            self.push("Protección activada.");
        } else {
            crate::applog("protección desactivada");
            self.realtime = None;
            self.cancel_job();
            self.push("Protección desactivada.");
            self.last_reminder = Instant::now();
        }
        self.sync_tray();
    }

    fn scan_snapshot(&self) -> Option<ScanSnap> {
        let job = self.job.as_ref()?;
        if job.kind != JobKind::Scan {
            return None;
        }
        Some(ScanSnap::from(&job.progress))
    }

    fn ui_scan_overlay(&mut self, ctx: &Context) {
        let Some(snap) = self.scan_snapshot() else {
            self.overlay_collapsed = false;
            self.overlay_dismissed.store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        };
        ctx.request_repaint_after(Duration::from_millis(300));
        let minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        if !self.window_visible || minimized {
            if self.overlay_dismissed.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            self.show_desktop_overlay(ctx);
            return;
        }
        if self.tab == Tab::Home || self.tab == Tab::Scan || (self.tab == Tab::Usb && !snap.usb.is_empty()) {
            return;
        }
        let mut cancel = false;
        let mut open_home = false;
        let collapsed = self.overlay_collapsed;
        let mut toggle_collapse = false;
        egui::Area::new(egui::Id::new("scan-toast"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-24.0, -20.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                Frame::new()
                    .fill(theme::CARD)
                    .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(14))
                    .shadow(egui::epaint::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(90) })
                    .show(ui, |ui| {
                        if collapsed {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(snap.headline()).size(13.5).color(theme::TEXT).strong());
                                ui.add_space(8.0);
                                if small_icon(ui, ico::CARET_UP, "Mostrar detalles") {
                                    toggle_collapse = true;
                                }
                            });
                        } else {
                            ui.set_width(320.0);
                            let (c, o, x) = draw_scan_card(ui, &snap, true);
                            cancel = x;
                            open_home = o;
                            toggle_collapse = c;
                        }
                    });
            });
        if toggle_collapse {
            self.overlay_collapsed = !self.overlay_collapsed;
        }
        if open_home {
            self.tab = Tab::Home;
        }
        if cancel {
            self.cancel_job();
        }
    }

    fn show_desktop_overlay(&mut self, ctx: &Context) {
        if crate::game::silencing() {
            return;
        }
        let Some(job) = self.job.as_ref() else { return };
        let progress = std::sync::Arc::clone(&job.progress);
        let canceller = job.canceller();
        let dismissed = std::sync::Arc::clone(&self.overlay_dismissed);
        let size = Vec2::new(340.0, 156.0);
        let ppp = ctx.pixels_per_point().max(0.5);
        let mut builder = egui::ViewportBuilder::default()
            .with_title("Progreso del análisis")
            .with_inner_size(size)
            .with_decorations(false)
            .with_resizable(false)
            .with_always_on_top()
            .with_taskbar(false);
        if let Some((_l, _t, r, b)) = tray::work_area() {
            let x = r as f32 / ppp - size.x - 16.0;
            let y = b as f32 / ppp - size.y - 16.0;
            builder = builder.with_position([x, y]);
        }
        ctx.show_viewport_deferred(
            egui::ViewportId::from_hash_of("valkorguard-scan-overlay"),
            builder,
            move |ctx, _class| {
                ctx.request_repaint_after(Duration::from_millis(400));
                let snap = ScanSnap::from(&progress);
                egui::CentralPanel::default()
                    .frame(
                        Frame::new()
                            .fill(theme::CARD)
                            .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                            .inner_margin(Margin::same(14)),
                    )
                    .show(ctx, |ui| {
                        let (hide, open, cancel) = draw_scan_card(ui, &snap, false);
                        if cancel {
                            canceller();
                        }
                        if open {
                            tray::request_show();
                            tray::native_show_valkorguard_windows();
                        }
                        if hide {
                            dismissed.store(true, std::sync::atomic::Ordering::Relaxed);
                            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                        }
                    });
            },
        );
    }

    fn sync_tray(&mut self) {
        let status = self.effective_tray();
        let on = self.protection_on;
        let tip = self.tray_tooltip(status);
        let header = self.tray_header();
        let game = crate::game::is_active();
        if let Some(tray) = self.tray.as_mut() {
            tray.set_status(status);
            tray.set_protection_label(on);
            tray.set_header(&header);
            tray.set_game_checked(game);
            tray.set_tooltip_text(&tip);
        }
    }

    fn tray_header(&self) -> String {
        if !self.protection_on {
            "Valkorguard · Protección desactivada".into()
        } else if self.busy() && self.job.as_ref().map(|j| j.kind == JobKind::Scan).unwrap_or(false) {
            "Valkorguard · Analizando…".into()
        } else if self.open_count() > 0 {
            "Valkorguard · Amenaza detectada".into()
        } else if !self.missing_layers().is_empty() {
            "Valkorguard · Protección parcial".into()
        } else {
            "Valkorguard · Protegido".into()
        }
    }

    fn poll_game_mode(&mut self, ctx: &Context) {
        if self.standalone {
            return;
        }
        if !self.game_tick.due() && self.last_game_active == crate::game::is_active() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(900));
        {
            let st = crate::settings::load();
            crate::game::set_options(st.game_silence, st.game_postpone, st.game_lower_prio, st.game_power, st.game_free_ram);
        }
        let changed = crate::game::poll();
        let active = crate::game::is_active();
        if active != self.last_game_active || changed {
            crate::game::apply_effects(active);
            if active && crate::game::wants_free_ram() && !self.busy() {
                clam::stop_clamd_if_idle(Duration::from_secs(0));
            }
            if self.last_game_active && !active {
                crate::applog("modo juego: fin");
                self.flush_game_toasts();
                if let Some((path, label)) = self.usb_deferred_scan.take() {
                    if self.protection_on {
                        self.start_usb_scan(path, &label);
                    }
                }
            } else if !self.last_game_active && active {
                crate::applog("modo juego: activo");
            }
            self.last_game_active = active;
            self.sync_tray();
        }
    }

    fn flush_game_toasts(&mut self) {
        let items = crate::game::take_deferred();
        if items.is_empty() {
            return;
        }
        if items.len() == 1 {
            tray::toast(&items[0]);
        } else {
            tray::toast(&format!(
                "Mientras el modo juego estuvo activo hubo {} avisos. Ábrelos en Valkorguard.",
                items.len()
            ));
        }
        for it in &items {
            self.push(it);
        }
    }

    /// Tooltip de la bandeja: nombre, estado con símbolo y un dato útil.
    fn tray_tooltip(&self, status: TrayStatus) -> String {
        // Windows 11 corta cada línea ~25 caracteres; se mantienen cortas.
        const OK: &str = "\u{2713}";
        const WARN: &str = "\u{26A0}";
        const SPIN: &str = "\u{27F3}";
        let head = format!("Valkorguard · {}", crate::version::DISPLAY);
        if let Some(s) = self.scan_snapshot().filter(|s| s.finished.is_none()) {
            let pct = match s.fraction() {
                Some(f) => format!("{}%", (f * 100.0).floor() as u32),
                None => "…".into(),
            };
            if !s.usb.is_empty() {
                return format!("{head}\n{SPIN} Escaneando USB {}", crate::usb::short_letter(&s.usb));
            }
            return format!("{head}\n{SPIN} Escaneando {pct}");
        }
        let line2 = match status {
            TrayStatus::Off => format!("{WARN} Protección desactivada"),
            TrayStatus::Alert if self.ransom_alert.is_some() => format!("{WARN} Posible ransomware"),
            TrayStatus::Alert if self.open_count() == 0 && self.beh_pending() > 0 => {
                format!("{WARN} Actividad sospechosa")
            }
            TrayStatus::Alert => format!("{WARN} Amenaza detectada"),
            TrayStatus::Warn => format!("{WARN} Protección parcial"),
            _ => format!("{OK} Protección activa"),
        };
        if crate::game::is_active() {
            format!("{head}\n{line2}\nModo juego")
        } else {
            format!("{head}\n{line2}")
        }
    }

    fn restart_realtime(&mut self, ctx: &Context) {
        self.realtime = None;
        if !self.protection_on {
            return;
        }
        let st = crate::settings::load();
        if !st.realtime_on {
            return;
        }
        let folders = crate::settings::effective_watch_folders(&st);
        match crate::realtime::start(folders, ctx.clone()) {
            Ok(rt) => self.realtime = Some(rt),
            Err(e) => crate::applog(&format!("tiempo real: no se pudo iniciar: {e}")),
        }
    }

    fn poll_realtime(&mut self) {
        let mut threats: Vec<(crate::clam::Threat, bool)> = Vec::new();
        let mut clean: Vec<String> = Vec::new();
        if let Some(rt) = &self.realtime {
            while let Ok(ev) = rt.rx.try_recv() {
                match ev {
                    crate::realtime::RtEvent::Threat { threat, download } => threats.push((threat, download)),
                    crate::realtime::RtEvent::Scanned(n) => self.rt_checked += n as u64,
                    crate::realtime::RtEvent::CleanDownload { name } => clean.push(name),
                }
            }
        }
        let toast_clean = crate::settings::load().download_toast;
        for name in clean {
            let line = format!("Descarga analizada: {name}");
            self.push(&line);
            if toast_clean {
                tray::toast(&format!("Descarga segura · {name} ✓"));
            }
        }
        let any = !threats.is_empty();
        let mut any_download = false;
        for (t, download) in threats {
            any_download |= download;
            let tag = if download { "Descarga" } else { "tiempo real" };
            let name = Path::new(&t.path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| t.path.clone());
            self.push(&format!("AMENAZA ({tag}): {} — {}", friendly_threat(&t.virus).0, t.path));
            if !self.pending.iter().any(|p| p.threat.path.eq_ignore_ascii_case(&t.path)) {
                self.pending.insert(0, PendingThreat { threat: t, status: ThreatStatus::Open, found_at: Local::now().to_rfc3339(), });
            }
            let _ = name;
        }
        if any {
            self.rt_scare_until = Some(Instant::now());
            self.auto_handle_threats(true);
            if any_download {
                let aq = crate::settings::load().auto_quarantine;
                // Recorre las amenazas recién vistas en activity is hard; usamos pending reciente.
                let mut shown = 0usize;
                for p in &self.pending {
                    let is_dl = Path::new(&p.threat.path).components().any(|c| {
                        let s = c.as_os_str().to_string_lossy().to_ascii_lowercase();
                        s == "downloads" || s == "descargas"
                    });
                    if !is_dl { continue; }
                    let fname = Path::new(&p.threat.path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let threat = friendly_threat(&p.threat.virus).0;
                    let tail = if matches!(p.status, ThreatStatus::Quarantined) || aq { "En cuarentena" } else { "Revisa Amenazas" };
                    tray::toast(&format!("{threat} · {fname} · {tail}"));
                    shown += 1;
                    if shown >= 3 { break; }
                }
                if shown == 0 {
                    tray::toast("Amenaza en una descarga · En cuarentena");
                }
            } else if self.open_count() > 0 {
                tray::toast("Valkorguard detectó una amenaza. Ábrela para decidir qué hacer.");
                self.tab = Tab::Threats;
            }
        }
    }

    fn adblock_go(&self, work: impl FnOnce() -> Result<String, String> + Send + 'static) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.adblock_busy.load(SeqCst) {
            return;
        }
        self.adblock_busy.store(true, SeqCst);
        let slot = std::sync::Arc::clone(&self.adblock_msg);
        let _ = std::thread::Builder::new().name("adblock".into()).spawn(move || {
            let r = work();
            if let Ok(mut g) = slot.lock() {
                *g = Some(r);
            }
        });
    }

    fn poll_adblock(&mut self, ctx: &Context) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.adblock_busy.load(SeqCst) {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        let msg = self.adblock_msg.lock().ok().and_then(|mut g| g.take());
        if let Some(r) = msg {
            self.adblock_busy.store(false, SeqCst);
            match r {
                Ok(s) if s.is_empty() => {}
                Ok(s) => {
                    self.push(&s);
                    self.status_message = s.clone();
                    self.last_error = None;
                    if crate::adblock::is_auto_off(&s) {
                        self.adblock_banner = Some((false, s.clone()));
                        tray::toast(&s);
                    }
                }
                Err(e) => {
                    let e = crate::adblock::friendly_apply_error(&e);
                    if crate::adblock::is_auto_off(&e) {
                        self.last_error = None;
                        self.status_message = e.clone();
                        self.adblock_banner = Some((false, e.clone()));
                        self.push(&e);
                        tray::toast(&e);
                    } else if e.contains("HostsFileHijack") {
                        self.last_error = None;
                        self.adblock_banner = Some((true, e.clone()));
                        self.push(&format!("Bloqueo de anuncios: {e}"));
                    } else {
                        self.last_error = Some(e.clone());
                        self.push(&format!("Bloqueo de anuncios: {e}"));
                    }
                }
            }
        }
    }

    fn ui_adblock(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering::SeqCst;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Bloqueo de anuncios").size(26.0).color(theme::TEXT).strong());
            ui.add_space(6.0);
            alpha_pill(ui);
        });
        ui.label(RichText::new("Bloquea anuncios y rastreadores en todo el PC").size(13.0).color(theme::MUTED));
        ui.add_space(16.0);
        let mut st = crate::settings::load();
        let (on_disk, live_count) = crate::adblock::live_status();
        let meta = crate::adblock::load_state();
        let count = if live_count > 0 { live_count } else { meta.count };
        let busy = self.adblock_busy.load(SeqCst);
        if !busy && on_disk != st.adblock_on {
            let _ = crate::settings::patch(|s| s.adblock_on = on_disk);
            st.adblock_on = on_disk;
        }
        let active = on_disk;
        let mut enable = false;
        let mut disable = false;
        let mut refresh = false;
        let uac_tip = "Windows pedirá permiso de administrador para cambiar el DNS.";

        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let mut on = active;
                let resp = toggle_switch(ui, &mut on).on_hover_text(uac_tip);
                if resp.changed() && !busy {
                    if on { enable = true; } else { disable = true; }
                }
                ui.add_space(10.0);
                let (text, col) = if busy {
                    let prog = crate::adblock::progress();
                    let s = if prog.is_empty() { "Aplicando cambios…".to_string() } else { prog };
                    (s, theme::ACCENT)
                } else if active {
                    let mut s = String::from("Activo");
                    if crate::dnsfilter::is_active() {
                        s.push_str(" · filtro de DNS");
                    }
                    if count > 0 {
                        s.push_str(&format!(" · {} dominios extra", format_number(count)));
                    }
                    (s, theme::GREEN)
                } else {
                    ("Desactivado".to_string(), theme::MUTED)
                };
                ui.label(RichText::new(text).size(15.5).color(col).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if busy {
                        ui.add(egui::Spinner::new().size(18.0));
                    } else {
                        if plain_btn_tip(ui, "Actualizar listas", false, active, uac_tip) {
                            refresh = true;
                        }
                        ui.add_space(4.0);
                        if plain_btn(ui, "Permitidos", self.adblock_allow_open, true) {
                            self.adblock_allow_open = !self.adblock_allow_open;
                        }
                    }
                });
            });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new("Si tu navegador tiene «DNS seguro» activado, ignora este filtro y los anuncios seguirán apareciendo.")
                    .size(12.0)
                    .color(theme::DIM),
            );
            if link_btn(ui, if self.adblock_tip_open { "Ocultar" } else { "Cómo desactivarlo" }) {
                self.adblock_tip_open = !self.adblock_tip_open;
            }
        });
        if self.adblock_tip_open {
            ui.add_space(4.0);
            ui.add(egui::Label::new(
                RichText::new("Chrome y Edge: Configuración → Privacidad y seguridad → Seguridad → «Usar DNS seguro» → desactívalo o elige «con tu proveedor de servicios actual».  Firefox: Configuración → Privacidad y seguridad → «DNS sobre HTTPS» → Desactivado.")
                    .size(12.0)
                    .color(theme::MUTED),
            ).wrap());
        }

        // Avisos solo cuando corresponden.
        if let Some((defender, msg)) = self.adblock_banner.clone() {
            ui.add_space(10.0);
            let col = if defender { theme::RED } else { theme::AMBER };
            egui::Frame::new()
                .fill(col.gamma_multiply(0.12))
                .stroke(Stroke::new(1.0, col.gamma_multiply(0.45)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.add(egui::Label::new(RichText::new(msg).size(13.5).color(theme::TEXT)).wrap());
                });
        } else if let Some(err) = &self.last_error {
            if self.tab == Tab::Adblock {
                ui.add_space(10.0);
                ui.add(egui::Label::new(RichText::new(err).size(13.0).color(theme::RED)).wrap());
            }
        }

        // Categorías extra, en una sola fila compacta.
        ui.add_space(12.0);
        let mut extras_changed = false;
        theme::card().inner_margin(egui::Margin::symmetric(16, 10)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Categorías extra").size(13.5).color(theme::MUTED));
                ui.add_space(8.0);
                for ex in crate::adblock::EXTRAS {
                    let mut on = st.adblock_extras.iter().any(|x| x.eq_ignore_ascii_case(ex.id));
                    if ui.checkbox(&mut on, RichText::new(ex.label).size(13.0)).changed() {
                        if on {
                            if !st.adblock_extras.iter().any(|x| x.eq_ignore_ascii_case(ex.id)) {
                                st.adblock_extras.push(ex.id.to_string());
                            }
                        } else {
                            st.adblock_extras.retain(|x| !x.eq_ignore_ascii_case(ex.id));
                        }
                        extras_changed = true;
                    }
                }
            });
        });
        if extras_changed {
            let extras = st.adblock_extras.clone();
            let _ = crate::settings::patch(|s| s.adblock_extras = extras.clone());
            if crate::settings::load().adblock_on && !busy {
                refresh = true;
            }
        }

        // Lista de permitidos (se abre con el botón).
        let mut add = false;
        let mut remove: Option<String> = None;
        if self.adblock_allow_open {
            ui.add_space(8.0);
            theme::card().inner_margin(egui::Margin::symmetric(16, 10)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let te = egui::TextEdit::singleline(&mut self.adblock_input)
                        .hint_text("dominio.com")
                        .desired_width(280.0);
                    let resp = ui.add(te);
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        add = true;
                    }
                    if plain_btn(ui, "Agregar", true, !self.adblock_input.trim().is_empty() && !busy) {
                        add = true;
                    }
                });
                ui.add_space(6.0);
                if st.adblock_allow.is_empty() {
                    ui.label(RichText::new("Ningún sitio permitido.").size(12.5).color(theme::DIM));
                } else {
                    ui.horizontal_wrapped(|ui| {
                        for d in &st.adblock_allow {
                            egui::Frame::new()
                                .fill(theme::BTN)
                                .corner_radius(CornerRadius::same(10))
                                .inner_margin(egui::Margin::symmetric(10, 3))
                                .show(ui, |ui| {
                                    ui.label(RichText::new(d).size(12.5).color(theme::TEXT));
                                    if link_btn(ui, "×") {
                                        remove = Some(d.clone());
                                    }
                                });
                        }
                    });
                }
            });
        }
        let mut allow_changed = false;
        if add {
            if let Some(d) = crate::adblock::normalize_domain(&self.adblock_input) {
                if !st.adblock_allow.iter().any(|x| x == &d) {
                    st.adblock_allow.push(d);
                    st.adblock_allow.sort();
                    allow_changed = true;
                }
                self.adblock_input.clear();
            } else {
                self.last_error = Some("Escribe un dominio válido, por ejemplo ejemplo.com.".into());
            }
        }
        if let Some(d) = remove {
            st.adblock_allow.retain(|x| x != &d);
            allow_changed = true;
        }
        if allow_changed {
            let allow = st.adblock_allow.clone();
            let _ = crate::settings::patch(|s| s.adblock_allow = allow);
            if crate::settings::load().adblock_on && !busy {
                refresh = true;
            }
        }

        if enable {
            self.adblock_banner = None;
            let s = crate::settings::load();
            let allow = s.adblock_allow.clone();
            let extras = s.adblock_extras.clone();
            self.adblock_go(move || crate::adblock::enable(&allow, &extras));
        }
        if disable {
            self.adblock_banner = None;
            self.adblock_go(|| {
                crate::adblock::disable()?;
                Ok("Bloqueo de anuncios desactivado.".into())
            });
        }
        if refresh {
            self.adblock_banner = None;
            let s = crate::settings::load();
            let allow = s.adblock_allow.clone();
            let extras = s.adblock_extras.clone();
            self.adblock_go(move || crate::adblock::refresh(&allow, &extras));
        }

        ui.add_space(16.0);
        if link_btn(ui, "Restaurar hosts original") && !busy {
            self.adblock_banner = None;
            self.adblock_go(|| {
                crate::adblock::restore_original()?;
                Ok("Se restauró el archivo hosts original.".into())
            });
        }
        ui.label(RichText::new("Vuelve al archivo hosts de Windows si alguna página no carga bien.").size(12.0).color(theme::DIM));
    }

    fn poll_scan_request(&mut self, ctx: &Context) {
        if !self.standalone {
            if let Some(p) = tray::take_scan_request() {
                self.pending_scan = Some(p);
            }
        }
        let Some(p) = self.pending_scan.clone() else { return };
        if self.busy() || self.launch_rx.is_some() {
            return;
        }
        if (!self.protection_on && !self.standalone) || !self.info.installed {
            return;
        }
        self.pending_scan = None;
        if let Some((pp, lab)) = self.usb_pending.take() {
            if pp == p {
                self.start_usb_scan(p, &lab);
                return;
            }
        }
        if let Some(d) = crate::usb::removable_drives().into_iter().find(|d| {
            let a = d.path.canonicalize().ok();
            let b = p.canonicalize().ok();
            a.is_some() && a == b
        }) {
            let label = crate::usb::letter_label(&d);
            self.start_usb_scan(p, &label);
            self.tab = Tab::Usb;
            return;
        }
        if !p.is_file() && !p.is_dir() {
            self.last_error = Some(format!("No se encontró el archivo o la carpeta:\n{}", p.display()));
            self.tab = Tab::Scan;
            self.show_window(ctx);
            return;
        }
        self.start_focused_scan(p, true, ctx);
    }

    fn start_focused_scan(&mut self, path: PathBuf, compact: bool, ctx: &Context) {
        if self.busy() || self.launch_rx.is_some() {
            self.pending_scan = Some(path);
            return;
        }
        let is_dir = path.is_dir();
        if is_dir {
            self.scan_folder = Some(path.clone());
            self.scan_choice = ScanChoice::Folder;
        }
        self.target_scan = Some(TargetScan::Running {
            path: path.clone(),
            is_dir,
        });
        self.tab = Tab::Scan;
        let was_hidden = !self.window_visible;
        if !self.standalone {
            self.show_window(ctx);
        }
        if (compact || was_hidden) && !self.standalone {
            self.compact_scan = true;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(620.0, 700.0)));
        }
        let label = if is_dir {
            "Análisis de carpeta"
        } else {
            "Análisis de archivo"
        };
        self.start_scan_targets(vec![path], label, clam::ScanProfile::Standard);
    }

    fn close_focused_scan(&mut self, ctx: &Context, go_home: bool) {
        if self.standalone {
            self.quit = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }
        self.target_scan = None;
        if self.compact_scan {
            self.compact_scan = false;
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(Vec2::new(1100.0, 700.0)));
        }
        if go_home {
            self.tab = Tab::Home;
        }
    }

    fn poll_usb(&mut self, ctx: &Context) {
        // Pase lo que pase con la ventana, vuelve a revisar en pocos segundos.
        ctx.request_repaint_after(Duration::from_secs(2));
        self.drain_usb_queue();
        if self.usb_check.elapsed() < Duration::from_millis(1800) {
            return;
        }
        self.usb_check = Instant::now();
        let (drives, notready) = crate::usb::removable_drives_ex();
        self.usb_drives = drives.clone();
        if !self.usb_ready {
            self.usb_known = drives.iter().map(|d| d.id.clone()).collect();
            self.usb_ready = true;
            for d in &drives {
                let label = crate::usb::letter_label(d);
                crate::applog(&format!("usb: ya estaba conectada al iniciar {label}"));
                self.push(&format!("USB {label} ya estaba conectada al iniciar; no se analiza sola. Usa Escanear ahora en USB."));
            }
            return;
        }
        let st = crate::settings::load();

        // Unidades que Windows presenta pero aún no responden: avisar y reintentar solas.
        for l in &notready {
            let known = self.usb_notready.contains_key(l);
            if !known {
                self.usb_notready.insert(*l, (Instant::now(), false));
                crate::applog(&format!("usb: {l}: detectada, aún no lista; se reintenta"));
                self.push(&format!("USB {l}: detectado. La unidad aún no está lista; reintentando…"));
            } else if let Some((t0, warned)) = self.usb_notready.get_mut(l) {
                if !*warned && t0.elapsed() > Duration::from_secs(60) {
                    *warned = true;
                    crate::applog(&format!("usb: {l}: no respondió en 60 s"));
                    self.push(&format!("USB {l}: la unidad no responde (¿sin formato o dañada?). Sigo intentando."));
                }
            }
        }
        self.usb_notready.retain(|l, _| notready.contains(l));

        // Una unidad que desaparece un solo ciclo (parpadeo de Windows) no cuenta como retirada.
        let current: std::collections::HashSet<String> = drives.iter().map(|d| d.id.clone()).collect();
        let mut keep: std::collections::HashSet<String> = current.clone();
        for id in self.usb_known.iter() {
            if !current.contains(id) {
                let n = self.usb_missing.entry(id.clone()).or_insert(0);
                *n += 1;
                if *n < 3 {
                    keep.insert(id.clone());
                }
            }
        }
        self.usb_missing.retain(|id, _| !current.contains(id) && keep.contains(id));
        if self.usb_prompt.as_ref().map(|p| !keep.contains(&p.id)).unwrap_or(false) {
            self.usb_prompt = None;
        }
        self.usb_prompt_next.retain(|p| keep.contains(&p.id));
        if self.usb_prompt.is_none() && !self.usb_prompt_next.is_empty() {
            self.usb_prompt = Some(self.usb_prompt_next.remove(0));
        }
        let new: Vec<_> = drives.into_iter().filter(|d| !self.usb_known.contains(&d.id)).collect();
        self.usb_known = keep;

        for d in new {
            let label = crate::usb::letter_label(&d);
            crate::applog(&format!("usb: detectado {label} ({})", d.id));
            if !st.usb_scan {
                tray::toast(&format!("USB detectado · {label}"));
                self.push(&format!("USB detectado: {label}. El análisis automático de USB está desactivado."));
                continue;
            }
            if self.protection_on {
                let flags = crate::usb::inspect_root(&d.path);
                let had_flags = !flags.is_empty();
                for t in flags {
                    self.push(&format!("USB: {} — {}", friendly_threat(&t.virus).0, t.path));
                    if !self.pending.iter().any(|p| p.threat.path.eq_ignore_ascii_case(&t.path)) {
                        self.pending.insert(0, PendingThreat { threat: t, status: ThreatStatus::Open, found_at: Local::now().to_rfc3339() });
                    }
                }
                if had_flags {
                    self.auto_handle_threats(true);
                }
            }
            if !self.protection_on {
                tray::toast(&format!("USB detectado · {label} · protección en pausa"));
                self.push(&format!("USB detectado: {label}. La protección está en pausa; se analizará al reanudarla."));
                self.queue_usb(d.path, &label, false);
            } else if crate::game::postponing() {
                tray::toast(&format!("USB detectado · {label}"));
                if st.usb_ask {
                    self.push(&format!("USB detectado: {label}. Modo juego activo; te preguntaré al salir."));
                    self.offer_usb_prompt(d);
                } else {
                    self.push(&format!("USB detectado: {label}. Modo juego activo; se analizará al salir."));
                    self.queue_usb(d.path, &label, false);
                }
            } else if st.usb_ask {
                tray::toast(&format!("USB detectado · {label} · ¿Escanear?"));
                self.push(&format!("USB detectado: {label}. Esperando confirmación."));
                self.offer_usb_prompt(d);
            } else {
                tray::toast(&format!("USB detectado · {label} · Escaneando…"));
                self.push(&format!("USB detectado: {label}. Analizando…"));
                self.start_usb_scan(d.path, &label);
            }
        }
        self.drain_usb_queue();
    }

    fn offer_usb_prompt(&mut self, d: crate::usb::Drive) {
        if self.usb_prompt.is_none() {
            self.usb_prompt = Some(d);
        } else if !self.usb_prompt_next.iter().any(|x| x.id == d.id) {
            self.usb_prompt_next.push(d);
        }
    }

    fn queue_usb(&mut self, path: PathBuf, label: &str, full: bool) {
        if !self.usb_queue.iter().any(|(p, _, _)| *p == path) {
            self.usb_queue.push((path, label.to_string(), full));
        }
    }

    /// Arranca el siguiente análisis de USB en espera cuando ya se puede.
    fn drain_usb_queue(&mut self) {
        if self.usb_queue.is_empty() {
            return;
        }
        self.usb_queue.retain(|(p, _, _)| p.exists());
        if self.usb_queue.is_empty() || !self.protection_on || crate::game::postponing() || self.busy() {
            return;
        }
        let (p, l, full) = self.usb_queue.remove(0);
        self.push(&format!("USB {l}: empieza el análisis."));
        self.start_usb_scan_mode(p, &l, full);
    }

    fn start_usb_scan(&mut self, path: PathBuf, label: &str) {
        self.start_usb_scan_mode(path, label, false);
    }

    fn start_usb_scan_mode(&mut self, path: PathBuf, label: &str, full: bool) {
        if self.busy() {
            self.push(&format!("USB {label}: se analizará cuando termine el análisis en curso."));
            self.queue_usb(path, label, full);
            return;
        }
        crate::usb::set_active(Some(label.to_string()));
        let profile = if full { clam::ScanProfile::UsbFull } else { clam::ScanProfile::Usb };
        self.start_scan_targets(vec![path], &format!("Análisis de USB {label}"), profile);
        if self.job.is_none() && self.launch_rx.is_none() {
            crate::usb::set_active(None);
        }
    }

    fn ui_usb(&mut self, ui: &mut Ui) {
        self.ui_page_title(ui, "USB", "Análisis automático de unidades extraíbles");
        if crate::usb::active().is_some() && self.scan_snapshot().is_none() && (self.launch_rx.is_some() || self.job.is_some()) {
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(18.0));
                    ui.add_space(8.0);
                    ui.label(RichText::new("Preparando motor…").size(15.0).color(theme::TEXT).strong());
                });
                ui.add_space(4.0);
                ui.label(RichText::new("Cargando el motor de análisis. El escaneo empieza en cuanto esté listo.").size(13.0).color(theme::MUTED));
            });
            ui.add_space(16.0);
        } else if let (Some(_), Some(snap)) = (crate::usb::active(), self.scan_snapshot()) {
            let (mut open, mut cancel) = (false, false);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let (_hide, o, x) = draw_scan_card(ui, &snap, true);
                open = o;
                cancel = x;
            });
            ui.add_space(16.0);
            if open {
                self.tab = Tab::Home;
            }
            if cancel {
                self.cancel_job();
            }
        }
        let mut st = crate::settings::load();
        let mut dirty = false;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("Analizar al conectar").size(15.0).color(theme::TEXT).strong());
                    ui.label(RichText::new("Revisa cada unidad nueva en cuanto se conecta").size(12.5).color(theme::MUTED));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut on = st.usb_scan;
                    if toggle_switch(ui, &mut on).changed() {
                        st.usb_scan = on;
                        dirty = true;
                    }
                });
            });
            ui.add_space(10.0);
            divider(ui);
            ui.add_space(10.0);
            ui.add_enabled_ui(st.usb_scan, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Preguntar antes de analizar").size(15.0).color(theme::TEXT).strong());
                        ui.label(RichText::new("Si está apagado, el análisis empieza solo").size(12.5).color(theme::MUTED));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let mut on = st.usb_ask;
                        if toggle_switch(ui, &mut on).changed() {
                            st.usb_ask = on;
                            dirty = true;
                        }
                    });
                });
            });
        });
        if dirty {
            let _ = crate::settings::save(&st);
        }
        ui.add_space(20.0);

        ui.label(RichText::new("Unidades conectadas").size(15.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        let mut scan: Option<crate::usb::Drive> = None;
        let mut scan_full: Option<crate::usb::Drive> = None;
        let can_scan = self.protection_on && !self.busy() && self.info.installed;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if self.usb_drives.is_empty() {
                ui.label(RichText::new("No hay unidades USB conectadas.").size(13.5).color(theme::DIM));
            }
            let n = self.usb_drives.len();
            for (i, d) in self.usb_drives.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(ico::USB).size(18.0).color(theme::MUTED));
                    ui.add_space(6.0);
                    ui.label(RichText::new(crate::usb::letter_label(d)).size(14.5).color(theme::TEXT));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let scanning_this = crate::usb::active()
                            .map(|a| a.starts_with(&format!("{}:", d.letter)))
                            .unwrap_or(false)
                            && (self.job.is_some() || self.launch_rx.is_some());
                        if scanning_this {
                            ui.label(RichText::new("Escaneando…").size(13.5).color(theme::ACCENT));
                            ui.add(egui::Spinner::new().size(16.0));
                        } else {
                            if plain_btn(ui, "Escanear ahora", true, can_scan) {
                                scan = Some(d.clone());
                            }
                            ui.add_space(6.0);
                            if plain_btn(ui, "Analizar todo (incluye multimedia)", false, can_scan) {
                                scan_full = Some(d.clone());
                            }
                        }
                    });
                });
                if i + 1 < n {
                    ui.add_space(8.0);
                    divider(ui);
                    ui.add_space(8.0);
                }
            }
        });
        ui.add_space(20.0);

        ui.label(RichText::new("Historial").size(15.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        let hist: Vec<crate::usb::HistEntry> = self.usb_hist.iter().rev().take(8).cloned().collect();
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if hist.is_empty() {
                ui.label(RichText::new("Todavía no se ha analizado ninguna unidad.").size(13.5).color(theme::DIM));
            }
            let n = hist.len();
            for (i, e) in hist.iter().enumerate() {
                ui.horizontal(|ui| {
                    let (icon, col) = if e.ok { (ico::CHECK_CIRCLE, theme::GREEN) } else { (ico::WARNING, theme::RED) };
                    ui.label(RichText::new(icon).size(14.0).color(col));
                    ui.add(egui::Label::new(RichText::new(&e.text).size(13.0).color(theme::TEXT)).wrap());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(short_ago(&e.when)).size(12.0).color(theme::DIM));
                    });
                });
                if i + 1 < n {
                    ui.add_space(6.0);
                }
            }
        });
        if let Some(d) = scan {
            let label = crate::usb::letter_label(&d);
            self.push(&format!("Análisis de USB {label} iniciado."));
            self.start_usb_scan(d.path, &label);
            self.tab = Tab::Scan;
        } else if let Some(d) = scan_full {
            let label = crate::usb::letter_label(&d);
            self.push(&format!("Análisis completo de USB {label} (incluye multimedia) iniciado."));
            self.start_usb_scan_mode(d.path, &label, true);
            self.tab = Tab::Scan;
        }
    }

    fn finish_usb_scan(&mut self, lab: &str, cancelled: bool, secs: u64, skipped: u64, large: u64) {
        crate::usb::set_active(None);
        let l = crate::usb::short_letter(lab);
        let dur = if secs >= 60 { format!("{} min {} s", secs / 60, secs % 60) } else { format!("{secs} s") };
        let (ok, text) = if cancelled {
            (false, format!("USB {l} análisis cancelado"))
        } else if self.threats_found > 0 {
            let n = self.threats_found;
            let tail = if crate::settings::load().auto_quarantine { "En cuarentena" } else { "Revisa Amenazas" };
            (false, format!("USB {l} {n} amenaza{} · {tail}", if n == 1 { "" } else { "s" }))
        } else if skipped > 0 {
            (true, format!("USB {l} limpio · {} archivos · {} · {dur}", format_number(self.files_seen), omit_text(skipped, large)))
        } else {
            (true, format!("USB {l} limpio · {} archivos · {dur}", format_number(self.files_seen)))
        };
        if !cancelled {
            tray::toast(&text);
        }
        self.push(&text);
        self.usb_hist.push(crate::usb::HistEntry { when: Local::now().to_rfc3339(), ok, text });
        let n = self.usb_hist.len();
        if n > 30 {
            self.usb_hist.drain(0..n - 30);
        }
        crate::usb::history_save(&self.usb_hist);
    }

    /// Tarjeta "USB detectado" con Escanear / Ignorar (flotante si la ventana está oculta).
    fn ui_usb_prompt_overlay(&mut self, ctx: &Context) {
        use std::sync::atomic::Ordering::SeqCst;
        if crate::game::silencing() {
            return;
        }
        let Some(d) = self.usb_prompt.clone() else { return };
        let label = crate::usb::letter_label(&d);
        match self.usb_choice.swap(0, SeqCst) {
            1 => {
                self.usb_prompt = None;
                self.push(&format!("Análisis de USB {label} iniciado."));
                self.start_usb_scan(d.path, &label);
                return;
            }
            2 => {
                self.usb_prompt = None;
                self.push(&format!("USB {label}: análisis omitido."));
                return;
            }
            _ => {}
        }
        let minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        let can = self.protection_on && self.info.installed;
        if !self.window_visible || minimized {
            let choice = std::sync::Arc::clone(&self.usb_choice);
            let size = Vec2::new(340.0, 150.0);
            let ppp = ctx.pixels_per_point().max(0.5);
            let mut builder = egui::ViewportBuilder::default()
                .with_title("USB detectado")
                .with_inner_size(size)
                .with_decorations(false)
                .with_resizable(false)
                .with_always_on_top()
                .with_taskbar(false);
            if let Some((_l, _t, r, b)) = tray::work_area() {
                builder = builder.with_position([r as f32 / ppp - size.x - 16.0, b as f32 / ppp - size.y - 16.0]);
            }
            ctx.show_viewport_deferred(
                egui::ViewportId::from_hash_of("valkorguard-usb-prompt"),
                builder,
                move |ctx, _class| {
                    egui::CentralPanel::default()
                        .frame(
                            Frame::new()
                                .fill(theme::CARD)
                                .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                                .inner_margin(Margin::same(14)),
                        )
                        .show(ctx, |ui| usb_prompt_body(ui, &label, can, &choice));
                },
            );
        } else {
            let choice = std::sync::Arc::clone(&self.usb_choice);
            egui::Area::new(egui::Id::new("usb-prompt"))
                .anchor(egui::Align2::RIGHT_BOTTOM, [-24.0, -20.0])
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(theme::CARD)
                        .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::same(14))
                        .shadow(egui::epaint::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(90) })
                        .show(ui, |ui| {
                            ui.set_width(320.0);
                            usb_prompt_body(ui, &label, can, &choice);
                        });
                });
        }
    }

    fn tick_protection(&mut self, ctx: &Context) {
        if !self.protection_on {
            let st = crate::settings::load();
            if crate::settings::protection_enabled(&st) {
                self.set_protection(true, 0, ctx);
                tray::toast("La protección de Valkorguard se volvió a activar.");
            } else if self.last_reminder.elapsed() > Duration::from_secs(30 * 60) {
                self.last_reminder = Instant::now();
                tray::toast("La protección de Valkorguard sigue desactivada.");
            }
            ctx.request_repaint_after(Duration::from_secs(30));
        }
    }

    fn ui_confirm_off(&mut self, ctx: &Context) {
        let mut choice: Option<i64> = None;
        let mut cancel = false;
        egui::Window::new("Desactivar protección")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(420.0);
                ui.label(
                    RichText::new(format!("{}  Tu PC quedará sin protección en tiempo real", ico::WARNING))
                        .size(16.0)
                        .color(theme::RED)
                        .strong(),
                );
                ui.add_space(6.0);
                ui.label(RichText::new("Los archivos nuevos no se revisarán hasta que vuelvas a activarla. ¿Por cuánto tiempo?").size(14.0).color(theme::TEXT));
                ui.add_space(12.0);
                let now = Local::now().timestamp();
                for (label, val) in [
                    ("15 minutos", now + 15 * 60),
                    ("1 hora", now + 3600),
                    ("Hasta reiniciar Valkorguard", -2),
                    ("Hasta que la active", -1),
                ] {
                    if action_btn(ui, ico::POWER, label, false, true, None) {
                        choice = Some(val);
                    }
                    ui.add_space(6.0);
                }
                ui.add_space(6.0);
                if link_btn(ui, "Cancelar") {
                    cancel = true;
                }
            });
        if let Some(v) = choice {
            self.confirm_off = false;
            self.set_protection(false, v, ctx);
        } else if cancel {
            self.confirm_off = false;
        }
    }

    fn start_pc_scan(&mut self) {
        self.start_quick_scan();
    }

    fn start_quick_scan(&mut self) {
        if !self.protection_on {
            self.last_error = Some("La protección está desactivada. Actívala para analizar.".into());
            return;
        }
        self.scan_deep = false;
        self.start_scan_targets(clam::quick_scan_targets(), "Análisis rápido", clam::ScanProfile::Quick);
    }

    fn start_deep_scan(&mut self) {
        if !self.protection_on {
            self.last_error = Some("La protección está desactivada. Actívala para analizar.".into());
            return;
        }
        self.scan_deep = true;
        self.start_scan_targets(clam::deep_scan_targets(), "Análisis profundo", clam::ScanProfile::Deep);
    }

    fn start_folder_scan(&mut self) {
        if self.busy() {
            return;
        }
        if let Some(folder) = rfd::FileDialog::new()
            .set_title("Elegir carpeta para escanear")
            .pick_folder()
        {
            self.start_scan_targets(vec![folder], "Escanear carpeta", clam::ScanProfile::Standard);
        }
    }

    fn finish_focused_scan(&mut self, cancelled: bool, elapsed: Duration) {
        let Some(TargetScan::Running { path, is_dir }) = self.target_scan.take() else {
            return;
        };
        let size = if !is_dir {
            path.metadata().ok().map(|m| m.len())
        } else {
            None
        };
        let want_sha = !is_dir && size.unwrap_or(u64::MAX) <= 80 * 1024 * 1024;
        if want_sha {
            let slot = std::sync::Arc::clone(&self.sha_slot);
            let p2 = path.clone();
            let _ = std::thread::Builder::new().name("sha256".into()).spawn(move || {
                let h = sha256_file(&p2);
                if let Ok(mut g) = slot.lock() {
                    *g = Some((p2, h));
                }
            });
        }
        let root = path.clone();
        let threats: Vec<(String, String, bool)> = self
            .pending
            .iter()
            .filter(|p| {
                let tp = Path::new(&p.threat.path);
                tp == root || tp.starts_with(&root)
            })
            .map(|p| {
                (
                    friendly_threat(&p.threat.virus).0.to_string(),
                    p.threat.path.clone(),
                    matches!(p.status, ThreatStatus::Quarantined),
                )
            })
            .collect();
        self.target_scan = Some(TargetScan::Done(TargetResult {
            kind: file_kind(&path, is_dir),
            path,
            is_dir,
            size,
            sha256: None,
            sha_pending: want_sha,
            cancelled,
            files: self.files_seen,
            duration: elapsed,
            when: Local::now(),
            threats,
        }));
        self.tab = Tab::Scan;
    }

    fn start_scan_targets(&mut self, targets: Vec<PathBuf>, label: &str, profile: clam::ScanProfile) {

        if self.busy() || self.launch_rx.is_some() {
            return;
        }
        if targets.is_empty() {
            self.last_error = Some("No hay carpetas para escanear.".into());
            return;
        }
        self.running_label = label.to_string();
        self.clear_job_view();
        let list = targets
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let _ = &list;
        self.push(&if targets.len() == 1 {
            format!("{label} iniciado: {}", targets[0].display())
        } else {
            format!("{label} iniciado ({} ubicaciones).", targets.len())
        });
        let deep = std::mem::take(&mut self.scan_deep);
        self.last_deep = deep;
        let focused = matches!(self.target_scan, Some(TargetScan::Running { .. }))
            || (targets.len() == 1 && targets[0].is_file());
        if focused && !deep && profile != clam::ScanProfile::Quick {
            // Conectar o arrancar el motor puede tardar: nunca en el hilo de la interfaz.
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = std::thread::Builder::new().name("scan-launch".into()).spawn(move || {
                let _ = tx.send(clam::start_targeted_scan(targets));
            });
            self.launch_rx = Some(rx);
            return;
        }
        // ensure_clamd puede tardar ~8 s en frío: nunca en el hilo de la interfaz.
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().name("scan-launch".into()).spawn(move || {
            let _ = tx.send(clam::start_scan_profile(targets, profile));
        });
        self.launch_rx = Some(rx);
    }

    fn poll_launch(&mut self, ctx: &Context) {
        if let Some(rx) = &self.launch_rx {
            match rx.try_recv() {
                Ok(started) => {
                    self.launch_rx = None;
                    self.attach_started(started);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(60));
                }
                Err(_) => {
                    self.launch_rx = None;
                    self.target_scan = None;
                }
            }
        }
        if matches!(&self.target_scan, Some(TargetScan::Done(r)) if r.sha_pending) {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if let Ok(mut g) = self.sha_slot.lock() {
            if let Some((p, h)) = g.take() {
                if let Some(TargetScan::Done(r)) = self.target_scan.as_mut() {
                    if r.path == p {
                        r.sha256 = h;
                        r.sha_pending = false;
                    }
                }
            }
        }
    }

    fn attach_started(&mut self, started: Result<clam::RunningJob, String>) {
        match started {
            Ok(job) => {
                self.started_at = Some(Instant::now());
                self.job = Some(job);
            }
            Err(e) => {
                self.last_error = Some(e.clone());
                self.push(&e);
                self.target_scan = None;
            }
        }
    }

    fn clear_job_view(&mut self) {
        self.activity.clear();
        self.current_file.clear();
        self.files_seen = 0;
        self.threats_found = 0;
        self.last_error = None;
        self.status_message.clear();
        self.tech_log.clear();
    }

    fn push(&mut self, line: &str) {
        if clam::is_noisy_engine_line(line) || is_raw_engine_line(line) {
            return;
        }
        if let Some(last) = self.activity.last() {
            if last.len() > 10 && last[10..].trim() == line.trim() {
                return;
            }
        }
        self.activity
            .push(format!("{}  {}", Local::now().format("%H:%M:%S"), line));
        if self.activity.len() > 200 {
            let drop = self.activity.len() - 200;
            self.activity.drain(0..drop);
        }
        persist_activity(&self.activity);
    }

    fn clear_activity(&mut self) {
        self.activity.clear();
        self.activity_expanded = false;
        persist_activity(&self.activity);
    }

    fn cancel_job(&mut self) {
        if let Some(job) = &self.job {
            job.cancel();
            self.push("Cancelando…");
        }
    }

    fn poll_job(&mut self, ctx: &Context) {
        let mut events = Vec::new();
        let mut meta = None;
        if let Some(job) = &self.job {
            meta = Some((job.kind, job.log_path.clone(), job.targets.clone()));
            self.files_seen = job.progress.files_seen.load(std::sync::atomic::Ordering::Relaxed);
            if let Ok(cur) = job.progress.current_file.lock() {
                if !cur.is_empty() {
                    self.current_file = cur.clone();
                }
            }
            if let Ok(fin) = job.progress.finished.lock() {
                if let Some((code, cancelled)) = *fin {
                    events.push(JobEvent::Finished { code, cancelled });
                }
            }
            let mut n = 0;
            while n < 64 {
                match job.rx.try_recv() {
                    Ok(ev) => {
                        events.push(ev);
                        n += 1;
                    }
                    Err(_) => break,
                }
            }
        }
        let mut finished: Option<(i32, bool, JobKind, Option<PathBuf>, Vec<PathBuf>)> = None;
        for ev in events {
            match ev {
                JobEvent::Line(s) => {
                    // Raw engine output stays in the technical log, not the activity view.
                    let _ = s;
                }
                JobEvent::File { path } => {
                    self.files_seen += 1;
                    self.current_file = path;
                }
                JobEvent::Threat(t) => {
                    self.threats_found += 1;
                    self.push(&format!("AMENAZA: {} — {}", friendly_threat(&t.virus).0, t.path));
                    quarantine::remove_ignored(&t.path);
                    if !self
                        .pending
                        .iter()
                        .any(|p| p.threat.path.eq_ignore_ascii_case(&t.path))
                    {
                        self.pending.insert(
                            0,
                            PendingThreat {
                                threat: t,
                                status: ThreatStatus::Open,
                                found_at: Local::now().to_rfc3339(),
                            },
                        );
                    }
                }
                JobEvent::Error(e) => {
                    self.last_error = Some(e.clone());
                    self.push(&e);
                }
                JobEvent::Finished { code, cancelled } => {
                    if let Some((kind, log_path, targets)) = &meta {
                        finished = Some((code, cancelled, *kind, log_path.clone(), targets.clone()));
                    }
                }
            }
        }
        if let Some((code, cancelled, kind, log_path, targets)) = finished {
            let (skipped, skipped_large) = if let Some(job) = &self.job {
                self.tech_log = job.progress.snapshot_tech();
                (
                    job.progress.skipped.load(std::sync::atomic::Ordering::Relaxed),
                    job.progress.skipped_large.load(std::sync::atomic::Ordering::Relaxed),
                )
            } else {
                (0, 0)
            };
            self.job = None;
            let elapsed = self
                .started_at
                .map(|t| t.elapsed())
                .unwrap_or_default();
            self.started_at = None;
            match kind {
                JobKind::Update => {
                    if cancelled {
                        self.status_message = "Actualización cancelada.".into();
                    } else if code == 0 {
                        self.status_message = "Firmas actualizadas.".into();
                        self.push("Firmas actualizadas correctamente.");
                        self.last_extra_refresh = None;
                        self.maybe_extra_refresh();
                        crate::scan_cache::invalidate();
                    } else {
                        self.status_message = format!("La actualización terminó con código {code}.");
                        self.push(&self.status_message.clone());
                    }
                }
                JobKind::Scan => {
                    let mut data_scanned = String::new();
                    let mut duration_secs = elapsed.as_secs();
                    if let Some(path) = &log_path {
                        if let Some(sum) = parse_scan_summary(path) {
                            if sum.scanned_files > self.files_seen {
                                self.files_seen = sum.scanned_files;
                            }
                            if sum.infected > self.threats_found {
                                self.threats_found = sum.infected;
                            }
                            if !sum.data_scanned.is_empty() {
                                data_scanned = sum.data_scanned;
                            }
                            if sum.time_secs > 0.0 {
                                duration_secs = sum.time_secs.round() as u64;
                            }
                        }
                    }
                    if !cancelled && self.files_seen == 0 && skipped == 0 {
                        self.last_error = Some(
                            "No se pudo revisar ningún archivo. Comprueba que la carpeta exista y que tengas permiso para leerla.".into(),
                        );
                    }
                    if cancelled {
                        self.cancelled_at = Some(Instant::now());
                    } else {
                        self.cancelled_at = None;
                    }
                    let summary = if cancelled {
                        "Escaneo cancelado.".to_string()
                    } else if self.threats_found > 0 {
                        format!(
                            "Escaneo terminado: {} amenaza{}. Revisa Amenazas.",
                            self.threats_found,
                            if self.threats_found == 1 { "" } else { "s" }
                        )
                    } else if self.files_seen == 0 && skipped == 0 {
                        "Escaneo terminado: no se revisó ningún archivo.".to_string()
                    } else if self.files_seen == 0 {
                        format!("Escaneo terminado: {}, sin amenazas.", omit_text(skipped, skipped_large))
                    } else if skipped > 0 {
                        format!(
                            "Escaneo terminado: {} archivos, {}, sin amenazas.",
                            format_number(self.files_seen),
                            omit_text(skipped, skipped_large)
                        )
                    } else {
                        format!(
                            "Escaneo terminado: {} archivos, sin amenazas.",
                            format_number(self.files_seen)
                        )
                    };
                    self.status_message = summary.clone();
                    if let Some(lab) = crate::usb::active() {
                        self.finish_usb_scan(&lab, cancelled, duration_secs, skipped, skipped_large);
                    }
                    self.push(&summary);
                    self.push(&format!("Tiempo: {}", format_elapsed(elapsed)));
                    let infected = self.threats_found;
                    if !cancelled {
                        if let Some(path) = &log_path {
                            let lst = path.with_extension("lst");
                            if lst.is_file() {
                                let infected: Vec<String> = self
                                    .pending
                                    .iter()
                                    .map(|p| p.threat.path.clone())
                                    .collect();
                                crate::scan_cache::commit_list(&lst, &infected);
                            }
                        }
                    }
                    if let Some(path) = &log_path {
                        save_last_scan(&LastScan {
                            ended_at: Local::now().to_rfc3339(),
                            targets: targets
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect(),
                            infected,
                            scanned_files: self.files_seen,
                            log_path: path.display().to_string(),
                            exit_code: code,
                            cancelled,
                            duration_secs,
                            data_scanned,
                        });
                    }
                    if matches!(self.target_scan, Some(TargetScan::Running { .. })) {
                        self.auto_handle_threats(infected > 0 && !cancelled);
                        self.finish_focused_scan(cancelled, elapsed);
                    } else if infected > 0 && !cancelled {
                        self.tab = Tab::Threats;
                        tray::toast(&format!(
                            "Se encontraron {} amenaza{}. Ábrelas en Valkorguard para aislarlas o eliminarlas.",
                            infected,
                            if infected == 1 { "" } else { "s" }
                        ));
                    }
                }
            }
            self.refresh_info();
        }
        if self.busy() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
    }

    fn poll_logs(&mut self) {
        if let Some(path) = newest_log() {
            if let Ok(meta) = path.metadata() {
                if let Ok(mtime) = meta.modified() {
                    if self.last_log_mtime != Some(mtime) {
                        self.last_log_mtime = Some(mtime);
                        if !self.busy() {
                            self.merge_threats_from_logs(true);
                            self.refresh_info();
                        }
                    }
                }
            }
        }
    }

    fn open_report(&mut self) {
        if let Some(path) = self
            .info
            .last_scan
            .as_ref()
            .map(|s| PathBuf::from(&s.log_path))
            .filter(|p| p.is_file())
            .or_else(newest_log)
        {
            let raw = read_text_lossy(&path).unwrap_or_default();
            let sum = parse_scan_summary(&path);
            let last = self.info.last_scan.clone();
            let scanned = sum
                .as_ref()
                .map(|s| s.scanned_files)
                .or_else(|| last.as_ref().map(|s| s.scanned_files))
                .unwrap_or(0);
            let infected = sum
                .as_ref()
                .map(|s| s.infected)
                .or_else(|| last.as_ref().map(|s| s.infected))
                .unwrap_or(0);
            let data = sum
                .as_ref()
                .map(|s| s.data_scanned.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| last.as_ref().map(|s| s.data_scanned.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "—".into());
            let duration = if let Some(s) = &sum {
                if s.time_secs > 0.0 {
                    format_elapsed(std::time::Duration::from_secs_f64(s.time_secs))
                } else if let Some(ls) = &last {
                    if ls.duration_secs > 0 {
                        format_elapsed(std::time::Duration::from_secs(ls.duration_secs))
                    } else {
                        "—".into()
                    }
                } else {
                    "—".into()
                }
            } else if let Some(ls) = &last {
                if ls.duration_secs > 0 {
                    format_elapsed(std::time::Duration::from_secs(ls.duration_secs))
                } else {
                    "—".into()
                }
            } else {
                "—".into()
            };
            let ended = last
                .as_ref()
                .and_then(|s| s.ended_local())
                .map(format_when)
                .unwrap_or_else(|| "—".into());
            let targets = last.as_ref().map(|s| s.targets.clone()).unwrap_or_default();
            let cancelled = last.as_ref().map(|s| s.cancelled).unwrap_or(false);
            self.report = Some(ReportView {
                path: path.display().to_string(),
                scanned,
                infected,
                data,
                duration,
                ended,
                targets,
                cancelled,
                threats: threats_from_log(&path),
                raw,
            });
            if self.tab != Tab::Report {
                self.report_back = self.tab;
            }
            self.tab = Tab::Report;
        } else {
            self.last_error = Some("Aún no hay un informe de escaneo.".into());
        }
    }

    fn quarantine_one(&mut self, idx: usize) {
        if let Some(item) = self.pending.get(idx) {
            let path = PathBuf::from(&item.threat.path);
            let virus = item.threat.virus.clone();
            match quarantine::quarantine_file(&path, &virus) {
                Ok(r) => {
                    if let Some(p) = self.pending.get_mut(idx) {
                        p.status = ThreatStatus::Quarantined;
                    }
                    self.push(&format!("En cuarentena: {}", path.display()));
                    if let Some(n) = r.note {
                        self.push(&n);
                    }
                    self.quar = quarantine::load_index();
                    self.refresh_info();
                }
                Err(e) => {
                    if let Some(p) = self.pending.get_mut(idx) {
                        p.status = ThreatStatus::Error(e.clone());
                    }
                    self.last_error = Some(e);
                }
            }
        }
    }

    /// Cuarentena automática (Ajustes → Al detectar una amenaza). Nunca toca archivos
    /// del sistema: esos quedan pendientes con un aviso para que el usuario decida.
    fn auto_handle_threats(&mut self, notify: bool) {
        if !crate::settings::load().auto_quarantine {
            return;
        }
        let mut done: Vec<String> = Vec::new();
        let mut system: Vec<String> = Vec::new();
        for i in 0..self.pending.len() {
            if self.pending[i].status != ThreatStatus::Open {
                continue;
            }
            let path = self.pending[i].threat.path.clone();
            if quarantine::is_system_path(&path) {
                system.push(path);
                continue;
            }
            let virus = self.pending[i].threat.virus.clone();
            match quarantine::quarantine_file(Path::new(&path), &virus) {
                Ok(r) => {
                    self.pending[i].status = ThreatStatus::Quarantined;
                    self.push(&format!("En cuarentena automáticamente: {path}"));
                    if let Some(n) = &r.note {
                        crate::applog(&format!("cuarentena automática: {virus} {path} ({n})"));
                    } else {
                        crate::applog(&format!("cuarentena automática: {virus} {path}"));
                    }
                    done.push(path);
                }
                Err(e) => {
                    self.pending[i].status = ThreatStatus::Error(e.clone());
                    crate::applog(&format!("cuarentena automática falló: {path}: {e}"));
                }
            }
        }
        if !done.is_empty() {
            self.quar = quarantine::load_index();
            if notify {
                let name = |p: &str| {
                    Path::new(p)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.to_string())
                };
                if done.len() == 1 {
                    tray::toast(&format!("Amenaza enviada a cuarentena: {}", name(&done[0])));
                } else {
                    tray::toast(&format!("{} amenazas enviadas a cuarentena.", done.len()));
                }
            }
        }
        if !system.is_empty() && notify {
            tray::toast(&format!(
                "Amenaza en un archivo del sistema: {}. No se aisló sola; revísala en Valkorguard.",
                system[0]
            ));
        }
    }

    fn quarantine_all(&mut self) {
        let idxs: Vec<usize> = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, p)| p.status == ThreatStatus::Open)
            .map(|(i, _)| i)
            .collect();
        let mut ok = 0;
        let mut fail = 0;
        for idx in idxs {
            let (path, virus) = {
                let p = &self.pending[idx];
                (PathBuf::from(&p.threat.path), p.threat.virus.clone())
            };
            match quarantine::quarantine_file(&path, &virus) {
                Ok(_) => {
                    self.pending[idx].status = ThreatStatus::Quarantined;
                    ok += 1;
                }
                Err(e) => {
                    self.pending[idx].status = ThreatStatus::Error(e);
                    fail += 1;
                }
            }
        }
        self.push(&format!(
            "Cuarentena masiva: {ok} aislado(s), {fail} con error."
        ));
        self.quar = quarantine::load_index();
        self.refresh_info();
    }

    fn delete_threat(&mut self, idx: usize) {
        if let Some(item) = self.pending.get(idx) {
            let path = PathBuf::from(&item.threat.path);
            match quarantine::delete_original(&path) {
                Ok(note) => {
                    if let Some(p) = self.pending.get_mut(idx) {
                        p.status = ThreatStatus::Deleted;
                    }
                    if let Some(n) = note {
                        self.push(&format!("Eliminado (se completará al reiniciar): {}", path.display()));
                        self.push(&n);
                    } else {
                        self.push(&format!("Eliminado: {}", path.display()));
                    }
                    self.refresh_info();
                }
                Err(e) => {
                    if let Some(p) = self.pending.get_mut(idx) {
                        p.status = ThreatStatus::Error(e.clone());
                    }
                    self.last_error = Some(e);
                }
            }
        }
    }

    fn ignore_threat(&mut self, idx: usize) {
        if let Some(p) = self.pending.get_mut(idx) {
            quarantine::add_ignored(&p.threat.path);
            p.status = ThreatStatus::Ignored;
        }
    }
}

impl eframe::App for ValkorguardApp {
    fn raw_input_hook(&mut self, _ctx: &Context, raw_input: &mut egui::RawInput) {
        // AltGr llega como Ctrl+Alt y egui descarta ese texto: se lo entregamos nosotros.
        for c in crate::altgr::drain() {
            let s = c.to_string();
            let dup = raw_input.events.iter().any(|e| matches!(e, egui::Event::Text(t) if *t == s));
            if !dup {
                raw_input.events.push(egui::Event::Text(s));
            }
        }
    }

    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        // Cámara y micrófono: el aviso corre en un hilo propio (privacy::start_monitor); aquí solo se refresca la vista.
        ctx.request_repaint_after(Duration::from_secs(3));
        // Bodega de claves: bloquear al minimizar o tras 5 minutos sin actividad.
        {
            let min_now = ctx.input(|i| i.viewport().minimized).unwrap_or(false) || !self.window_visible;
            if self.vault.is_some() {
                if min_now && !self.vault_was_min {
                    self.vault_lock("Bodega bloqueada al minimizar.");
                } else if self.vault_last_active.elapsed() >= Duration::from_secs(300) {
                    self.vault_lock("Bodega bloqueada tras 5 minutos sin actividad.");
                } else {
                    ctx.request_repaint_after(Duration::from_secs(300).saturating_sub(self.vault_last_active.elapsed()) + Duration::from_millis(200));
                }
            }
            self.vault_was_min = min_now;
        }
        if let Some((secret, at)) = &self.vault_clip {
            let el = at.elapsed();
            if el >= Duration::from_secs(30) {
                crate::pwgen::clipboard_clear_if(secret);
                self.vault_clip = None;
            } else {
                ctx.request_repaint_after(Duration::from_secs(30) - el + Duration::from_millis(200));
            }
        }
        // Portapapeles: borrar la contraseña copiada a los 30 s (solo si sigue ahí).
        if let Some((secret, at)) = &self.gen_clip {
            let el = at.elapsed();
            if el >= Duration::from_secs(30) {
                crate::pwgen::clipboard_clear_if(secret);
                self.gen_clip = None;
                self.gen_clip_cleared = true;
            } else {
                ctx.request_repaint_after(Duration::from_secs(30) - el + Duration::from_millis(200));
            }
        }
        if self.first_frame && self.standalone {
            self.first_frame = false;
            tray::apply_window_icons();
            self.window_visible = true;
            self.compact_scan = true;
        } else if self.first_frame {
            self.first_frame = false;
            tray::apply_window_icons();
            if std::env::args().any(|a| a == "--tab=report") {
                self.open_report();
            }
            self.restart_realtime(ctx);
            let st = crate::settings::load();
            crate::game::set_auto(st.game_mode_auto);
            crate::game::recover_power();
            crate::game::set_options(st.game_silence, st.game_postpone, st.game_lower_prio, st.game_power, st.game_free_ram);
            let _ = crate::game::poll();
            self.last_game_active = crate::game::is_active();
            self.sync_tray();
            if st.context_menu {
                if let Err(e) = crate::usb::set_context_menu(true) {
                    crate::applog(&format!("menú contextual: {e}"));
                }
            }
            // Siempre: si el hosts ya tiene el bloqueo y el ajuste no, lo sincroniza.
            self.adblock_go(|| crate::adblock::startup_guard());
        }
        if self.awaiting_splash {
            ctx.request_repaint_after(Duration::from_millis(50));
            // Mientras se ve la bienvenida se precarga lo que usa la ventana principal.
            if !self.splash_preloaded {
                self.refresh_info();
                self.poll_logs();
                self.splash_preloaded = true;
            }
            let el = crate::splash::elapsed_ms();
            let ready = self.splash_preloaded && !self.adblock_busy.load(std::sync::atomic::Ordering::SeqCst);
            if (el >= crate::splash::MIN_MS && ready) || el >= crate::splash::MAX_MS {
                crate::applog(&format!("bienvenida: cierre a los {el} ms (lista={ready})"));
                crate::splash::close();
                self.awaiting_splash = false;
                match ViewportCommand::center_on_screen(ctx) {
                    Some(c) => ctx.send_viewport_cmd(c),
                    None => ctx.send_viewport_cmd(ViewportCommand::OuterPosition(Pos2::new(120.0, 60.0))),
                }
                self.show_window(ctx);
            }
        }
        if !self.standalone {
            self.poll_realtime();
            self.poll_usb(ctx);
            self.ui_usb_prompt_overlay(ctx);
            self.poll_adblock(ctx);
        }
        self.poll_scan_request(ctx);
        self.poll_launch(ctx);
        if !self.standalone {
            self.poll_ransom(ctx);
            self.poll_behavior(ctx);
            self.tick_protection(ctx);
            self.run_selftest(ctx);
        }
        let min_now = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        if (!self.window_visible || min_now) && self.last_trim.elapsed() > Duration::from_secs(if min_now { 20 } else { 60 }) {
            self.last_trim = Instant::now();
            trim_memory();
        }
        if !self.standalone {
            self.sync_tray();
            if self.net_last_auto.elapsed() > Duration::from_secs(30 * 60) && !self.net_busy.load(std::sync::atomic::Ordering::SeqCst) {
                if crate::settings::load().net_auto && !crate::game::is_active() {
                    self.start_net_scan(ctx);
                } else {
                    self.net_last_auto = Instant::now();
                }
            }
        }
        self.poll_job(ctx);
        if self.last_refresh.elapsed() > Duration::from_secs(20) && !self.busy() {
            self.poll_logs();
            self.refresh_info();
            if !self.standalone {
                self.maybe_auto_update();
            }
        }
        if self.last_clamd_check.elapsed() > Duration::from_secs(15) {
            self.last_clamd_check = Instant::now();
            if !self.busy() {
                crate::yara::release_if_idle(Duration::from_secs(120));
                crate::bazaar::release_if_idle(Duration::from_secs(120));
            }
            if !self.busy() && clam::clamd_running() {
                let st = crate::settings::load();
                let mins = match st.memory_mode {
                    crate::settings::MemoryMode::Normal => 3,
                    _ => st.idle_stop_minutes.clamp(1, 60) as u64,
                };
                clam::stop_clamd_if_idle(Duration::from_secs(mins * 60));
            }
        }
        if !self.standalone && tray::take_show_request() {
            self.show_window(ctx);
        }
        if !self.standalone {
            if let Some(deep) = tray::take_scheduled_request() {
                self.pending_sched = Some(deep);
            }
        }
        if let Some(deep) = self.pending_sched {
            if crate::game::postponing() {
                ctx.request_repaint_after(Duration::from_secs(2));
            } else if self.busy() {
                self.pending_sched = None;
                crate::applog("análisis programado omitido: ya hay un análisis en curso");
            } else if self.protection_on && self.info.installed {
                self.pending_sched = None;
                crate::applog(&format!("análisis programado: {}", if deep { "profundo" } else { "rápido" }));
                if deep {
                    self.start_deep_scan();
                } else {
                    self.start_quick_scan();
                }
            } else if !self.protection_on {
                self.pending_sched = None;
                crate::applog("análisis programado omitido: protección desactivada");
            }
        }
        if let Some(t) = self.sched_dirty_at {
            if t.elapsed() > Duration::from_millis(700) {
                self.sched_dirty_at = None;
                let st = crate::settings::load().schedule;
                let slot = Arc::clone(&self.sched_result);
                let ctx2 = ctx.clone();
                std::thread::spawn(move || {
                    let r = crate::schedule::apply(&st);
                    match &r {
                        Ok(()) => crate::applog("análisis programado: tarea de Windows actualizada"),
                        Err(e) => crate::applog(&format!("análisis programado: {e}")),
                    }
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                    ctx2.request_repaint();
                });
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        if self.show_whats_new && !self.window_visible && !self.awaiting_splash {
            self.show_window(ctx);
        }
        self.poll_game_mode(ctx);
        if let Some(tray) = self.tray.as_mut() {
            let cmds = tray.poll();
            for cmd in cmds {
                match cmd {
                    TrayCmd::Open => self.show_window(ctx),
                    TrayCmd::Scan => {
                        self.show_window(ctx);
                        self.tab = Tab::Scan;
                        self.start_quick_scan();
                    }
                    TrayCmd::ToggleGameMode => {
                        let on = crate::game::toggle_manual();
                        if let Some(tray) = self.tray.as_mut() {
                            tray.set_game_checked(on);
                        }
                        if on {
                            self.push("Modo juego activado. Los avisos se silencian y los análisis pesados esperan.");
                        } else {
                            self.push("Modo juego desactivado.");
                            self.flush_game_toasts();
                        }
                    }
                    TrayCmd::Pause15 => {
                        let until = Local::now().timestamp() + 15 * 60;
                        self.set_protection(false, until, ctx);
                    }
                    TrayCmd::Pause1h => {
                        let until = Local::now().timestamp() + 3600;
                        self.set_protection(false, until, ctx);
                    }
                    TrayCmd::PauseReboot => {
                        self.set_protection(false, -2, ctx);
                    }
                    TrayCmd::ResumeProtection => {
                        self.set_protection(true, 0, ctx);
                    }
                    TrayCmd::Quit => {
                        self.cancel_job();
                        self.quit = true;
                    }
                }
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.quit || self.standalone {
                if self.standalone {
                    self.cancel_job();
                }
                ctx.send_viewport_cmd(ViewportCommand::Close);
            } else {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.hide_window(ctx);
            }
        }
        if self.quit {
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        // Keep polling tray/second-instance flags even when the window is hidden.
        if !self.window_visible {
            ctx.request_repaint_after(Duration::from_millis(400));
        } else {
            // Con la ventana abierta pero sin movimiento, igual hay que ver llegar un USB.
            ctx.request_repaint_after(Duration::from_secs(2));
        }

        let mut style = (*ctx.style()).clone();
        style.visuals.panel_fill = theme::BG;
        ctx.set_style(style);

        if matches!(self.tab, Tab::Realtime | Tab::Ransomware | Tab::Behavior | Tab::Usb) {
            self.last_prot = self.tab;
        }
        if matches!(self.tab, Tab::Network | Tab::Passwords | Tab::Connections | Tab::Devices) {
            self.last_priv = self.tab;
        }
        if matches!(self.tab, Tab::Threats | Tab::Quarantine) {
            self.last_threat = self.tab;
        }
        if !self.compact_scan {
            let win_w = ctx.input(|i| i.viewport().inner_rect.map(|r| r.width())).unwrap_or_else(|| ctx.screen_rect().width());
            let nav_w = if win_w < 1000.0 { 68.0 } else { 220.0 };
            egui::SidePanel::left("nav")
                .resizable(false)
                .exact_width(nav_w)
                .frame(
                    Frame::new()
                        .fill(theme::SIDEBAR)
                        .inner_margin(Margin::same(14)),
                )
                .show(ctx, |ui| {
                    self.ui_sidebar(ui);
                });
        }

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme::BG)
                    .inner_margin(Margin::symmetric(26, 20)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt(("page", std::mem::discriminant(&self.tab)))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 18.0).max(200.0));
                match self.tab {
                    Tab::Home => self.ui_home(ui),
                    Tab::Scan => self.ui_scan(ui),
                    Tab::Realtime | Tab::Ransomware | Tab::Behavior | Tab::Usb => {
                        let usb_n = None;
                        let beh_n = self.beh_pending();
                        self.ui_group_tabs(
                            ui,
                            "Protección",
                            &[
                                (Tab::Realtime, "Tiempo real", None),
                                (Tab::Ransomware, "Anti-ransomware", if self.ransom_alert.is_some() { Some(1) } else { None }),
                                (Tab::Behavior, "Comportamiento", if beh_n > 0 { Some(beh_n) } else { None }),
                                (Tab::Usb, "USB", usb_n),
                            ],
                        );
                        self.grouped = true;
                        match self.tab {
                            Tab::Realtime => self.ui_realtime(ui),
                            Tab::Ransomware => self.ui_ransomware(ui),
                            Tab::Behavior => self.ui_behavior(ui),
                            _ => self.ui_usb(ui),
                        }
                        self.grouped = false;
                    }
                    Tab::Vault => {
                        self.grouped = false;
                        self.ui_vault(ui);
                    }
                    Tab::Generator => {
                        self.grouped = false;
                        self.ui_page_title(ui, "Generador de claves", "Crea contraseñas y frases seguras con el generador aleatorio del sistema. Lo generado no se guarda.");
                        let w = ui.available_width().min(720.0);
                        ui.allocate_ui_with_layout(Vec2::new(w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_width(w);
                            self.ui_generator(ui);
                        });
                    }
                    Tab::Network | Tab::Passwords | Tab::Connections | Tab::Devices => {
                        self.ui_group_tabs(
                            ui,
                            "Privacidad",
                            &[
                                (Tab::Network, "Red Wi-Fi", None),
                                (Tab::Connections, "Conexiones", None),
                                (Tab::Passwords, "Contraseñas filtradas", None),
                                (Tab::Devices, "Cámara y micrófono", None),
                            ],
                        );
                        self.grouped = true;
                        match self.tab {
                            Tab::Network => self.ui_network(ui),
                            Tab::Connections => self.ui_connections(ui),
                            Tab::Devices => self.ui_devices(ui),
                            _ => self.ui_passwords(ui),
                        }
                        self.grouped = false;
                    }
                    Tab::Threats | Tab::Quarantine => {
                        let open_n = self.open_count();
                        let quar_n = self.quar.len();
                        self.ui_group_tabs(
                            ui,
                            "Amenazas",
                            &[
                                (Tab::Threats, "Detectadas", if open_n > 0 { Some(open_n) } else { None }),
                                (Tab::Quarantine, "Cuarentena", if quar_n > 0 { Some(quar_n) } else { None }),
                            ],
                        );
                        self.grouped = true;
                        if self.tab == Tab::Threats {
                            self.ui_threats(ui);
                        } else {
                            self.ui_quarantine(ui);
                        }
                        self.grouped = false;
                    }
                    Tab::Game => self.ui_game(ui),
                    Tab::Settings => self.ui_settings(ui),
                    Tab::News => self.ui_news(ui),
                    Tab::About => self.ui_about(ui),
                    Tab::Report => self.ui_report_page(ui),
                    Tab::Startup => self.ui_startup(ui),
                    Tab::Adblock => self.ui_adblock(ui),
                }
                ui.add_space(24.0);
                    });
            });

        if false {
        }
        if self.confirm.is_some() {
            self.ui_confirm(ctx);
        }
        if self.show_whats_new {
            self.ui_whats_new(ctx);
        }
        if self.confirm_off {
            self.ui_confirm_off(ctx);
        }
        self.ui_scan_overlay(ctx);
    }
}

impl ValkorguardApp {
    /// Estado global para el pie del menú: sigue la misma prioridad que el panel de Inicio.
    fn overall_status(&self) -> (Color32, &'static str) {
        if !self.protection_on {
            return (theme::RED, "Protección desactivada");
        }
        if self.ransom_alert.is_some() {
            return (theme::RED, "Posible ransomware");
        }
        if self.open_count() > 0 {
            return (theme::RED, "Amenazas pendientes");
        }
        if self.beh_pending() > 0 {
            return (theme::RED, "Actividad sospechosa");
        }
        match self.info.health() {
            Health::Missing => (theme::RED, "Motor no encontrado"),
            Health::Threats => (theme::RED, "Amenazas pendientes"),
            _ if !self.missing_layers().is_empty() => (theme::AMBER, "Protección parcial"),
            Health::Stale => (theme::AMBER, "Actualiza las firmas"),
            Health::Ready => (theme::ACCENT, "Listo"),
            Health::Protected => (theme::GREEN, "Protegido"),
        }
    }

    fn ui_sidebar(&mut self, ui: &mut Ui) {
        let win_w = ui.ctx().input(|i| i.viewport().inner_rect.map(|r| r.width())).unwrap_or_else(|| ui.ctx().screen_rect().width());
        let compact = win_w < 1000.0;
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            if compact {
                ui.add_space(((ui.available_width() - 36.0) / 2.0).max(0.0));
            }
            if let Some(tex) = &self.current_logo() {
                paint_logo(ui, tex, 36.0);
            }
            if !compact {
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new("Valkorguard").size(15.5).color(theme::TEXT).strong());
                    ui.label(RichText::new(crate::version::DISPLAY).size(11.5).color(theme::ACCENT));
                });
            }
        });
        if !compact {
            ui.add_space(4.0);
            ui.label(RichText::new("Escanea, aísla y elimina amenazas").size(11.0).color(theme::DIM));
        }
        ui.add_space(8.0);
        ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), Stroke::new(1.0, theme::SIDEBAR_LINE));
        ui.add_space(8.0);

        let open_n = self.open_count();
        let beh_n = self.beh_pending();
        let prot_red = beh_n + if self.ransom_alert.is_some() { 1 } else { 0 };
        let layers_off = !self.missing_layers().is_empty() || !self.protection_on;
        let in_prot = matches!(self.tab, Tab::Realtime | Tab::Ransomware | Tab::Behavior | Tab::Usb);
        let in_priv = matches!(self.tab, Tab::Network | Tab::Passwords | Tab::Connections | Tab::Devices);
        let in_threats = matches!(self.tab, Tab::Threats | Tab::Quarantine);
        let usb_busy = crate::usb::active().is_some() && self.busy();
        // (destino, activo, icono, nombre, contador, punto de aviso, ocupado)
        let items: [(Tab, bool, &str, &str, Option<usize>, Option<Color32>, bool); 10] = [
            (Tab::Home, self.tab == Tab::Home, ico::HOUSE, "Inicio", None, None, false),
            (Tab::Scan, self.tab == Tab::Scan, ico::MAGNIFYING_GLASS, "Escanear", None, None, false),
            (
                self.last_prot,
                in_prot,
                ico::SHIELD_CHECK,
                "Protección",
                if prot_red > 0 { Some(prot_red) } else { None },
                if prot_red == 0 && layers_off { Some(theme::AMBER) } else { None },
                usb_busy,
            ),
            (self.last_priv, in_priv, ico::FINGERPRINT, "Privacidad", None, None, false),
            (Tab::Vault, self.tab == Tab::Vault, ico::VAULT, "Bodega de claves", None, None, false),
            (Tab::Generator, self.tab == Tab::Generator, ico::DICE_FIVE, "Generador de claves", None, None, false),
            (self.last_threat, in_threats, ico::WARNING, "Amenazas", if open_n > 0 { Some(open_n) } else { None }, None, false),
            (Tab::Adblock, self.tab == Tab::Adblock, ico::PROHIBIT, "Bloqueo de anuncios", None, None, false),
            (Tab::Game, self.tab == Tab::Game, ico::GAME_CONTROLLER, "Modo juego", None, if crate::game::is_active() { Some(theme::GREEN) } else { None }, false),
            (Tab::Startup, self.tab == Tab::Startup, ico::ROCKET_LAUNCH, "Programas de inicio", None, None, false),
        ];
        let (pill_col, pill_txt) = self.overall_status();
        let full = ui.available_rect_before_wrap();
        // Zona inferior fija (Ajustes, Novedades / Acerca de, estado) y lista arriba: nunca se pisan.
        let bottom_h = 11.0 + 3.0 * 36.0 + 8.0 + 34.0 + 12.0;
        let nav_h = (full.height() - bottom_h - 8.0).max(120.0);
        let nav_rect = Rect::from_min_size(full.min, Vec2::new(full.width(), nav_h));
        let bottom_rect = Rect::from_min_max(pos2(full.min.x, (full.max.y - bottom_h).max(nav_rect.max.y + 8.0)), full.max);
        let gap = 2.0;
        // Separadores sutiles entre grupos: tras «Escanear» y tras «Generador de claves».
        let sep_h = 11.0;
        let seps_after = [1usize, 5usize];
        let item_h = ((nav_h - sep_h * seps_after.len() as f32 - gap * (items.len() as f32 - 1.0)) / items.len() as f32).clamp(30.0, 36.0);
        ui.scope_builder(egui::UiBuilder::new().max_rect(nav_rect), |ui| {
            egui::ScrollArea::vertical()
                .id_salt("nav_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, (dest, active, icon, label, badge, dot, spin)) in items.into_iter().enumerate() {
                        if nav_item_c(ui, icon, label, active, badge, dot, item_h, spin, compact) {
                            self.tab = dest;
                        }
                        ui.add_space(gap);
                        if seps_after.contains(&i) {
                            let (sr, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), sep_h), Sense::hover());
                            ui.painter().hline((sr.left() + 10.0)..=(sr.right() - 10.0), sr.center().y, Stroke::new(1.0, theme::SIDEBAR_LINE));
                        }
                    }
                });
        });
        let mut go: Option<Tab> = None;
        let cur = self.tab;
        ui.scope_builder(egui::UiBuilder::new().max_rect(bottom_rect), |ui| {
            ui.spacing_mut().item_spacing = Vec2::ZERO;
            // Separador con el mismo margen que los de la lista, y el mismo espacio arriba y abajo.
            let (sr, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 11.0), Sense::hover());
            ui.painter().hline((sr.left() + 10.0)..=(sr.right() - 10.0), sr.center().y, Stroke::new(1.0, theme::SIDEBAR_LINE));
            for (dest, icon, label) in [
                (Tab::Settings, ico::GEAR, "Ajustes"),
                (Tab::News, ico::NEWSPAPER, "Novedades"),
                (Tab::About, ico::INFO, "Acerca de"),
            ] {
                if nav_item_c(ui, icon, label, cur == dest, None, None, 34.0, false, compact) {
                    go = Some(dest);
                }
                ui.add_space(2.0);
            }
            ui.add_space(8.0);
            // Estado: misma altura, columna de icono y tipografía que las filas de arriba.
            let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::hover());
            let dot_x = if compact { r.center().x } else { r.left() + 24.0 };
            ui.painter().circle_filled(pos2(dot_x, r.center().y), 4.0, pill_col);
            if !compact {
                ui.painter().text(pos2(r.left() + 44.0, r.center().y), egui::Align2::LEFT_CENTER, pill_txt, FontId::proportional(14.0), theme::MUTED);
            } else {
                resp.on_hover_text(pill_txt.to_string());
            }
        });
        if let Some(t) = go {
            self.tab = t;
        }
    }

    fn start_net_scan(&mut self, ctx: &Context) {
        if self.net_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.net_progress.store(0, std::sync::atomic::Ordering::SeqCst);
        let (busy, prog, slot, ctx2) = (self.net_busy.clone(), self.net_progress.clone(), self.net_report.clone(), ctx.clone());
        self.net_last_auto = Instant::now();
        std::thread::spawn(move || {
            let r = crate::netcheck::scan(prog);
            if let Err(e) = &r {
                crate::applog(&format!("red wi-fi: {e}"));
            }
            if let Ok(mut g) = slot.lock() {
                *g = Some(r);
            }
            busy.store(false, std::sync::atomic::Ordering::SeqCst);
            ctx2.request_repaint();
        });
    }

    fn ui_network(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        self.ui_page_title(ui, "Red Wi-Fi", "Revisa quién está conectado a tu red, el estado del router y el DNS. Solo se ejecuta cuando lo pides.");
        let busy = self.net_busy.load(AO::SeqCst);
        let result = self.net_report.lock().ok().and_then(|g| g.clone());
        let mut st = crate::settings::load();
        let mut start = false;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    if busy {
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new().size(16.0));
                            let p = self.net_progress.load(AO::SeqCst).min(254);
                            ui.label(RichText::new(format!("Buscando dispositivos… {p} de 254")).size(15.0).color(theme::TEXT).strong());
                        });
                        ui.label(RichText::new("Es una revisión ligera; tarda unos 15 segundos.").size(12.5).color(theme::MUTED));
                    } else {
                        match &result {
                            Some(Ok(r)) => {
                                let sin = r.devices.iter().filter(|d| !d.known).count();
                                let t = if sin == 0 {
                                    format!("{} dispositivos conectados · todos conocidos", r.devices.len())
                                } else {
                                    format!("{} dispositivos conectados · {} sin confirmar", r.devices.len(), sin)
                                };
                                ui.label(RichText::new(t).size(15.0).color(theme::TEXT).strong());
                                ui.label(RichText::new(format!("Última revisión {} · red {} · router {}", r.when, r.subnet, r.gateway)).size(12.5).color(theme::MUTED));
                            }
                            Some(Err(e)) => {
                                ui.label(RichText::new("No se pudo revisar la red").size(15.0).color(theme::AMBER).strong());
                                ui.label(RichText::new(e.as_str()).size(12.5).color(theme::MUTED));
                            }
                            None => {
                                ui.label(RichText::new("Aún no se ha revisado la red").size(15.0).color(theme::TEXT).strong());
                                ui.label(RichText::new("Pulsa «Buscar dispositivos» para ver qué hay conectado.").size(12.5).color(theme::MUTED));
                            }
                        }
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if action_btn(ui, ico::MAGNIFYING_GLASS, if busy { "Buscando…" } else { "Buscar dispositivos" }, true, !busy, Some(210.0)) {
                        start = true;
                    }
                });
            });
        });
        ui.add_space(10.0);
        let mut auto = st.net_auto;
        if ui.checkbox(&mut auto, RichText::new("Revisar la red en segundo plano cada 30 minutos y avisar si aparece algo nuevo").size(13.5)).changed() {
            st.net_auto = auto;
            let _ = crate::settings::save(&st);
        }
        ui.add_space(14.0);

        if let Some(Ok(r)) = &result {
            if r.first_run && !r.devices.is_empty() {
                ui.label(
                    RichText::new("Primera revisión: los dispositivos de hoy quedan guardados como conocidos. De ahora en adelante, los que aparezcan nuevos se marcarán y recibirás un aviso.")
                        .size(12.5)
                        .color(theme::MUTED),
                );
                ui.add_space(10.0);
            }
            for (lvl, text) in &r.warnings {
                let col = if *lvl >= 2 { theme::RED } else { theme::AMBER };
                let bg = if *lvl >= 2 { theme::RED_DIM } else { theme::AMBER_DIM };
                egui::Frame::new()
                    .fill(bg)
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(14, 10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new(ico::WARNING).size(16.0).color(col));
                            ui.add(egui::Label::new(RichText::new(text.as_str()).size(13.0).color(theme::TEXT)).wrap());
                        });
                    });
                ui.add_space(8.0);
            }
            if !r.warnings.is_empty() {
                ui.add_space(6.0);
            }

            ui.label(RichText::new("Dispositivos").size(16.0).color(theme::TEXT).strong());
            ui.add_space(8.0);
            enum Act {
                Known(String, bool),
                Edit(String, String),
                Save(String, String),
                Cancel,
                Forget(String),
            }
            let mut acts: Vec<Act> = Vec::new();
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 0.0;
                if r.devices.is_empty() {
                    ui.label(RichText::new("No se encontró ningún dispositivo.").size(13.0).color(theme::MUTED));
                }
                let n = r.devices.len();
                for (i, d) in r.devices.iter().enumerate() {
                    let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 56.0), Sense::hover());
                    let dot = if d.known { theme::GREEN } else { theme::AMBER };
                    ui.painter().circle_filled(pos2(row.left() + 6.0, row.center().y), 4.0, dot);
                    let editing = self.net_edit.as_ref().map(|(m, _)| m == &d.mac).unwrap_or(false);
                    let mut rui = ui.new_child(egui::UiBuilder::new().max_rect(row));
                    if editing {
                        let rect = Rect::from_min_size(pos2(row.left() + 24.0, row.center().y - 14.0), Vec2::new((row.width() - 24.0 - 190.0).max(120.0), 28.0));
                        if let Some((_, text)) = self.net_edit.as_mut() {
                            let resp = rui.put(rect, egui::TextEdit::singleline(text).hint_text("Nombre del dispositivo"));
                            let _ = resp;
                        }
                        let b1 = Rect::from_min_size(pos2(row.right() - 170.0, row.center().y - 11.0), Vec2::new(80.0, 22.0));
                        let b2 = Rect::from_min_size(pos2(row.right() - 80.0, row.center().y - 11.0), Vec2::new(80.0, 22.0));
                        if link_at(ui, b1, "Guardar") {
                            if let Some((m, t)) = self.net_edit.clone() {
                                acts.push(Act::Save(m, t));
                            }
                        }
                        if link_at(ui, b2, "Cancelar") {
                            acts.push(Act::Cancel);
                        }
                    } else {
                        let mut tags: Vec<(&str, Color32)> = Vec::new();
                        if d.is_self {
                            tags.push(("Este equipo", theme::ACCENT_HOVER));
                        }
                        if d.is_gateway && !d.title().starts_with("Router") {
                            tags.push(("Router", theme::ACCENT_HOVER));
                        }
                        if !d.known {
                            tags.push(("Nuevo", theme::AMBER));
                        }
                        let title = d.title();
                        let g = ui.painter().layout_no_wrap(title.clone(), FontId::proportional(14.0), theme::TEXT);
                        let tx = row.left() + 24.0;
                        ui.painter().galley(pos2(tx, row.top() + 10.0), g.clone(), theme::TEXT);
                        let mut x = tx + g.size().x + 10.0;
                        for (t, c) in tags {
                            let tg = ui.painter().layout_no_wrap(t.to_string(), FontId::proportional(11.5), c);
                            let rr = Rect::from_min_size(pos2(x, row.top() + 10.0), Vec2::new(tg.size().x + 12.0, 18.0));
                            ui.painter().rect_stroke(rr, CornerRadius::same(9), Stroke::new(1.0, c.gamma_multiply(0.7)), egui::StrokeKind::Inside);
                            ui.painter().galley(pos2(rr.left() + 6.0, rr.center().y - tg.size().y * 0.5), tg, c);
                            x = rr.right() + 6.0;
                        }
                        let mut sub = format!("{}   ·   {}", d.ip, d.mac);
                        if !d.vendor.is_empty() {
                            sub.push_str(&format!("   ·   {}", d.vendor));
                        } else if d.private_mac {
                            sub.push_str("   ·   dirección privada (móvil o tableta)");
                        }
                        if !d.name.is_empty() && !d.host.is_empty() && d.name != d.host {
                            sub.push_str(&format!("   ·   {}", d.host));
                        }
                        ui.painter().text(pos2(tx, row.top() + 36.0), egui::Align2::LEFT_CENTER, sub, FontId::proportional(12.0), theme::MUTED);
                        let b1 = Rect::from_min_size(pos2(row.right() - 250.0, row.center().y - 11.0), Vec2::new(90.0, 22.0));
                        let b2 = Rect::from_min_size(pos2(row.right() - 150.0, row.center().y - 11.0), Vec2::new(150.0, 22.0));
                        if link_at(ui, b1, "Renombrar") {
                            acts.push(Act::Edit(d.mac.clone(), d.name.clone()));
                        }
                        let lab = if d.known { "Quitar de conocidos" } else { "Marcar como conocido" };
                        if link_at(ui, b2, lab) {
                            acts.push(Act::Known(d.mac.clone(), !d.known));
                        }
                    }
                    if i + 1 < n {
                        ui.painter().hline(row.x_range(), row.bottom(), Stroke::new(1.0, theme::CARD_BORDER.gamma_multiply(0.7)));
                    }
                }
            });
            let _ = Act::Forget;
            for a in acts {
                match a {
                    Act::Known(m, k) => {
                        crate::netcheck::set_known(&m, k);
                        if let Ok(mut g) = self.net_report.lock() {
                            if let Some(Ok(rep)) = g.as_mut() {
                                if let Some(d) = rep.devices.iter_mut().find(|d| d.mac == m) {
                                    d.known = k;
                                }
                            }
                        }
                    }
                    Act::Edit(m, t) => self.net_edit = Some((m, t)),
                    Act::Cancel => self.net_edit = None,
                    Act::Save(m, t) => {
                        crate::netcheck::set_name(&m, &t);
                        if let Ok(mut g) = self.net_report.lock() {
                            if let Some(Ok(rep)) = g.as_mut() {
                                if let Some(d) = rep.devices.iter_mut().find(|d| d.mac == m) {
                                    d.name = t.trim().to_string();
                                    if !d.name.is_empty() {
                                        d.known = true;
                                    }
                                }
                            }
                        }
                        self.net_edit = None;
                    }
                    Act::Forget(m) => crate::netcheck::forget(&m),
                }
            }
            ui.add_space(18.0);

            ui.label(RichText::new(format!("Router · {}", r.gateway)).size(16.0).color(theme::TEXT).strong());
            ui.add_space(8.0);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for p in &r.ports {
                    let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 26.0), Sense::hover());
                    let risky = p.open && p.port == 23;
                    let col = if risky { theme::RED } else if p.open { theme::AMBER } else { theme::GREEN };
                    ui.painter().circle_filled(pos2(row.left() + 6.0, row.center().y), 4.0, col);
                    ui.painter().text(pos2(row.left() + 24.0, row.center().y), egui::Align2::LEFT_CENTER, format!("Puerto {} · {}", p.port, p.label), FontId::proportional(13.5), theme::TEXT);
                    ui.painter().text(pos2(row.right(), row.center().y), egui::Align2::RIGHT_CENTER, if p.open { "abierto" } else { "cerrado" }, FontId::proportional(13.0), if p.open { col } else { theme::MUTED });
                }
                let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 26.0), Sense::hover());
                let col = if r.upnp { theme::AMBER } else { theme::GREEN };
                ui.painter().circle_filled(pos2(row.left() + 6.0, row.center().y), 4.0, col);
                ui.painter().text(pos2(row.left() + 24.0, row.center().y), egui::Align2::LEFT_CENTER, "UPnP (puerto 1900)", FontId::proportional(13.5), theme::TEXT);
                ui.painter().text(pos2(row.right(), row.center().y), egui::Align2::RIGHT_CENTER, if r.upnp { "activo" } else { "no responde" }, FontId::proportional(13.0), if r.upnp { col } else { theme::MUTED });
            });
            ui.add_space(18.0);

            ui.label(RichText::new("DNS del equipo").size(16.0).color(theme::TEXT).strong());
            ui.add_space(8.0);
            let mut accept: Option<Vec<String>> = None;
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if r.dns.is_empty() {
                    ui.label(RichText::new("No hay servidores DNS configurados.").size(13.0).color(theme::MUTED));
                }
                for d in &r.dns {
                    let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::hover());
                    let (col, note) = match d.state {
                        2 => (theme::AMBER, "cambió"),
                        1 => (theme::GREEN, "Valkorguard o tu Pi-hole"),
                        _ => (theme::GREEN, "normal"),
                    };
                    ui.painter().circle_filled(pos2(row.left() + 6.0, row.center().y), 4.0, col);
                    ui.painter().text(pos2(row.left() + 24.0, row.center().y), egui::Align2::LEFT_CENTER, format!("{} · {}", d.iface, d.servers.join(", ")), FontId::proportional(13.5), theme::TEXT);
                    if d.state == 2 {
                        let b1 = Rect::from_min_size(pos2(row.right() - 150.0, row.center().y - 11.0), Vec2::new(150.0, 22.0));
                        let mut rui = ui.new_child(egui::UiBuilder::new().max_rect(row));
                        if link_at(ui, b1, "Es normal, aceptar") {
                            accept = Some(d.servers.clone());
                        }
                    } else {
                        ui.painter().text(pos2(row.right(), row.center().y), egui::Align2::RIGHT_CENTER, note, FontId::proportional(13.0), theme::MUTED);
                    }
                }
            });
            if let Some(s) = accept {
                crate::netcheck::accept_dns(&s);
                if let Ok(mut g) = self.net_report.lock() {
                    if let Some(Ok(rep)) = g.as_mut() {
                        for d in rep.dns.iter_mut() {
                            if d.servers == s {
                                d.state = 0;
                            }
                        }
                        rep.warnings.retain(|(_, t)| !t.starts_with("El DNS de"));
                    }
                }
            }
            ui.add_space(10.0);
            ui.label(RichText::new("Las direcciones de AdGuard (bloqueo de anuncios) y de tu Pi-hole nunca se marcan como cambio.").size(12.0).color(theme::DIM));
        }
        if start {
            let ctx = ui.ctx().clone();
            self.start_net_scan(&ctx);
        }
        if busy {
            ui.ctx().request_repaint_after(Duration::from_millis(250));
        }
    }

    fn ui_passwords(&mut self, ui: &mut Ui) {
        self.ui_page_title(ui, "Contraseñas", "Comprueba si una contraseña o un correo aparecen en filtraciones conocidas.");
        let avail = ui.available_width();
        if avail >= 976.0 {
            let gap = 16.0;
            let left_w = ((avail - gap) / 2.0).floor();
            let right_w = avail - gap - left_w;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.allocate_ui_with_layout(Vec2::new(left_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_width(left_w);
                    self.ui_pw_card(ui);
                });
                ui.add_space(gap);
                ui.allocate_ui_with_layout(Vec2::new(right_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_width(right_w);
                    self.ui_mail_card(ui);
                });
            });
        } else {
            self.ui_pw_card(ui);
            ui.add_space(16.0);
            self.ui_mail_card(ui);
        }
    }

    /// Tarjetas de comprobación de contraseña y de correo (columna «Comprobar»).
    fn ui_pw_card(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        let pw_busy = self.pw_busy.load(AO::SeqCst);
        let mut go_pw = false;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_heading(ui, ico::KEY, "Contraseña");
            ui.add_space(12.0);
            let narrow_card = ui.available_width() < 400.0;
            let btn_w = if narrow_card { 112.0 } else { 140.0 };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let iw = (ui.available_width() - btn_w - 8.0).max(120.0);
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.pw_input)
                        .password(!self.pw_show)
                        .desired_width((iw - 20.0).max(60.0))
                        .min_size(Vec2::new(iw, FIELD_H))
                        .vertical_align(egui::Align::Center)
                        .margin(Margin::symmetric(10, 6))
                        .hint_text("Escribe la contraseña a comprobar"),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go_pw = true;
                }
                if form_btn(ui, ico::MAGNIFYING_GLASS, if pw_busy { "Comprobando…" } else { "Comprobar" }, true, !pw_busy && !self.pw_input.is_empty(), btn_w) {
                    go_pw = true;
                }
            });
            ui.add_space(8.0);
            ui.checkbox(&mut self.pw_show, RichText::new("Mostrar lo que escribo").size(12.5));
            ui.add_space(6.0);
            helper_text(ui, "Solo se envían 5 caracteres de la huella SHA-1 (anonimato por rangos de Have I Been Pwned). No se guarda ni se anota.");
            let res = self.pw_res.lock().ok().and_then(|g| g.clone());
            if pw_busy {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Consultando…").size(13.0).color(theme::MUTED));
                });
            } else if let Some(r) = res {
                ui.add_space(10.0);
                match r {
                    Ok(0) => {
                        ui.label(RichText::new("No aparece en filtraciones conocidas.").size(13.5).color(theme::GREEN).strong());
                    }
                    Ok(n) => {
                        ui.label(RichText::new(format!("Apareció {} veces en filtraciones. No la uses.", format_number(n))).size(13.5).color(theme::RED).strong());
                    }
                    Err(e) => {
                        ui.label(RichText::new(e).size(13.0).color(theme::AMBER));
                    }
                }
            }
        });
        if go_pw && !pw_busy && !self.pw_input.is_empty() {
            let pw = std::mem::take(&mut self.pw_input);
            self.pw_busy.store(true, AO::SeqCst);
            if let Ok(mut g) = self.pw_res.lock() {
                *g = None;
            }
            let (busy, slot, ctx) = (self.pw_busy.clone(), self.pw_res.clone(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = crate::pwned::password_count(&pw);
                drop(pw);
                if let Ok(mut g) = slot.lock() {
                    *g = Some(r);
                }
                busy.store(false, AO::SeqCst);
                ctx.request_repaint();
            });
        }
    }

    /// Tarjeta de comprobación de correo.
    fn ui_mail_card(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        let st = crate::settings::load();
        let has_hibp = !st.hibp_key.trim().is_empty();
        let mail_busy = self.mail_busy.load(AO::SeqCst);
        let (mut go_xon, mut go_hibp) = (false, false);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            card_heading(ui, ico::ENVELOPE_SIMPLE, "Correo electrónico");
            ui.add_space(12.0);
            let narrow_card = ui.available_width() < 400.0;
            let btn_w = if narrow_card { 112.0 } else { 170.0 };
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let iw = (ui.available_width() - btn_w - 8.0).max(120.0);
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.mail_input)
                        .desired_width((iw - 20.0).max(60.0))
                        .min_size(Vec2::new(iw, FIELD_H))
                        .vertical_align(egui::Align::Center)
                        .margin(Margin::symmetric(10, 6))
                        .hint_text("tucorreo@ejemplo.com"),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go_xon = true;
                }
                if form_btn(ui, ico::MAGNIFYING_GLASS, if mail_busy { "Comprobando…" } else if narrow_card { "Comprobar" } else { "Comprobar correo" }, true, !mail_busy && !self.mail_input.trim().is_empty(), btn_w) {
                    go_xon = true;
                }
            });
            ui.add_space(8.0);
            helper_text(ui, "Usa XposedOrNot, un servicio abierto y gratuito. El correo se envía al servicio para buscarlo.");
            ui.add_space(4.0);
            if has_hibp {
                if link_btn(ui, "Comprobar también en Have I Been Pwned") && !mail_busy {
                    go_hibp = true;
                }
            } else if link_btn(ui, "Abrir haveibeenpwned.com") {
                ui.ctx().open_url(egui::OpenUrl::new_tab("https://haveibeenpwned.com"));
            }
            let show = |ui: &mut Ui, title: &str, res: Option<Result<Vec<crate::pwned::Breach>, String>>| {
                let Some(res) = res else { return };
                ui.add_space(12.0);
                match res {
                    Err(e) => {
                        ui.label(RichText::new(format!("{title}: {e}")).size(13.0).color(theme::AMBER));
                    }
                    Ok(list) if list.is_empty() => {
                        ui.label(RichText::new(format!("{title}: este correo no aparece en filtraciones conocidas.")).size(13.5).color(theme::GREEN).strong());
                    }
                    Ok(list) => {
                        ui.label(
                            RichText::new(format!("{title}: aparece en {} filtraciones.", list.len()))
                                .size(13.5)
                                .color(theme::RED)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        let w = ui.available_width();
                        for b in list.iter().take(25) {
                            let (row, _) = ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::hover());
                            ui.painter().text(pos2(row.left(), row.center().y), egui::Align2::LEFT_CENTER, &b.name, FontId::proportional(13.0), theme::TEXT);
                            ui.painter().text(pos2(row.left() + w * 0.45, row.center().y), egui::Align2::LEFT_CENTER, &b.date, FontId::proportional(12.5), theme::MUTED);
                        }
                        if list.len() > 25 {
                            ui.label(RichText::new(format!("… y {} más", list.len() - 25)).size(12.5).color(theme::MUTED));
                        }
                        ui.add_space(4.0);
                        helper_text(ui, "Cambia la contraseña en esos sitios y activa la verificación en dos pasos.");
                    }
                }
            };
            if mail_busy {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Consultando…").size(13.0).color(theme::MUTED));
                });
            } else {
                let a = self.mail_xon.lock().ok().and_then(|g| g.clone());
                show(ui, "XposedOrNot", a);
                let b = self.mail_hibp.lock().ok().and_then(|g| g.clone());
                show(ui, "Have I Been Pwned", b);
            }
        });
        if (go_xon || go_hibp) && !mail_busy && !self.mail_input.trim().is_empty() {
            let mail = self.mail_input.trim().to_string();
            self.mail_busy.store(true, AO::SeqCst);
            let (busy, ctx) = (self.mail_busy.clone(), ui.ctx().clone());
            if go_xon {
                let slot = self.mail_xon.clone();
                if let Ok(mut g) = self.mail_hibp.lock() {
                    *g = None;
                }
                std::thread::spawn(move || {
                    let r = crate::pwned::email_xon(&mail);
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                    busy.store(false, AO::SeqCst);
                    ctx.request_repaint();
                });
            } else {
                let slot = self.mail_hibp.clone();
                let key = st.hibp_key.clone();
                std::thread::spawn(move || {
                    let r = crate::pwned::email_hibp(&mail, &key);
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                    busy.store(false, AO::SeqCst);
                    ctx.request_repaint();
                });
            }
        }
    }

    fn gen_regenerate(&mut self) {
        let r = if self.gen_phrase_mode {
            crate::pwgen::passphrase(&self.gen_ph)
        } else {
            crate::pwgen::password(&self.gen_pw)
        };
        self.gen_value = r.unwrap_or_default();
        if let Ok(mut g) = self.gen_res.lock() {
            *g = None;
        }
    }

    /// Generador de contraseñas seguras (Privacidad › Contraseñas filtradas).
    fn ui_generator(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        if self.gen_value.is_empty() {
            self.gen_regenerate();
        }
        let mut changed = false;
        let gen_busy = self.gen_busy.load(AO::SeqCst);
        let (mut do_copy, mut do_check, mut do_new) = (false, false, false);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // Modo
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                if seg_btn(ui, "", "Contraseña", !self.gen_phrase_mode, Seg::Left) && self.gen_phrase_mode {
                    self.gen_phrase_mode = false;
                    changed = true;
                }
                if seg_btn(ui, "", "Frase de contraseña", self.gen_phrase_mode, Seg::Right) && !self.gen_phrase_mode {
                    self.gen_phrase_mode = true;
                    changed = true;
                }
            });
            ui.add_space(16.0);

            // Resultado grande en monoespaciada, con copiar y regenerar dentro
            let avail = ui.available_width();
            Frame::new()
                .fill(theme::BG)
                .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin { left: 14, right: 6, top: 6, bottom: 6 })
                .show(ui, |ui| {
                    ui.set_min_width(avail - 22.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let text_w = (ui.available_width() - 2.0 * 36.0 - 12.0).max(80.0);
                        let shown = if self.gen_show { self.gen_value.clone() } else { "•".repeat(self.gen_value.chars().count().min(64)) };
                        ui.allocate_ui_with_layout(Vec2::new(text_w, 40.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.set_min_width(text_w);
                            ui.add(egui::Label::new(RichText::new(shown).size(19.0).color(theme::TEXT).family(FontFamily::Monospace)).wrap());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if icon_btn(ui, ico::ARROWS_CLOCKWISE, "Generar otra") {
                                do_new = true;
                            }
                            if icon_btn(ui, ico::COPY, "Copiar") && !self.gen_value.is_empty() {
                                do_copy = true;
                            }
                        });
                    });
                });
            ui.add_space(12.0);

            // Fuerza
            let bits = if self.gen_phrase_mode { crate::pwgen::passphrase_bits(&self.gen_ph) } else { crate::pwgen::password_bits(&self.gen_pw) };
            let (lvl, idx) = crate::pwgen::strength_label(bits);
            let col = match idx {
                0 => theme::RED,
                1 => theme::AMBER,
                _ => theme::GREEN,
            };
            let label = format!("{lvl} · {} bits", bits.round() as i64);
            let lw = ui.painter().layout_no_wrap(label.clone(), FontId::proportional(13.0), col).size().x;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let bw = (ui.available_width() - lw - 10.0).max(80.0);
                let (bar, _) = ui.allocate_exact_size(Vec2::new(bw, 6.0), Sense::hover());
                ui.painter().rect_filled(bar, CornerRadius::same(3), theme::BTN);
                let frac = ((bits / 128.0) as f32).clamp(0.04, 1.0);
                let fill = Rect::from_min_size(bar.min, Vec2::new(bar.width() * frac, bar.height()));
                ui.painter().rect_filled(fill, CornerRadius::same(3), col);
                ui.label(RichText::new(label).size(13.0).color(col));
            });
            if let Some((_, at)) = &self.gen_clip {
                let left = 30u64.saturating_sub(at.elapsed().as_secs());
                ui.add_space(8.0);
                ui.label(RichText::new(format!("Copiada. El portapapeles se borrará en {left} s.")).size(12.5).color(theme::MUTED));
            } else if self.gen_clip_cleared {
                ui.add_space(8.0);
                ui.label(RichText::new("Portapapeles borrado.").size(12.5).color(theme::MUTED));
            }
            ui.add_space(16.0);
            ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), Stroke::new(1.0, theme::CARD_BORDER));
            ui.add_space(16.0);

            // Opciones
            if !self.gen_phrase_mode {
                let mut len = self.gen_pw.len as u32;
                slider_row(ui, "Longitud", &mut len, 8..=64, &mut changed, |v| v.to_string());
                if changed {
                    self.gen_pw.len = len as usize;
                }
                ui.add_space(12.0);
                // 4 tipos en cuadrícula 2x2
                let w = ui.available_width();
                let half = (w - 12.0) / 2.0;
                {
                let opts: [(&mut bool, &str); 4] = [
                    (&mut self.gen_pw.upper, "Mayúsculas (A-Z)"),
                    (&mut self.gen_pw.lower, "Minúsculas (a-z)"),
                    (&mut self.gen_pw.digits, "Números (0-9)"),
                    (&mut self.gen_pw.symbols, "Símbolos (!@#…)"),
                ];
                let mut it = opts.into_iter();
                for _ in 0..2 {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        for _ in 0..2 {
                            if let Some((flag, label)) = it.next() {
                                ui.allocate_ui_with_layout(Vec2::new(half, 22.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    if ui.checkbox(flag, RichText::new(label).size(13.0)).changed() {
                                        changed = true;
                                    }
                                });
                            }
                        }
                    });
                    ui.add_space(6.0);
                }
                }
                if ui.checkbox(&mut self.gen_pw.avoid_similar, RichText::new("Evitar caracteres parecidos (l, 1, I, O, 0, |)").size(13.0)).changed() {
                    changed = true;
                }
                if !(self.gen_pw.upper || self.gen_pw.lower || self.gen_pw.digits || self.gen_pw.symbols) {
                    self.gen_pw.lower = true;
                    changed = true;
                }
            } else {
                let mut n = self.gen_ph.words as u32;
                slider_row(ui, "Número de palabras", &mut n, 3..=12, &mut changed, |v| v.to_string());
                if changed {
                    self.gen_ph.words = n as usize;
                }
                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    ui.label(RichText::new("Separador").size(13.0).color(theme::MUTED));
                    for (c, label) in [('-', "Guion  -"), ('.', "Punto  ."), ('_', "Guion bajo  _"), (' ', "Espacio")] {
                        if ui.radio(self.gen_ph.sep == c, RichText::new(label).size(13.0)).clicked() && self.gen_ph.sep != c {
                            self.gen_ph.sep = c;
                            changed = true;
                        }
                    }
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    if ui.checkbox(&mut self.gen_ph.capitalize, RichText::new("Primera letra en mayúscula").size(13.0)).changed() {
                        changed = true;
                    }
                    if ui.checkbox(&mut self.gen_ph.add_digit, RichText::new("Añadir un número al final").size(13.0)).changed() {
                        changed = true;
                    }
                });
                ui.add_space(6.0);
                helper_text(ui, "Palabras de la lista larga de la EFF (7776 palabras, código abierto).");
            }

            ui.add_space(16.0);
            if form_btn(ui, ico::MAGNIFYING_GLASS, if gen_busy { "Comprobando…" } else { "Comprobar si está filtrada" }, false, !gen_busy && !self.gen_value.is_empty(), 230.0) {
                do_check = true;
            }
            let res = self.gen_res.lock().ok().and_then(|g| g.clone());
            if gen_busy {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Consultando…").size(13.0).color(theme::MUTED));
                });
            } else if let Some(r) = res {
                ui.add_space(8.0);
                match r {
                    Ok(0) => { ui.label(RichText::new("No aparece en filtraciones conocidas.").size(13.0).color(theme::GREEN).strong()); }
                    Ok(n) => { ui.label(RichText::new(format!("Apareció {} veces en filtraciones. Genera otra.", format_number(n))).size(13.0).color(theme::RED).strong()); }
                    Err(e) => { ui.label(RichText::new(e).size(13.0).color(theme::AMBER)); }
                }
            }
            ui.add_space(12.0);
            helper_text(ui, "Usa el generador aleatorio seguro del sistema. Lo generado no se guarda ni se anota.");
        });

        if do_new || changed {
            self.gen_regenerate();
        }
        if do_copy && !self.gen_value.is_empty() {
            ui.ctx().copy_text(self.gen_value.clone());
            self.gen_clip = Some((self.gen_value.clone(), Instant::now()));
            self.gen_clip_cleared = false;
        }
        if do_check && !gen_busy && !self.gen_value.is_empty() {
            let pw = self.gen_value.clone();
            self.gen_busy.store(true, AO::SeqCst);
            if let Ok(mut g) = self.gen_res.lock() {
                *g = None;
            }
            let (busy, slot, ctx) = (self.gen_busy.clone(), self.gen_res.clone(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = crate::pwned::password_count(&pw);
                drop(pw);
                if let Ok(mut g) = slot.lock() {
                    *g = Some(r);
                }
                busy.store(false, AO::SeqCst);
                ctx.request_repaint();
            });
        }
    }

    fn ui_connections(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        self.ui_page_title(ui, "Conexiones", "Qué programas se conectan a internet y a qué país, agrupados por programa. Se actualiza cada 2 s solo mientras ves esta pestaña.");
        let due = self.conn_last.map(|t| t.elapsed() >= Duration::from_secs(2)).unwrap_or(true);
        if due {
            self.conn_list = crate::conn::snapshot();
            self.conn_last = Some(Instant::now());
            let ctx = ui.ctx().clone();
            crate::conn::ensure_data(move || ctx.request_repaint());
        }
        ui.ctx().request_repaint_after(Duration::from_secs(2));

        let total = self.conn_list.iter().filter(|c| c.remote_ip.is_some()).count();
        let susp = self.conn_list.iter().filter(|c| c.suspicious()).count();
        let busy = self.conn_busy.load(AO::SeqCst);
        let mut action: Option<(String, bool)> = None;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{total} conexiones activas")).size(14.0).color(theme::TEXT).strong());
                ui.add_space(10.0);
                if susp > 0 {
                    ui.label(RichText::new(format!("{susp} sospechosas")).size(13.5).color(theme::AMBER));
                } else {
                    ui.label(RichText::new("ninguna sospechosa").size(13.5).color(theme::GREEN));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.conn_show_listen, RichText::new("Mostrar puertos en escucha y UDP").size(12.5));
                    ui.add_space(8.0);
                    ui.checkbox(&mut self.conn_only_susp, RichText::new("Solo sospechosas").size(12.5));
                });
            });
            if let Some(r) = self.conn_action.lock().ok().and_then(|g| g.clone()) {
                ui.add_space(6.0);
                match r {
                    Ok(m) => { ui.label(RichText::new(m).size(13.0).color(theme::GREEN)); }
                    Err(e) => { ui.label(RichText::new(e).size(13.0).color(theme::AMBER)); }
                }
            }
            if busy {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Esperando el permiso de administrador…").size(13.0).color(theme::MUTED));
                });
            }
            ui.add_space(10.0);
            ui.add_space(8.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.conn_search)
                    .desired_width((ui.available_width() - 20.0).max(60.0))
                    .min_size(Vec2::new(ui.available_width(), 32.0))
                    .vertical_align(egui::Align::Center)
                    .margin(Margin::symmetric(10, 6))
                    .hint_text("Buscar por programa, IP o país"),
            );
            ui.add_space(10.0);
            let blocked = crate::conn::blocked_ips();
            let q = self.conn_search.trim().to_lowercase();
            // Filtro y agrupación por programa.
            let mut groups: Vec<(String, Vec<&crate::conn::Conn>)> = Vec::new();
            for c in &self.conn_list {
                if self.conn_only_susp && !c.suspicious() {
                    continue;
                }
                if c.remote_ip.is_none() && !self.conn_show_listen {
                    continue;
                }
                if !q.is_empty() {
                    let hay = c.process.to_lowercase().contains(&q)
                        || c.country.to_lowercase().contains(&q)
                        || c.asn.to_lowercase().contains(&q)
                        || c.remote_ip.map(|i| i.to_string().contains(&q)).unwrap_or(false);
                    if !hay {
                        continue;
                    }
                }
                let key = c.process.to_lowercase();
                match groups.iter_mut().find(|g| g.0 == key) {
                    Some(g) => g.1.push(c),
                    None => groups.push((key, vec![c])),
                }
            }
            groups.sort_by(|a, b| {
                let sa = a.1.iter().any(|c| c.suspicious());
                let sb = b.1.iter().any(|c| c.suspicious());
                sb.cmp(&sa).then(b.1.len().cmp(&a.1.len())).then(a.0.cmp(&b.0))
            });
            let w = ui.available_width();
            let btn_w = 100.0;
            let aw = (w - btn_w).max(300.0);
            let cols = [30.0, aw * 0.36, aw * 0.54, aw * 0.80];
            let (hr, _) = ui.allocate_exact_size(Vec2::new(w, 22.0), Sense::hover());
            for (x, t) in [(cols[0], "Programa · destino"), (cols[1], "Conexiones · país"), (cols[2], "Países · organización"), (cols[3], "Estado")] {
                ui.painter().text(pos2(hr.left() + x, hr.center().y), egui::Align2::LEFT_CENTER, t, FontId::proportional(12.0), theme::DIM);
            }
            ui.painter().hline(hr.x_range(), hr.bottom(), Stroke::new(1.0, theme::CARD_BORDER));
            let fit_ctx = ui.ctx().clone();
            let fit = |t: &str, font: FontId, max_w: f32| -> String {
                let width = |x: &str| fit_ctx.fonts(|f| f.layout_no_wrap(x.to_string(), font.clone(), theme::TEXT).size().x);
                if width(t) <= max_w {
                    return t.to_string();
                }
                let chars: Vec<char> = t.chars().collect();
                let mut n = chars.len();
                while n > 1 {
                    n -= 1;
                    let cand: String = chars[..n].iter().collect::<String>() + "…";
                    if width(&cand) <= max_w {
                        return cand;
                    }
                }
                "…".to_string()
            };
            let mut toggle_key: Option<String> = None;
            for (key, list) in &groups {
                let g_susp = list.iter().any(|c| c.suspicious());
                let open = !q.is_empty() || self.conn_open.contains(key);
                // Fila del programa: una sola línea.
                let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 34.0), Sense::click());
                if resp.hovered() {
                    ui.painter().rect_filled(r, 4.0, theme::CARD_BORDER.gamma_multiply(0.35));
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    toggle_key = Some(key.clone());
                }
                let mut pids: Vec<u32> = list.iter().map(|c| c.pid).collect();
                pids.sort();
                pids.dedup();
                let name = &list[0].process;
                let mut cn: Vec<(String, usize)> = Vec::new();
                for c in list.iter() {
                    if c.country.is_empty() {
                        continue;
                    }
                    match cn.iter_mut().find(|x| x.0 == c.country) {
                        Some(x) => x.1 += 1,
                        None => cn.push((c.country.clone(), 1)),
                    }
                }
                cn.sort_by(|a, b| b.1.cmp(&a.1));
                let mut countries = cn.iter().take(2).map(|x| x.0.clone()).collect::<Vec<_>>().join(", ");
                if cn.len() > 2 {
                    countries.push_str(&format!(" +{}", cn.len() - 2));
                }
                if countries.is_empty() {
                    countries = "—".into();
                }
                let p = ui.painter();
                let cy = r.center().y;
                p.text(pos2(r.left() + 8.0, cy), egui::Align2::LEFT_CENTER, if open { ico::CARET_DOWN } else { ico::CARET_RIGHT }, FontId::proportional(13.0), theme::MUTED);
                let name_col = if g_susp { theme::AMBER } else { theme::TEXT };
                p.text(pos2(r.left() + cols[0], cy), egui::Align2::LEFT_CENTER, fit(name, FontId::proportional(13.5), cols[1] - cols[0] - 10.0), FontId::proportional(13.5), name_col);
                let n = list.len();
                p.text(pos2(r.left() + cols[1], cy), egui::Align2::LEFT_CENTER, format!("{n} {}", if n == 1 { "conexión" } else { "conexiones" }), FontId::proportional(12.5), theme::MUTED);
                p.text(pos2(r.left() + cols[2], cy), egui::Align2::LEFT_CENTER, fit(&countries, FontId::proportional(12.5), cols[3] - cols[2] - 10.0), FontId::proportional(12.5), theme::MUTED);
                if g_susp {
                    let ns = list.iter().filter(|c| c.suspicious()).count();
                    p.text(pos2(r.left() + cols[3], cy), egui::Align2::LEFT_CENTER, format!("{} {ns} sospechosa{}", ico::WARNING, if ns == 1 { "" } else { "s" }), FontId::proportional(12.0), theme::AMBER);
                }
                let tip = format!(
                    "{}\n{}\n{}",
                    name,
                    if pids.len() == 1 { format!("PID {}", pids[0]) } else { format!("{} procesos (PID {})", pids.len(), pids.iter().take(6).map(|x| x.to_string()).collect::<Vec<_>>().join(", ")) },
                    list[0].path
                );
                resp.on_hover_text(tip);
                ui.painter().hline(r.x_range(), r.bottom(), Stroke::new(1.0, theme::CARD_BORDER));
                if !open {
                    continue;
                }
                for c in list.iter() {
                    let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 28.0), Sense::hover());
                    let cy = r.center().y;
                    let p = ui.painter();
                    let dest = match c.remote_ip {
                        Some(ip) => format!("{}  {ip}:{}", c.proto, c.remote_port),
                        None => format!("{}  {}", c.proto, c.local),
                    };
                    let dcol = if c.suspicious() { theme::AMBER } else { theme::TEXT };
                    p.text(pos2(r.left() + cols[0], cy), egui::Align2::LEFT_CENTER, fit(&dest, FontId::proportional(12.5), cols[1] - cols[0] - 10.0), FontId::proportional(12.5), dcol);
                    let country = if c.country.is_empty() { "—" } else { c.country.as_str() };
                    p.text(pos2(r.left() + cols[1], cy), egui::Align2::LEFT_CENTER, fit(country, FontId::proportional(12.0), cols[2] - cols[1] - 10.0), FontId::proportional(12.0), theme::MUTED);
                    p.text(pos2(r.left() + cols[2], cy), egui::Align2::LEFT_CENTER, fit(if c.asn.is_empty() { "—" } else { c.asn.as_str() }, FontId::proportional(12.0), cols[3] - cols[2] - 10.0), FontId::proportional(12.0), theme::DIM);
                    let st = if c.remote_ip.is_none() && c.proto == "UDP" { "UDP" } else { c.state };
                    let (stxt, scol) = match c.flags.first() {
                        Some(f) => (f.clone(), theme::AMBER),
                        None => (st.to_string(), theme::MUTED),
                    };
                    p.text(pos2(r.left() + cols[3], cy), egui::Align2::LEFT_CENTER, fit(&stxt, FontId::proportional(12.0), (w - btn_w - cols[3] - 6.0).max(40.0)), FontId::proportional(12.0), scol);
                    let mut tip = format!("PID {} · {}", c.pid, c.process);
                    if !c.asn.is_empty() {
                        tip.push_str(&format!("\n{}", c.asn));
                    }
                    for f in &c.flags {
                        tip.push_str(&format!("\n⚠ {f}"));
                    }
                    resp.on_hover_text(tip);
                    if let Some(ip) = c.remote_ip {
                        let ips = ip.to_string();
                        let is_blocked = blocked.iter().any(|b| *b == ips);
                        let brect = Rect::from_min_size(pos2(r.right() - btn_w, r.top() + 2.0), Vec2::new(btn_w - 4.0, 24.0));
                        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(brect).layout(egui::Layout::right_to_left(egui::Align::Center)));
                        let label = if is_blocked { "Desbloquear" } else { "Bloquear" };
                        if text_btn(&mut child, label, if is_blocked { theme::MUTED } else { theme::ACCENT }) && !busy {
                            action = Some((ips, !is_blocked));
                        }
                    }
                }
                ui.painter().hline(egui::Rangef::new(r.left(), r.right()), ui.cursor().top(), Stroke::new(1.0, theme::CARD_BORDER));
            }
            if let Some(k) = toggle_key {
                if !self.conn_open.remove(&k) {
                    self.conn_open.insert(k);
                }
            }
            if groups.is_empty() {
                ui.add_space(10.0);
                ui.label(RichText::new("No hay conexiones que mostrar.").size(13.0).color(theme::MUTED));
            }
        });
        ui.add_space(8.0);
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "{} · Listas abiertas: Feodo Tracker (abuse.ch), Spamhaus DROP y nodos de salida de Tor. «Bloquear» crea una regla en el Firewall de Windows (pide permiso de administrador).",
                    crate::conn::data_status()
                ))
                .size(11.5)
                .color(theme::DIM),
            )
            .wrap(),
        );
        if let Some((ip, block)) = action {
            self.conn_busy.store(true, AO::SeqCst);
            if let Ok(mut g) = self.conn_action.lock() {
                *g = None;
            }
            let (b, slot, ctx) = (self.conn_busy.clone(), self.conn_action.clone(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = crate::conn::set_block(&ip, block).map(|_| {
                    if block { format!("IP {ip} bloqueada en el Firewall de Windows.") } else { format!("IP {ip} desbloqueada.") }
                });
                if let Ok(mut g) = slot.lock() {
                    *g = Some(r);
                }
                b.store(false, AO::SeqCst);
                ctx.request_repaint();
            });
        }
    }

    fn ui_devices(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        self.ui_page_title(ui, "Cámara y micrófono", "Bloquea la cámara o el micrófono para todas las apps y entérate cuando alguna los usa.");
        let busy = self.dev_busy.load(AO::SeqCst);
        let mut toggle: Option<(crate::privacy::Cap, bool)> = None;
        let using = crate::privacy::in_use();
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            for cap in [crate::privacy::Cap::Webcam, crate::privacy::Cap::Microphone] {
                let st = crate::privacy::state(cap);
                let blocked = st == crate::privacy::State::Blocked;
                let icon = if cap == crate::privacy::Cap::Webcam { ico::WEBCAM } else { ico::MICROPHONE };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(20.0).color(theme::TEXT));
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(RichText::new(cap.label()).size(14.5).color(theme::TEXT).strong());
                        let fem = cap == crate::privacy::Cap::Webcam;
                        let (t, col) = match st {
                            crate::privacy::State::Blocked => (if fem { "Bloqueada para todas las apps (confirmado en Windows)" } else { "Bloqueado para todas las apps (confirmado en Windows)" }, theme::GREEN),
                            crate::privacy::State::Weak => (if fem { "Marcada como bloqueada, pero Windows aún la deja usar. Activa «Bloquear» para aplicarlo." } else { "Marcado como bloqueado, pero Windows aún lo deja usar. Activa «Bloquear» para aplicarlo." }, theme::AMBER),
                            crate::privacy::State::Free => (if fem { "Permitida (según la configuración de Windows)" } else { "Permitido (según la configuración de Windows)" }, theme::MUTED),
                        };
                        ui.label(RichText::new(t).size(12.5).color(col));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let mut on = blocked;
                        ui.add_enabled_ui(!busy, |ui| {
                            if toggle_switch(ui, &mut on).changed() {
                                toggle = Some((cap, on));
                            }
                        });
                        ui.label(RichText::new("Bloquear").size(13.0).color(theme::MUTED));
                    });
                });
                let now: Vec<String> = using.iter().filter(|(c, _)| *c == cap).map(|(_, a)| a.clone()).collect();
                if !now.is_empty() {
                    ui.label(RichText::new(format!("En uso ahora: {}", now.join(", "))).size(12.5).color(theme::AMBER));
                }
                ui.add_space(10.0);
            }
            if busy {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Esperando el permiso de administrador…").size(13.0).color(theme::MUTED));
                });
            }
            if let Some(r) = self.dev_action.lock().ok().and_then(|g| g.clone()) {
                match r {
                    Ok(m) => { ui.label(RichText::new(m).size(13.0).color(theme::GREEN)); }
                    Err(e) => { ui.label(RichText::new(e).size(13.0).color(theme::AMBER)); }
                }
            }
            ui.add(
                egui::Label::new(
                    RichText::new("El bloqueo activa la directiva de Windows «Permitir que las apps accedan a la cámara/micrófono = denegar», que frena también a la app Cámara y a las apps de escritorio. Al desbloquear se restaura el valor anterior. Windows pide permiso de administrador y el estado se vuelve a leer del sistema.")
                        .size(12.0)
                        .color(theme::MUTED),
                )
                .wrap(),
            );
        });
        ui.add_space(20.0);
        let rows = crate::privacy::grouped(&crate::privacy::history());
        let exp_id = egui::Id::new("dev_hist_expanded");
        let mut expanded = ui.data(|d| d.get_temp::<bool>(exp_id)).unwrap_or(false);
        let mut clear = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Historial de uso").size(16.0).color(theme::TEXT).strong());
            ui.add_space(8.0);
            ui.label(RichText::new(format!("últimos {} días", crate::privacy::KEEP_DAYS)).size(12.5).color(theme::DIM));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !rows.is_empty() && ui.add(egui::Button::new(RichText::new("Borrar historial").size(12.5)).small()).clicked() {
                    clear = true;
                }
            });
        });
        ui.add_space(8.0);
        const SHOWN: usize = 6;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if rows.is_empty() {
                ui.label(RichText::new("Todavía no se registró ningún uso de la cámara o el micrófono.").size(13.0).color(theme::MUTED));
            }
            let take = if expanded { rows.len() } else { SHOWN.min(rows.len()) };
            for (n, r) in rows.iter().take(take).enumerate() {
                if n > 0 {
                    ui.add_space(4.0);
                    ui.separator();
                    ui.add_space(4.0);
                }
                ui.horizontal(|ui| {
                    let icons = match (r.cam, r.mic) {
                        (true, true) => format!("{} {}", ico::WEBCAM, ico::MICROPHONE),
                        (true, false) => ico::WEBCAM.to_string(),
                        _ => ico::MICROPHONE.to_string(),
                    };
                    ui.add_sized([46.0, 18.0], egui::Label::new(RichText::new(icons).size(15.0).color(theme::MUTED)));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(RichText::new(&r.app).size(13.5).color(theme::TEXT).strong());
                        let what = match (r.cam, r.mic) {
                            (true, true) => "Cámara y micrófono",
                            (true, false) => "Cámara",
                            _ => "Micrófono",
                        };
                        ui.label(RichText::new(what).size(12.0).color(theme::DIM));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                                ui.label(RichText::new(format!("Último uso: {}", crate::privacy::fmt_time(r.last))).size(12.5).color(theme::TEXT));
                                let (t, c) = if r.blocked {
                                    (format!("{} hoy · bloqueado", r.today), theme::GREEN)
                                } else {
                                    (if r.today == 1 { "1 vez hoy".to_string() } else { format!("{} veces hoy", r.today) }, theme::DIM)
                                };
                                ui.label(RichText::new(if r.today == 0 { "Hoy: sin uso".to_string() } else { t }).size(12.0).color(c));
                            });
                        });
                    });
                });
            }
            if rows.len() > SHOWN {
                ui.add_space(8.0);
                let label = if expanded { "Ver menos".to_string() } else { format!("Ver todo ({})", rows.len()) };
                if ui.add(egui::Button::new(RichText::new(label).size(12.5)).small()).clicked() {
                    expanded = !expanded;
                }
            }
        });
        ui.data_mut(|d| d.insert_temp(exp_id, expanded));
        if clear {
            crate::privacy::clear_history();
        }
        if let Some((cap, block)) = toggle {
            self.dev_busy.store(true, AO::SeqCst);
            if let Ok(mut g) = self.dev_action.lock() {
                *g = None;
            }
            let (b, slot, ctx) = (self.dev_busy.clone(), self.dev_action.clone(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = crate::privacy::set_blocked(cap, block).map(|_| {
                    let fem = cap == crate::privacy::Cap::Webcam;
                    match (block, fem) {
                        (true, true) => "Cámara bloqueada para todas las apps.".to_string(),
                        (true, false) => "Micrófono bloqueado para todas las apps.".to_string(),
                        (false, true) => "Cámara desbloqueada.".to_string(),
                        (false, false) => "Micrófono desbloqueado.".to_string(),
                    }
                });
                if let Ok(mut g) = slot.lock() {
                    *g = Some(r);
                }
                b.store(false, AO::SeqCst);
                ctx.request_repaint();
            });
        }
    }

    fn vault_lock(&mut self, why: &str) {
        use zeroize::Zeroize;
        if self.vault.is_some() {
            self.vault = None;
            self.vault_msg = Some((why.to_string(), true));
        }
        self.vault_master.zeroize();
        self.vault_master2.zeroize();
        self.vault_phrase_input.zeroize();
        self.vault_pw_new.zeroize();
        self.vault_pw_new2.zeroize();
        if let Some(e) = self.vault_edit.as_mut() {
            e.password.zeroize();
        }
        self.vault_edit = None;
        self.vault_sel = None;
        self.vault_reveal = false;
        self.vault_confirm_delete = false;
        self.vault_settings = false;
        if let Ok(mut g) = self.vault_hibp.lock() {
            *g = None;
        }
    }

    fn ui_vault(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        use zeroize::Zeroize;
        self.ui_page_title(
            ui,
            "Bodega de claves",
            "Guarda tus contraseñas cifradas en tu PC, en formato KeePass (KDBX4). Se bloquea sola al minimizar o tras 5 minutos sin actividad.",
        );
        // Resultado de abrir/crear en segundo plano (Argon2 tarda un poco).
        let done = self.vault_result.lock().ok().and_then(|mut g| g.take());
        if let Some(r) = done {
            match r {
                Ok((v, m)) => {
                    if let Some(v) = v {
                        self.vault = Some(v);
                    }
                    self.vault_last_active = Instant::now();
                    self.vault_msg = if m.is_empty() { None } else { Some((m, true)) };
                }
                Err(e) => self.vault_msg = Some((e, false)),
            }
            self.vault_master.zeroize();
            self.vault_master2.zeroize();
            self.vault_phrase_input.zeroize();
            if self.vault.is_some() {
                self.vault_recover = false;
            }
        }
        let busy = self.vault_busy.load(AO::SeqCst);

        // Frase de recuperación recién creada: se muestra una sola vez.
        if let Some(ph) = self.vault_new_phrase.lock().ok().and_then(|mut g| g.take()) {
            self.vault_phrase_show = Some(ph);
            self.vault_phrase_ack = false;
        }
        if self.vault_phrase_show.is_some() {
            self.ui_vault_phrase(ui);
            return;
        }

        if self.vault.is_none() {
            let exists = crate::vault::exists();
            let has_rec = crate::vault::has_recovery();
            let recover = exists && self.vault_recover;
            let (mut submit, mut submit_rec, mut ask_wipe, mut back) = (false, false, false, false);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let title = if recover { "Entrar con la frase de recuperación" } else if exists { "Bodega bloqueada" } else { "Crear tu bodega de claves" };
                ui.label(RichText::new(title).size(16.0).color(theme::TEXT).strong());
                ui.add_space(6.0);
                ui.label(
                    RichText::new(if recover {
                        "Escribe la frase de recuperación y elige una contraseña maestra nueva."
                    } else if exists {
                        "Escribe la contraseña maestra para abrirla."
                    } else {
                        "Elige una contraseña maestra. Es la llave de la bodega."
                    })
                    .size(13.0)
                    .color(theme::MUTED),
                );
                ui.add_space(12.0);
                if recover {
                    if has_rec {
                        ui.add(egui::TextEdit::singleline(&mut self.vault_phrase_input).desired_width(460.0).hint_text("Frase de recuperación (7 palabras)"));
                        ui.add_space(8.0);
                        ui.add(egui::TextEdit::singleline(&mut self.vault_master).password(true).desired_width(360.0).hint_text("Contraseña maestra nueva"));
                        ui.add_space(8.0);
                        let r2 = ui.add(egui::TextEdit::singleline(&mut self.vault_master2).password(true).desired_width(360.0).hint_text("Repite la contraseña maestra nueva"));
                        if r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit_rec = true;
                        }
                        ui.add_space(12.0);
                        let ok = !busy && !self.vault_phrase_input.trim().is_empty() && !self.vault_master.is_empty();
                        if action_btn(ui, ico::LOCK_KEY_OPEN, if busy { "Abriendo…" } else { "Restablecer y abrir" }, true, ok, Some(200.0)) {
                            submit_rec = true;
                        }
                    } else {
                        ui.label(RichText::new("Esta bodega se creó sin frase de recuperación, así que solo se puede abrir con la contraseña maestra.").size(13.0).color(theme::AMBER));
                    }
                    ui.add_space(8.0);
                    if link_btn(ui, "Volver") {
                        back = true;
                    }
                } else {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.vault_master).password(true).desired_width(360.0).hint_text("Contraseña maestra"));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        submit = true;
                    }
                    if !exists {
                        ui.add_space(8.0);
                        let r2 = ui.add(egui::TextEdit::singleline(&mut self.vault_master2).password(true).desired_width(360.0).hint_text("Repite la contraseña maestra"));
                        if r2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit = true;
                        }
                        ui.add_space(10.0);
                        ui.checkbox(&mut self.vault_make_recovery, RichText::new("Crear frase de recuperación (recomendada)").size(13.0));
                        helper_text(ui, "Una frase de 7 palabras para volver a entrar si olvidas la contraseña maestra. Se muestra una sola vez: anótala en papel.");
                    }
                    ui.add_space(12.0);
                    if action_btn(ui, ico::LOCK_KEY_OPEN, if busy { "Abriendo…" } else if exists { "Abrir bodega" } else { "Crear bodega" }, true, !busy && !self.vault_master.is_empty(), Some(180.0)) {
                        submit = true;
                    }
                    if exists {
                        ui.add_space(8.0);
                        if link_btn(ui, "¿Olvidaste tu contraseña maestra?") {
                            self.vault_recover = true;
                            self.vault_msg = None;
                        }
                    }
                }
                if let Some((m, ok)) = &self.vault_msg {
                    ui.add_space(8.0);
                    ui.label(RichText::new(m).size(13.0).color(if *ok { theme::GREEN } else { theme::AMBER }));
                }
                ui.add_space(14.0);
                ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), Stroke::new(1.0, theme::CARD_BORDER));
                ui.add_space(10.0);
                ui.add(
                    egui::Label::new(
                        RichText::new("Importante: si pierdes la contraseña maestra y también la frase de recuperación, nadie puede recuperar las claves guardadas, ni siquiera Valkorguard. Guarda ambas en un lugar seguro y haz copias de seguridad del archivo de la bodega.")
                            .size(12.5)
                            .color(theme::AMBER),
                    )
                    .wrap(),
                );
                ui.add_space(6.0);
                ui.label(RichText::new(format!("Archivo: {}", crate::vault::vault_path().display())).size(11.5).color(theme::DIM));
                if exists {
                    ui.add_space(10.0);
                    if text_btn(ui, "Borrar bodega y crear una nueva", theme::RED) {
                        ask_wipe = true;
                    }
                }
            });
            if back {
                self.vault_recover = false;
                self.vault_msg = None;
                use zeroize::Zeroize;
                self.vault_phrase_input.zeroize();
                self.vault_master.zeroize();
                self.vault_master2.zeroize();
            }
            if ask_wipe {
                self.vault_confirm_wipe = true;
                self.vault_wipe_text.clear();
            }
            if self.vault_confirm_wipe {
                let (mut do_wipe, mut cancel) = (false, false);
                egui::Window::new("Borrar la bodega")
                    .title_bar(false)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .frame(theme::card().stroke(Stroke::new(1.0, theme::RED)).shadow(egui::Shadow { offset: [0, 6], blur: 24, spread: 0, color: Color32::from_black_alpha(160) }))
                    .show(ui.ctx(), |ui| {
                        ui.set_width(420.0);
                        ui.label(RichText::new("¿Borrar la bodega y crear una nueva?").size(16.0).color(theme::TEXT).strong());
                        ui.add_space(8.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new("Las claves guardadas dejarán de estar disponibles en Valkorguard. Por seguridad el archivo no se destruye: se mueve a una copia de respaldo (Bodega.kdbx.bak-fecha) en la misma carpeta, que puedes borrar tú después. Si ya no recuerdas ni la contraseña ni la frase, esas claves no se pueden recuperar.")
                                    .size(13.0)
                                    .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                        ui.add_space(10.0);
                        ui.label(RichText::new("Escribe BORRAR para confirmar").size(12.5).color(theme::TEXT));
                        ui.add_space(4.0);
                        ui.add(egui::TextEdit::singleline(&mut self.vault_wipe_text).desired_width(200.0).hint_text("BORRAR"));
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if action_btn(ui, "", "Cancelar", false, true, Some(120.0)) {
                                cancel = true;
                            }
                            let ok = self.vault_wipe_text.trim() == "BORRAR";
                            let b = egui::Button::new(RichText::new("Sí, borrar").size(14.0).color(Color32::WHITE).strong())
                                .fill(if ok { theme::RED } else { theme::BTN })
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new(140.0, 36.0));
                            if ui.add_enabled(ok, b).clicked() {
                                do_wipe = true;
                            }
                        });
                    });
                if cancel {
                    self.vault_confirm_wipe = false;
                    self.vault_wipe_text.clear();
                }
                if do_wipe {
                    self.vault_confirm_wipe = false;
                    self.vault_wipe_text.clear();
                    match crate::vault::archive() {
                        Ok((dir, name)) => {
                            self.vault_recover = false;
                            self.vault_msg = Some((format!("Listo. La bodega anterior quedó como «{name}» en {}. Ya puedes crear una nueva.", dir.display()), true));
                        }
                        Err(e) => self.vault_msg = Some((e, false)),
                    }
                }
            }
            if submit_rec && !busy && !self.vault_phrase_input.trim().is_empty() {
                if self.vault_master != self.vault_master2 {
                    self.vault_msg = Some(("Las dos contraseñas no coinciden.".into(), false));
                    return;
                }
                let phrase = zeroize::Zeroizing::new(self.vault_phrase_input.clone());
                let master = zeroize::Zeroizing::new(self.vault_master.clone());
                self.vault_busy.store(true, AO::SeqCst);
                let (b, slot, ctx) = (self.vault_busy.clone(), self.vault_result.clone(), ui.ctx().clone());
                std::thread::spawn(move || {
                    let r = crate::vault::Vault::reset_master(&phrase, &master).map(|v| (Some(v), "Contraseña maestra restablecida. La misma frase de recuperación sigue valiendo.".to_string()));
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                    b.store(false, AO::SeqCst);
                    ctx.request_repaint();
                });
            }
            if submit && !busy && !self.vault_master.is_empty() {
                if !exists && self.vault_master != self.vault_master2 {
                    self.vault_msg = Some(("Las dos contraseñas no coinciden.".into(), false));
                    return;
                }
                let master = zeroize::Zeroizing::new(self.vault_master.clone());
                let make_rec = self.vault_make_recovery && !exists;
                self.vault_busy.store(true, AO::SeqCst);
                let (b, slot, ctx, pslot) = (self.vault_busy.clone(), self.vault_result.clone(), ui.ctx().clone(), self.vault_new_phrase.clone());
                std::thread::spawn(move || {
                    let r = if exists { crate::vault::Vault::open(&master) } else { crate::vault::Vault::create(&master) };
                    let r = r.map(|v| {
                        let mut msg = String::new();
                        if make_rec {
                            match crate::vault::new_phrase().and_then(|ph| v.set_recovery(&ph).map(|_| ph)) {
                                Ok(ph) => {
                                    if let Ok(mut g) = pslot.lock() {
                                        *g = Some(ph);
                                    }
                                }
                                Err(e) => msg = format!("La bodega se creó, pero no se pudo crear la frase de recuperación: {e}"),
                            }
                        }
                        (Some(v), msg)
                    });
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(r);
                    }
                    b.store(false, AO::SeqCst);
                    ctx.request_repaint();
                });
            }
            return;
        }

        // ---------------- Bodega abierta ----------------
        self.vault_last_active_check(ui);
        let entries = self.vault.as_ref().map(|v| v.entries()).unwrap_or_default();
        let q = self.vault_search.trim().to_lowercase();
        let filtered: Vec<crate::vault::EntryView> = entries
            .iter()
            .filter(|e| q.is_empty() || e.title.to_lowercase().contains(&q) || e.username.to_lowercase().contains(&q) || e.url.to_lowercase().contains(&q))
            .cloned()
            .collect();

        let (mut lock_now, mut add_new, mut do_export) = (false, false, false);
        let mut open_settings = false;
        let mut select: Option<String> = None;
        if self.vault_settings {
            ui.horizontal(|ui| {
                if action_btn(ui, ico::ARROW_LEFT, "Volver", false, true, Some(120.0)) {
                    self.vault_settings = false;
                }
                ui.add_space(8.0);
                ui.label(RichText::new("Ajustes de la bodega").size(16.0).color(theme::TEXT).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if action_btn(ui, ico::LOCK_KEY, "Bloquear", false, true, Some(130.0)) {
                        lock_now = true;
                    }
                });
            });
            ui.add_space(14.0);
            if let Some((m, ok)) = self.vault_msg.clone() {
                ui.label(RichText::new(m).size(13.0).color(if ok { theme::GREEN } else { theme::AMBER }));
                ui.add_space(8.0);
            }
            if self.ui_vault_security(ui) {
                do_export = true;
            }
        }
        if !self.vault_settings {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.vault_search)
                    .desired_width(280.0)
                    .hint_text("Buscar por título, usuario o URL"),
            );
            ui.add_space(6.0);
            if action_btn(ui, ico::PLUS, "Nueva entrada", true, true, Some(160.0)) {
                add_new = true;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if action_btn(ui, ico::LOCK_KEY, "Bloquear", false, true, Some(130.0)) {
                    lock_now = true;
                }
                ui.add_space(6.0);
                if action_btn(ui, ico::GEAR, "Ajustes", false, true, Some(120.0)) {
                    open_settings = true;
                }
            });
        });
        ui.add_space(10.0);
        if let Some((m, ok)) = self.vault_msg.clone() {
            ui.label(RichText::new(m).size(13.0).color(if ok { theme::GREEN } else { theme::AMBER }));
            ui.add_space(8.0);
        }
        if let Some((_, at)) = &self.vault_clip {
            let left = 30u64.saturating_sub(at.elapsed().as_secs());
            if self.vault.is_some() && !self.vault_settings {
                ui.label(RichText::new(format!("Copiado. El portapapeles se borrará en {left} s.")).size(12.5).color(theme::MUTED));
                ui.add_space(8.0);
            }
        }

        ui.horizontal_top(|ui| {
            // Lista
            let list_w = 270.0;
            ui.allocate_ui_with_layout(Vec2::new(list_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                theme::card().show(ui, |ui| {
                    ui.set_min_width(list_w - 34.0);
                    ui.set_max_width(list_w - 34.0);
                    ui.set_min_height((ui.clip_rect().bottom() - ui.cursor().top() - 40.0).clamp(220.0, 900.0));
                    ui.label(RichText::new(format!("{} entradas", filtered.len())).size(12.0).color(theme::DIM));
                    ui.add_space(6.0);
                    if filtered.is_empty() {
                        ui.label(RichText::new(if entries.is_empty() { "La bodega está vacía." } else { "Sin resultados." }).size(13.0).color(theme::MUTED));
                    }
                    for e in &filtered {
                        let sel = self.vault_sel.as_deref() == Some(e.id.as_str());
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), Sense::click());
                        if sel || resp.hovered() {
                            ui.painter().rect_filled(r, CornerRadius::same(6), theme::BTN);
                        }
                        if sel {
                            ui.painter().rect_filled(Rect::from_min_size(r.min, Vec2::new(3.0, r.height())), CornerRadius::same(2), theme::ACCENT);
                        }
                        let title = if e.title.is_empty() { "(sin título)" } else { &e.title };
                        ui.painter().text(pos2(r.left() + 12.0, r.top() + 13.0), egui::Align2::LEFT_CENTER, title, FontId::proportional(13.5), theme::TEXT);
                        ui.painter().text(pos2(r.left() + 12.0, r.top() + 31.0), egui::Align2::LEFT_CENTER, &e.username, FontId::proportional(11.5), theme::MUTED);
                        if resp.clicked() {
                            select = Some(e.id.clone());
                        }
                    }
                });
            });
            ui.add_space(12.0);
            // Detalle / edición
            ui.vertical(|ui| {
                self.ui_vault_detail(ui);
            });
        });

        }
        if open_settings {
            self.vault_settings = true;
            self.vault_msg = None;
        }

        if let Some(id) = select {
            self.vault_sel = Some(id.clone());
            self.vault_reveal = false;
            self.vault_confirm_delete = false;
            if let Some(v) = &self.vault {
                if let Some((t, u, p, url, n)) = v.get(&id) {
                    self.vault_edit = Some(VaultEdit { id: Some(id), title: t, user: u, password: p.to_string(), url, notes: n, show: false });
                }
            }
        }
        if add_new {
            self.vault_sel = None;
            self.vault_edit = Some(VaultEdit { show: true, ..Default::default() });
            self.vault_confirm_delete = false;
        }
        if lock_now {
            self.vault_lock("Bodega bloqueada.");
        }
        if do_export {
            if let Some(dest) = rfd::FileDialog::new().set_file_name("Bodega-Valkorguard.kdbx").add_filter("KeePass", &["kdbx"]).save_file() {
                let r = self.vault.as_ref().map(|v| v.export(&dest));
                self.vault_msg = Some(match r {
                    Some(Ok(())) => ("Copia de seguridad guardada. Se puede abrir con KeePassXC.".into(), true),
                    Some(Err(e)) => (e, false),
                    None => ("La bodega está bloqueada.".into(), false),
                });
            }
        }
    }

    /// Pantalla de «frase de recuperación»: se muestra una sola vez y hay que confirmar que se guardó.
    fn ui_vault_phrase(&mut self, ui: &mut Ui) {
        let Some(ph) = self.vault_phrase_show.clone() else { return };
        let (mut copy, mut done) = (false, false);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new("Tu frase de recuperación").size(16.0).color(theme::TEXT).strong());
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new("Anótala en papel y guárdala en un lugar seguro, lejos de este PC. Con ella puedes volver a entrar si olvidas la contraseña maestra. No se vuelve a mostrar y Valkorguard no guarda una copia.")
                        .size(13.0)
                        .color(theme::MUTED),
                )
                .wrap(),
            );
            ui.add_space(14.0);
            let avail = ui.available_width();
            Frame::new()
                .fill(theme::BG)
                .stroke(Stroke::new(1.0, theme::CARD_BORDER))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_min_width(avail - 34.0);
                    ui.add(egui::Label::new(RichText::new(ph.as_str()).size(19.0).color(theme::TEXT).family(FontFamily::Monospace)).wrap());
                });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if action_btn(ui, ico::COPY, "Copiar", false, true, Some(130.0)) {
                    copy = true;
                }
                if let Some((_, at)) = &self.vault_clip {
                    let left = 30u64.saturating_sub(at.elapsed().as_secs());
                    ui.label(RichText::new(format!("Copiada. El portapapeles se borrará en {left} s.")).size(12.5).color(theme::MUTED));
                }
            });
            ui.add_space(14.0);
            ui.checkbox(&mut self.vault_phrase_ack, RichText::new("La guardé en un lugar seguro").size(13.5));
            ui.add_space(12.0);
            if action_btn(ui, ico::CHECK, "Continuar", true, self.vault_phrase_ack, Some(160.0)) {
                done = true;
            }
            ui.add_space(10.0);
            helper_text(ui, "Si pierdes la contraseña maestra y también esta frase, las claves no se pueden recuperar.");
        });
        if copy {
            ui.ctx().copy_text(ph.to_string());
            self.vault_clip = Some((ph.to_string(), Instant::now()));
        }
        if done && self.vault_phrase_ack {
            self.vault_phrase_show = None;
            self.vault_phrase_ack = false;
        }
    }

    /// Vista «Ajustes de la bodega»: frase de recuperación, contraseña maestra, copia de seguridad y archivo.
    /// Devuelve true si se pidió una copia de seguridad.
    fn ui_vault_security(&mut self, ui: &mut Ui) -> bool {
        let has_rec = crate::vault::has_recovery();
        let (mut make_phrase, mut change, mut export) = (false, false, false);
        let w = ui.available_width().min(760.0);
        ui.allocate_ui_with_layout(Vec2::new(w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
            ui.set_width(w);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                card_heading(ui, ico::KEY, "Frase de recuperación");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(if has_rec { "Activa" } else { "Sin frase de recuperación" }).size(13.5).color(if has_rec { theme::GREEN } else { theme::AMBER }).strong());
                        helper_text(ui, if has_rec { "Si olvidas la contraseña maestra, usa «¿Olvidaste tu contraseña maestra?» al desbloquear." } else { "Si olvidas la contraseña maestra no podrás recuperar las claves." });
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if form_btn(ui, "", if has_rec { "Generar frase nueva" } else { "Crear frase de recuperación" }, false, true, if has_rec { 180.0 } else { 230.0 }) {
                            make_phrase = true;
                        }
                    });
                });
            });
            ui.add_space(16.0);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                card_heading(ui, ico::LOCK_KEY, "Cambiar la contraseña maestra");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let fw = ((ui.available_width() - 130.0 - 16.0) / 2.0).clamp(120.0, 300.0);
                    ui.add(egui::TextEdit::singleline(&mut self.vault_pw_new).password(true).desired_width((fw - 20.0).max(60.0)).min_size(Vec2::new(fw, FIELD_H)).vertical_align(egui::Align::Center).margin(Margin::symmetric(10, 6)).hint_text("Contraseña nueva"));
                    ui.add(egui::TextEdit::singleline(&mut self.vault_pw_new2).password(true).desired_width((fw - 20.0).max(60.0)).min_size(Vec2::new(fw, FIELD_H)).vertical_align(egui::Align::Center).margin(Margin::symmetric(10, 6)).hint_text("Repite la nueva"));
                    if form_btn(ui, "", "Cambiar", true, !self.vault_pw_new.is_empty(), 130.0) {
                        change = true;
                    }
                });
                if has_rec {
                    ui.add_space(6.0);
                    helper_text(ui, "Al cambiarla se crea una frase de recuperación nueva, y la anterior deja de valer.");
                }
            });
            ui.add_space(16.0);
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                card_heading(ui, ico::DOWNLOAD_SIMPLE, "Copia de seguridad");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Archivo de la bodega").size(13.5).color(theme::TEXT));
                        helper_text(ui, &crate::vault::vault_path().display().to_string());
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if form_btn(ui, "", "Guardar copia…", false, true, 160.0) {
                            export = true;
                        }
                    });
                });
                ui.add_space(6.0);
                helper_text(ui, "La copia es el mismo archivo cifrado y se puede abrir con KeePassXC con tu contraseña maestra.");
            });
        });
        use zeroize::Zeroize;
        if make_phrase {
            let r = crate::vault::new_phrase().and_then(|ph| match self.vault.as_ref() {
                Some(v) => v.set_recovery(&ph).map(|_| ph),
                None => Err("La bodega está bloqueada.".to_string()),
            });
            match r {
                Ok(ph) => {
                    self.vault_phrase_show = Some(ph);
                    self.vault_phrase_ack = false;
                }
                Err(e) => self.vault_msg = Some((e, false)),
            }
        }
        if change {
            if self.vault_pw_new != self.vault_pw_new2 {
                self.vault_msg = Some(("Las dos contraseñas no coinciden.".into(), false));
            } else {
                let newm = zeroize::Zeroizing::new(self.vault_pw_new.clone());
                let r = match self.vault.as_mut() {
                    Some(v) => v.change_master(&newm),
                    None => Err("La bodega está bloqueada.".to_string()),
                };
                match r {
                    Ok(Some(ph)) => {
                        self.vault_phrase_show = Some(ph);
                        self.vault_phrase_ack = false;
                        self.vault_msg = Some(("Contraseña maestra cambiada. Guarda la frase de recuperación nueva.".into(), true));
                    }
                    Ok(None) => self.vault_msg = Some(("Contraseña maestra cambiada.".into(), true)),
                    Err(e) => self.vault_msg = Some((e, false)),
                }
                self.vault_pw_new.zeroize();
                self.vault_pw_new2.zeroize();
            }
        }
        export
    }

    fn vault_last_active_check(&mut self, ui: &Ui) {
        let active = ui.input(|i| !i.events.is_empty());
        if active {
            self.vault_last_active = Instant::now();
        }
    }

    fn ui_vault_detail(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        let Some(mut ed) = self.vault_edit.clone() else {
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.set_min_height((ui.clip_rect().bottom() - ui.cursor().top() - 40.0).clamp(220.0, 900.0));
                ui.label(RichText::new("Elige una entrada de la lista o crea una nueva.").size(13.5).color(theme::MUTED));
            });
            return;
        };
        let (mut save, mut cancel, mut delete, mut gen, mut copy_pw, mut copy_user, mut check) = (false, false, false, false, false, false, false);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(if ed.id.is_some() { "Editar entrada" } else { "Nueva entrada" }).size(16.0).color(theme::TEXT).strong());
            ui.add_space(10.0);
            let fw = ui.available_width();
            egui::Grid::new("vault_form").num_columns(2).spacing(Vec2::new(12.0, 10.0)).show(ui, |ui| {
                ui.label(RichText::new("Título").size(13.0).color(theme::MUTED));
                ui.add(egui::TextEdit::singleline(&mut ed.title).desired_width(fw - 120.0));
                ui.end_row();
                ui.label(RichText::new("Usuario").size(13.0).color(theme::MUTED));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut ed.user).desired_width(fw - 230.0));
                    if text_btn(ui, "Copiar", theme::ACCENT) {
                        copy_user = true;
                    }
                });
                ui.end_row();
                ui.label(RichText::new("Contraseña").size(13.0).color(theme::MUTED));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut ed.password).password(!ed.show).desired_width(fw - 230.0));
                    if text_btn(ui, if ed.show { "Ocultar" } else { "Mostrar" }, theme::MUTED) {
                        ed.show = !ed.show;
                    }
                });
                ui.end_row();
                ui.label("");
                ui.horizontal(|ui| {
                    if text_btn(ui, "Copiar contraseña", theme::ACCENT) {
                        copy_pw = true;
                    }
                    if text_btn(ui, "Generar", theme::ACCENT) {
                        gen = true;
                    }
                    if text_btn(ui, "Comprobar si está filtrada", theme::ACCENT) {
                        check = true;
                    }
                });
                ui.end_row();
                ui.label(RichText::new("URL").size(13.0).color(theme::MUTED));
                ui.add(egui::TextEdit::singleline(&mut ed.url).desired_width(fw - 120.0));
                ui.end_row();
                ui.label(RichText::new("Notas").size(13.0).color(theme::MUTED));
                ui.add(egui::TextEdit::multiline(&mut ed.notes).desired_width(fw - 120.0).desired_rows(3));
                ui.end_row();
            });
            let hb = self.vault_hibp_busy.load(AO::SeqCst);
            if hb {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0));
                    ui.label(RichText::new("Consultando filtraciones…").size(12.5).color(theme::MUTED));
                });
            } else if let Some((id, r)) = self.vault_hibp.lock().ok().and_then(|g| g.clone()) {
                if ed.id.as_deref().unwrap_or("nueva") == id || (ed.id.is_none() && id == "nueva") {
                    match r {
                        Ok(0) => { ui.label(RichText::new("No aparece en filtraciones conocidas.").size(13.0).color(theme::GREEN)); }
                        Ok(n) => { ui.label(RichText::new(format!("Apareció {} veces en filtraciones. Cámbiala.", format_number(n))).size(13.0).color(theme::RED)); }
                        Err(e) => { ui.label(RichText::new(e).size(12.5).color(theme::AMBER)); }
                    }
                }
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if action_btn(ui, ico::FLOPPY_DISK, "Guardar", true, !ed.title.trim().is_empty(), Some(130.0)) {
                    save = true;
                }
                if action_btn(ui, "", "Cancelar", false, true, Some(120.0)) {
                    cancel = true;
                }
                if ed.id.is_some() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.vault_confirm_delete {
                            if text_btn(ui, "Sí, eliminar", theme::RED) {
                                delete = true;
                            }
                            if text_btn(ui, "No", theme::MUTED) {
                                self.vault_confirm_delete = false;
                            }
                        } else if text_btn(ui, "Eliminar", theme::RED) {
                            self.vault_confirm_delete = true;
                        }
                    });
                }
            });
        });
        if gen {
            if let Ok(p) = crate::pwgen::password(&self.gen_pw) {
                ed.password = p;
                ed.show = true;
            }
        }
        if copy_pw && !ed.password.is_empty() {
            ui.ctx().copy_text(ed.password.clone());
            self.vault_clip = Some((ed.password.clone(), Instant::now()));
        }
        if copy_user && !ed.user.is_empty() {
            ui.ctx().copy_text(ed.user.clone());
        }
        if check && !ed.password.is_empty() && !self.vault_hibp_busy.load(AO::SeqCst) {
            let pw = ed.password.clone();
            let id = ed.id.clone().unwrap_or_else(|| "nueva".into());
            self.vault_hibp_busy.store(true, AO::SeqCst);
            let (b, slot, ctx) = (self.vault_hibp_busy.clone(), self.vault_hibp.clone(), ui.ctx().clone());
            std::thread::spawn(move || {
                let r = crate::pwned::password_count(&pw);
                drop(pw);
                if let Ok(mut g) = slot.lock() {
                    *g = Some((id, r));
                }
                b.store(false, AO::SeqCst);
                ctx.request_repaint();
            });
        }
        if save {
            let r = self.vault.as_mut().map(|v| v.upsert(ed.id.as_deref(), ed.title.trim(), &ed.user, &ed.password, &ed.url, &ed.notes));
            match r {
                Some(Ok(id)) => {
                    ed.id = Some(id.clone());
                    self.vault_sel = Some(id);
                    self.vault_msg = Some(("Entrada guardada.".into(), true));
                }
                Some(Err(e)) => self.vault_msg = Some((e, false)),
                None => {}
            }
        }
        if delete {
            if let Some(id) = ed.id.clone() {
                let r = self.vault.as_mut().map(|v| v.delete(&id));
                self.vault_confirm_delete = false;
                match r {
                    Some(Ok(())) => {
                        self.vault_msg = Some(("Entrada eliminada.".into(), true));
                        self.vault_edit = None;
                        self.vault_sel = None;
                        return;
                    }
                    Some(Err(e)) => self.vault_msg = Some((e, false)),
                    None => {}
                }
            }
        }
        if cancel {
            use zeroize::Zeroize;
            ed.password.zeroize();
            self.vault_edit = None;
            return;
        }
        self.vault_edit = Some(ed);
    }

    fn ui_game(&mut self, ui: &mut Ui) {
        self.ui_page_title(
            ui,
            "Modo juego",
            "Menos avisos y menos recursos mientras juegas o presentas. La protección en tiempo real sigue activa.",
        );
        let active = crate::game::is_active();
        let mut want = active;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.add_space(2.0);
                big_switch(ui, &mut want);
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    ui.add_space(2.0);
                    let t = if active { "Modo juego activo" } else { "Modo juego apagado" };
                    ui.label(RichText::new(t).size(19.0).color(theme::TEXT).strong());
                    let sub = if let Some(app) = crate::game::auto_app() {
                        format!("Activado automáticamente por {app}")
                    } else if active {
                        "Activado a mano".to_string()
                    } else if crate::settings::load().game_mode_auto {
                        "Se activa solo cuando un programa usa la pantalla completa".to_string()
                    } else {
                        "Enciéndelo a mano cuando lo necesites".to_string()
                    };
                    ui.label(RichText::new(sub).size(13.0).color(theme::MUTED));
                });
            });
        });
        if want != active {
            crate::game::set_manual(want);
            let _ = crate::game::poll();
            if !crate::game::is_active() {
                self.flush_game_toasts();
            }
            self.sync_tray();
            ui.ctx().request_repaint();
        }
        ui.add_space(18.0);

        let mut st = crate::settings::load();
        let mut dirty = false;
        ui.label(RichText::new("Qué hace").size(16.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let rows: [(&str, &str, u8); 6] = [
                ("Detectar pantalla completa", "Enciende el modo juego solo cuando un juego o una presentación ocupa toda la pantalla.", 0),
                ("Silenciar avisos", "Los avisos esperan y se resumen al terminar.", 1),
                ("Posponer análisis", "Los análisis programados y los de USB esperan a que termines.", 2),
                ("Bajar la prioridad de Valkorguard", "Deja más procesador al juego.", 3),
                ("Plan de energía de alto rendimiento", "Se cambia mientras juegas y se devuelve exactamente el que tenías.", 4),
                ("Liberar memoria", "Detiene el motor de análisis mientras juegas; se enciende solo cuando hace falta.", 5),
            ];
            for (i, (name, desc, id)) in rows.iter().enumerate() {
                if i > 0 {
                    let r = ui.available_rect_before_wrap();
                    ui.add_space(8.0);
                    ui.painter().hline(r.x_range(), r.top() + 4.0, Stroke::new(1.0, theme::CARD_BORDER.gamma_multiply(0.7)));
                    ui.add_space(8.0);
                }
                let mut v = match id {
                    0 => st.game_mode_auto,
                    1 => st.game_silence,
                    2 => st.game_postpone,
                    3 => st.game_lower_prio,
                    4 => st.game_power,
                    _ => st.game_free_ram,
                };
                let before = v;
                let row_w = ui.available_width();
                let (row, _) = ui.allocate_exact_size(Vec2::new(row_w, 42.0), Sense::hover());
                let mut rui = ui.new_child(egui::UiBuilder::new().max_rect(row));
                ui.painter().text(pos2(row.left(), row.top() + 11.0), egui::Align2::LEFT_CENTER, *name, FontId::proportional(14.0), theme::TEXT);
                ui.painter().text(pos2(row.left(), row.top() + 31.0), egui::Align2::LEFT_CENTER, *desc, FontId::proportional(12.5), theme::MUTED);
                let sw = Rect::from_min_size(pos2(row.right() - 38.0, row.center().y - 10.0), Vec2::new(38.0, 20.0));
                rui.put(sw, |ui: &mut Ui| toggle_switch(ui, &mut v));
                if v != before {
                    match id {
                        0 => st.game_mode_auto = v,
                        1 => st.game_silence = v,
                        2 => st.game_postpone = v,
                        3 => st.game_lower_prio = v,
                        4 => st.game_power = v,
                        _ => st.game_free_ram = v,
                    }
                    dirty = true;
                }
            }
        });
        if dirty {
            let _ = crate::settings::save(&st);
            crate::game::set_auto(st.game_mode_auto);
            crate::game::set_options(st.game_silence, st.game_postpone, st.game_lower_prio, st.game_power, st.game_free_ram);
        }
        ui.add_space(18.0);

        ui.label(RichText::new("Memoria").size(16.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        if self.mem_cache.0.elapsed() > Duration::from_secs(2) {
            self.mem_cache = (Instant::now(), crate::game::mem_report());
        }
        let (app_mb, engine_mb) = self.mem_cache.1;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(ico::MEMORY).size(18.0).color(theme::ACCENT_HOVER));
                ui.add_space(6.0);
                let eng = match engine_mb {
                    Some(m) => format!("{m} MB"),
                    None => "detenido".to_string(),
                };
                ui.label(RichText::new(format!("Valkorguard {app_mb} MB  ·  Motor de análisis {eng}")).size(14.0).color(theme::TEXT));
            });
        });
        ui.ctx().request_repaint_after(Duration::from_secs(2));
    }

    /// Cabecera de una página con pestañas (Protección, Amenazas).
    fn ui_group_tabs(&mut self, ui: &mut Ui, title: &str, items: &[(Tab, &str, Option<usize>)]) {
        ui.label(RichText::new(title).size(26.0).color(theme::TEXT).strong());
        ui.add_space(10.0);
        let mut go = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 4.0);
            for (tab, label, badge) in items {
                let text = match badge {
                    Some(n) => format!("{label} · {n}"),
                    None => label.to_string(),
                };
                if filter_tab(ui, &text, self.tab == *tab) {
                    go = Some(*tab);
                }
            }
        });
        let r = ui.available_rect_before_wrap();
        ui.painter().hline(r.x_range(), r.top() + 1.0, Stroke::new(1.0, theme::CARD_BORDER));
        ui.add_space(18.0);
        if let Some(t) = go {
            self.tab = t;
        }
    }

    fn ui_page_title(&self, ui: &mut Ui, title: &str, subtitle: &str) {
        if self.grouped {
            if !subtitle.is_empty() {
                ui.label(RichText::new(subtitle).size(13.0).color(theme::MUTED));
            }
            ui.add_space(14.0);
            return;
        }
        ui.label(
            RichText::new(title)
                .size(26.0)
                .color(theme::TEXT)
                .strong(),
        );
        if !subtitle.is_empty() {
            ui.label(RichText::new(subtitle).size(13.0).color(theme::MUTED));
        }
        ui.add_space(16.0);
    }

    fn ui_home(&mut self, ui: &mut Ui) {
        self.ui_dashboard_hero(ui);
        ui.add_space(16.0);
        self.ui_layer_chips(ui);
        ui.add_space(14.0);
        self.ui_stat_cards(ui);
        if let Some(err) = &self.last_error {
            ui.add_space(8.0);
            ui.label(RichText::new(err).size(13.0).color(theme::RED));
        }
        ui.add_space(24.0);
        self.ui_activity(ui);
    }

    fn ui_dashboard_hero(&mut self, ui: &mut Ui) {
        let health = self.info.health();
        let mut status_col = match health {
            Health::Protected => theme::GREEN,
            Health::Ready => theme::ACCENT,
            Health::Stale => theme::AMBER,
            Health::Threats | Health::Missing => theme::RED,
        };
        let off = !self.protection_on;
        if off { status_col = theme::RED; }
        let ransom = !off && self.ransom_alert.is_some();
        let beh = !off && !ransom && self.open_count() == 0 && self.beh_pending() > 0;
        let threats_open = !off && (self.open_count() > 0 || ransom || beh);
        if threats_open { status_col = theme::RED; }
        let mut title = if off {
            "Protección desactivada"
        } else if ransom {
            "Posible ransomware"
        } else if beh {
            "Actividad sospechosa"
        } else if threats_open {
            "Amenaza detectada"
        } else {
            self.info.headline()
        };
        let mut review = false;
        let mut review_ransom = false;
        let mut review_beh = false;
        let mut activate = false;
        let missing = self.missing_layers();
        let partial = !off && !threats_open && !self.busy() && !missing.is_empty();
        if partial { status_col = theme::AMBER; title = "Protección parcial"; }
        let cancelled_recent = !off && !threats_open && self.recently_cancelled();
        let rescan = false;
        if cancelled_recent {
            ui.ctx().request_repaint_after(Duration::from_secs(5));
        }
        if self.rt_scare_until.map(|t| t.elapsed() < Duration::from_secs(45)).unwrap_or(false) {
            ui.ctx().request_repaint_after(Duration::from_secs(5));
        }
        let busy = self.busy();
        let mut toggle = false;
        let mut quick = false;
        let mut deep = false;
        let mut cancel = false;
        let mut report = false;
        if busy && !off && !threats_open {
            title = "Analizando…";
        }
        // Angosto: el gato va encima del texto; ancho: al lado.
        let narrow_hero = ui.available_width() < 620.0;
        let hero_body = |ui: &mut Ui| {
                    let logo_px = if narrow_hero { 96.0 } else { 120.0 };
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(logo_px), Sense::hover());
                    let c = rect.center();
                    if busy {
                        let snap = self.scan_snapshot();
                        let frac = snap.as_ref().and_then(|s| s.fraction());
                        ui.painter().circle_stroke(c, logo_px * 0.433, Stroke::new(2.0, theme::CARD_BORDER));
                        match frac {
                            Some(f) => {
                                let start = -std::f32::consts::FRAC_PI_2;
                                paint_arc(ui.painter(), c, logo_px * 0.433, start, start + std::f32::consts::TAU * f.clamp(0.02, 1.0), Stroke::new(2.5, theme::ACCENT));
                            }
                            None => {
                                let t = self.started_at.map(|s| s.elapsed().as_secs_f32()).unwrap_or(0.0);
                                let start = -std::f32::consts::FRAC_PI_2 + t * 1.5;
                                paint_arc(ui.painter(), c, logo_px * 0.433, start, start + std::f32::consts::TAU * 0.28, Stroke::new(2.5, theme::ACCENT));
                            }
                        }
                    }
                    if let Some(tex) = &self.current_logo() {
                        ui.painter().image(
                            tex.id(),
                            Rect::from_center_size(c, Vec2::splat(logo_px * 0.7)),
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    }
                    ui.add_space(if narrow_hero { 6.0 } else { 16.0 });
                    ui.vertical(|ui| {
                        ui.add_space(if narrow_hero { 0.0 } else { 8.0 });
                        // El título nunca se parte a mitad de palabra: se achica un poco si no cabe.
                        let mut tsize = 30.0;
                        while tsize > 20.0 && ui.painter().layout_no_wrap(title.to_string(), FontId::proportional(tsize), theme::TEXT).size().x > ui.available_width() {
                            tsize -= 1.0;
                        }
                        ui.label(RichText::new(title).size(tsize).color(theme::TEXT).strong());
                        ui.add_space(4.0);
                        let sub = if off {
                            let st = crate::settings::load();
                            match st.protection_off_until {
                                -1 => "Los archivos nuevos no se están revisando.".to_string(),
                                -2 => "Se volverá a activar al reiniciar Valkorguard.".to_string(),
                                t => format!(
                                    "Se volverá a activar a las {}.",
                                    chrono::TimeZone::timestamp_opt(&Local, t, 0)
                                        .single()
                                        .map(|d| d.format("%H:%M").to_string())
                                        .unwrap_or_default()
                                ),
                            }
                        } else if ransom {
                            "Muchos archivos cambiaron de golpe o apareció una nota de rescate. Revisa qué pasó.".to_string()
                        } else if beh {
                            let n = self.beh_pending();
                            if n == 1 { "Hay 1 alerta del monitor de comportamiento por revisar.".to_string() } else { format!("Hay {n} alertas del monitor de comportamiento por revisar.") }
                        } else if partial {
                            let names: Vec<&str> = missing.iter().map(|m| m.1).collect();
                            format!("Falta activar: {}.", names.join(", "))
                        } else if threats_open && !busy {
                            let n = self.open_count();
                            if n == 1 {
                                "Hay 1 amenaza sin resolver. Revísala para ponerla en cuarentena o eliminarla.".to_string()
                            } else {
                                format!("Hay {n} amenazas sin resolver. Revísalas para ponerlas en cuarentena o eliminarlas.")
                            }
                        } else if busy {
                            let snap = self.scan_snapshot();
                            let preparing = snap.as_ref().map(|s| s.seen == 0 && s.skipped == 0 && s.current.is_empty() && s.total == 0).unwrap_or(self.files_seen == 0 && self.current_file.is_empty());
                            if preparing {
                                "Preparando…".to_string()
                            } else if snap.as_ref().map(|s| s.seen == 0 && s.total > 0).unwrap_or(false) {
                                let s = snap.as_ref().unwrap();
                                let mut t = format!("Preparando… {} archivos", format_number(s.total));
                                if s.skipped > 0 {
                                    t.push_str(&format!(" · {} omitidos", format_number(s.skipped)));
                                }
                                t
                            } else {
                                let n = snap.as_ref().map(|s| s.seen).unwrap_or(self.files_seen);
                                let cur = snap.as_ref().map(|s| s.current.clone()).filter(|c| !c.is_empty()).unwrap_or_else(|| self.current_file.clone());
                                let cur = if cur.is_empty() { String::new() } else { format!(" · {}", truncate(&cur, 42)) };
                                format!("{} archivos{cur}", format_number(n))
                            }
                        } else {
                            protection_footer(&self.info)
                        };
                        ui.add(egui::Label::new(RichText::new(sub).size(13.5).color(theme::MUTED)).wrap());
                        if cancelled_recent {
                            ui.add_space(2.0);
                            ui.label(RichText::new("Análisis cancelado · tu PC no se revisó por completo.").size(12.5).color(theme::AMBER));
                        }
                        ui.add_space(16.0);
                        let avail_btn = ui.available_width();
                        let bw = ((avail_btn - 8.0) / 2.0).clamp(150.0, 200.0);
                        let two_buttons = !(off || (ransom && !busy) || (beh && !busy) || partial || (threats_open && !busy) || busy);
                        let stack_btn = two_buttons && avail_btn < bw * 2.0 + 8.0;
                        let bw = if stack_btn { avail_btn.min(240.0) } else { bw };
                        let btn_body = |ui: &mut Ui| {
                            ui.spacing_mut().item_spacing = Vec2::splat(8.0);
                            if off {
                                if action_btn(ui, ico::POWER, "Activar protección", true, true, Some(bw)) { toggle = true; }
                            } else if ransom && !busy {
                                if action_btn(ui, ico::WARNING, "Revisar actividad", true, true, Some(bw)) { review_ransom = true; }
                            } else if beh && !busy {
                                if action_btn(ui, ico::WARNING, "Revisar alertas", true, true, Some(bw)) { review_beh = true; }
                            } else if partial {
                                if action_btn(ui, ico::SHIELD_CHECK, "Activar todo", true, true, Some(bw)) { activate = true; }
                            } else if threats_open && !busy {
                                if action_btn(ui, ico::WARNING, "Revisar amenazas", true, true, Some(bw)) { review = true; }
                            } else if busy {
                                if action_btn(ui, ico::X, "Cancelar análisis", true, true, Some(bw)) { cancel = true; }
                            } else {
                                if action_btn(ui, ico::LIGHTNING, "Análisis rápido", true, true, Some(bw)) { quick = true; }
                                if action_btn(ui, ico::MAGNIFYING_GLASS, "Análisis profundo", false, true, Some(bw)) { deep = true; }
                            }
                        };
                        if stack_btn {
                            ui.vertical(btn_body);
                        } else {
                            ui.horizontal(btn_body);
                        }
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 16.0;
                            if link_btn(ui, "Ver último informe") { report = true; }
                        });
                    });
        };
        if narrow_hero {
            ui.vertical(hero_body);
        } else {
            ui.horizontal_top(hero_body);
        }
        if review { self.tab = Tab::Threats; }
        if review_ransom { self.tab = Tab::Ransomware; }
        if review_beh { self.tab = Tab::Behavior; }
        if activate {
            let ctx = ui.ctx().clone();
            self.activate_all(&ctx);
        }
        if rescan {
            if self.last_deep { self.start_deep_scan(); } else { self.start_quick_scan(); }
        }
        if toggle {
            if off {
                let ctx = ui.ctx().clone();
                self.set_protection(true, 0, &ctx);
            } else {
                self.confirm_off = true;
            }
        }
        if cancel { self.cancel_job(); }
        if quick { self.start_quick_scan(); }
        if deep { self.start_deep_scan(); }
        if report { self.open_report(); }
    }

    fn ui_layer_chips(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        let cfa = self.cfa.lock().ok().and_then(|g| g.clone());
        let cfa_on = cfa.as_ref().map(|s| s.mode == Some(1)).unwrap_or(false);
        let cfa_busy = self.cfa_busy.load(AO::SeqCst);
        let st = crate::settings::load();
        let prot = self.protection_on;
        let layers: [(u8, &str, &str, bool); 4] = [
            (0, ico::SHIELD_CHECK, "Tiempo real", prot && self.realtime.is_some()),
            (1, ico::SHIELD_WARNING, "Anti-ransomware", cfa_on && st.ransom_watch),
            (2, ico::EYE, "Comportamiento", prot && st.behavior_watch && self.behavior.is_some()),
            (3, ico::USB, "USB", prot && st.usb_scan),
        ];
        let gap = 12.0;
        let card_h = 92.0;
        let total_w = ui.available_width();
        // Cuadrícula de 4, 2 o 1 columnas según el ancho disponible.
        let cols: usize = if total_w >= 600.0 { 4 } else if total_w >= 380.0 { 2 } else { 1 };
        let rows = (4 + cols - 1) / cols;
        let w = ((total_w - gap * (cols as f32 - 1.0)) / cols as f32).floor();
        let grid_h = card_h * rows as f32 + gap * (rows as f32 - 1.0);
        let mut flips: Vec<(u8, bool)> = Vec::new();
        let (row, _) = ui.allocate_exact_size(Vec2::new(total_w, grid_h), Sense::hover());
        ui.add_space(0.0);
        let mut cui = ui.new_child(egui::UiBuilder::new().max_rect(row));
        let ui_outer = ui;
        let ui = &mut cui;
        for (i, (id, icon, name, on)) in layers.into_iter().enumerate() {
            let (gc, gr) = (i % cols, i / cols);
            let rect = Rect::from_min_size(
                pos2(row.left() + gc as f32 * (w + gap), row.top() + gr as f32 * (card_h + gap)),
                Vec2::new(w, card_h),
            );
            let pending = id == 1 && cfa_busy;
            ui.painter().rect(rect, CornerRadius::same(8), theme::CARD, Stroke::new(1.0, theme::CARD_BORDER), egui::StrokeKind::Inside);
            ui.painter().text(
                pos2(rect.left() + 16.0, rect.top() + 22.0),
                egui::Align2::LEFT_CENTER,
                icon,
                FontId::proportional(19.0),
                if on { theme::ACCENT_HOVER } else { theme::DIM },
            );
            let sw = Rect::from_min_size(pos2(rect.right() - 16.0 - 38.0, rect.top() + 12.0), Vec2::new(38.0, 20.0));
            if pending {
                ui.painter().text(sw.center(), egui::Align2::CENTER_CENTER, "…", FontId::proportional(14.0), theme::MUTED);
            } else {
                let mut v = on;
                let resp = ui.put(sw, |ui: &mut Ui| toggle_switch(ui, &mut v));
                if resp.changed() {
                    flips.push((id, v));
                }
            }
            ui.painter().text(
                pos2(rect.left() + 16.0, rect.top() + 56.0),
                egui::Align2::LEFT_CENTER,
                name,
                FontId::proportional(13.5),
                theme::TEXT,
            );
            let (txt, col) = if pending {
                ("Esperando permiso", theme::MUTED)
            } else if on {
                ("Activo", theme::GREEN)
            } else {
                ("Apagado", theme::AMBER)
            };
            ui.painter().text(pos2(rect.left() + 16.0, rect.top() + 75.0), egui::Align2::LEFT_CENTER, txt, FontId::proportional(12.0), col);
        }
        let ui = ui_outer;
        if cfa_busy {
            ui.ctx().request_repaint_after(Duration::from_millis(400));
        }
        if !flips.is_empty() {
            let ctx = ui.ctx().clone();
            for (id, on) in flips {
                match id {
                    0 => {
                        let _ = crate::settings::patch(|s| s.realtime_on = on);
                        if on {
                            self.restart_realtime(&ctx);
                        } else {
                            self.realtime = None;
                        }
                    }
                    1 => {
                        let _ = crate::settings::patch(|s| s.ransom_watch = on);
                        self.ransom_check = Instant::now() - Duration::from_secs(10);
                        if on && !cfa_on {
                            self.cfa_apply(crate::ransomware::Change::SetMode(true), "Acceso controlado activado.".into());
                        } else if !on && cfa_on {
                            self.cfa_apply(crate::ransomware::Change::SetMode(false), "Acceso controlado desactivado.".into());
                        }
                    }
                    2 => {
                        let _ = crate::settings::patch(|s| s.behavior_watch = on);
                    }
                    _ => {
                        let _ = crate::settings::patch(|s| s.usb_scan = on);
                    }
                }
            }
            self.sync_tray();
        }
        let recent = self.cfa_refreshed.map(|t| t.elapsed() < Duration::from_secs(40)).unwrap_or(false);
        if recent && !cfa_busy {
            if let Some(Err(_)) = self.cfa_msg.lock().ok().and_then(|g| g.clone()) {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("No se cambió el anti-ransomware: Windows pidió un permiso que no se concedió.")
                        .size(12.5)
                        .color(theme::AMBER),
                );
            }
        }
        if crate::game::is_active() {
            ui.add_space(6.0);
            let mut off = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new("Modo juego · avisos en pausa").size(12.5).color(theme::MUTED));
                let r = ui.add(
                    egui::Label::new(RichText::new("Desactivar").size(12.5).color(theme::DIM))
                        .selectable(false)
                        .sense(Sense::click()),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.clicked() { off = true; }
            });
            if off {
                crate::game::set_manual(false);
                let _ = crate::game::poll();
                self.last_game_active = crate::game::is_active();
                self.flush_game_toasts();
                self.sync_tray();
            }
        }
    }

    fn ui_stat_cards(&self, ui: &mut Ui) {
        let scanned = if self.busy() {
            self.files_seen
        } else {
            self.info.last_scan.as_ref().map(|s| s.scanned_files).unwrap_or(0)
        };
        let threats = self.open_count() as u64;
        let quar = self.quar.len() as u64;
        let (last, last_cap) = match self.info.last_scan.as_ref() {
            Some(s) => {
                let when = s.ended_local().map(ago).unwrap_or_else(|| "—".into());
                let kind = match s.targets.as_slice() {
                    [one] => {
                        let t = one.trim().trim_end_matches('\\').to_lowercase();
                        if t.len() == 2 && t.ends_with(':') {
                            if t == "c:" { "Profundo" } else { "USB" }
                        } else {
                            "Carpeta"
                        }
                    }
                    _ => "Rápido",
                };
                let res = if s.cancelled {
                    "cancelado".to_string()
                } else if s.infected > 0 {
                    format!("{} amenaza{}", s.infected, if s.infected == 1 { "" } else { "s" })
                } else {
                    "sin amenazas".to_string()
                };
                (when, format!("{kind} · {res}"))
            }
            None => ("—".to_string(), "sin análisis todavía".to_string()),
        };
        let items: [(&str, String, &str, Color32); 4] = [
            ("Archivos", format_number(scanned), "en el último análisis", theme::TEXT),
            ("Amenazas", format_number(threats), if threats == 1 { "sin resolver" } else { "sin resolver" }, if threats > 0 { theme::RED } else { theme::TEXT }),
            ("Cuarentena", format_number(quar), "archivos aislados", theme::TEXT),
            ("Último análisis", last, "", theme::TEXT),
        ];
        let captions = ["en el último análisis", "sin resolver", "archivos aislados"];
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let n = items.len() as f32;
            let pad = 16.0;
            let sepw = 1.0 + pad * 2.0;
            let avail_stats = ui.available_width();
            let per_row: usize = if avail_stats >= 620.0 { 4 } else { 2 };
            let n = per_row as f32;
            let w = ((avail_stats - sepw * (n - 1.0)) / n).floor().max(72.0);
            let chunks: Vec<usize> = (0..items.len()).step_by(per_row).collect();
            for (ci, start) in chunks.iter().enumerate() {
              if ci > 0 {
                ui.add_space(12.0);
                let r = ui.available_rect_before_wrap();
                ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, theme::CARD_BORDER));
                ui.add_space(12.0);
              }
              ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = Vec2::ZERO;
                for (j, (label, value, _cap, col)) in items[*start..(*start + per_row).min(items.len())].iter().enumerate() {
                    let i = *start + j;
                    if j > 0 {
                        ui.add_space(pad);
                        let (rect, _) = ui.allocate_exact_size(Vec2::new(1.0, 58.0), Sense::hover());
                        ui.painter().vline(rect.center().x, rect.y_range(), Stroke::new(1.0, theme::CARD_BORDER));
                        ui.add_space(pad);
                    }
                    ui.vertical(|ui| {
                        ui.set_width(w);
                        ui.add(egui::Label::new(RichText::new(*label).size(12.0).color(theme::MUTED)).truncate());
                        ui.add_space(3.0);
                        ui.add(egui::Label::new(RichText::new(value).size(23.0).color(*col).strong()).truncate());
                        ui.add_space(1.0);
                        let cap = if i < 3 { captions[i].to_string() } else { last_cap.clone() };
                        ui.add(egui::Label::new(RichText::new(cap).size(11.5).color(theme::DIM)).truncate());
                    });
                }
              });
            }
        });
    }

    fn ui_scan(&mut self, ui: &mut Ui) {
        if self.target_scan.is_some() {
            self.ui_target_scan(ui);
            return;
        }
        self.ui_page_title(
            ui,
            "Escanear",
            "El análisis solo informa. Si encuentra algo, tú decides si aislarlo o eliminarlo.",
        );
        if self.busy() && self.job.as_ref().map(|j| j.kind == JobKind::Scan).unwrap_or(false) {
            self.ui_scan_running(ui);
        } else {
            self.ui_scan_options(ui);
        }
        ui.add_space(32.0);
        self.ui_activity(ui);
    }

    fn ui_target_scan(&mut self, ui: &mut Ui) {
        let Some(state) = self.target_scan.clone() else { return };
        match state {
            TargetScan::Running { path, is_dir: _ } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                ui.label(RichText::new(format!("Analizando {name}…")).size(22.0).color(theme::TEXT).strong());
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(path.display().to_string()).size(12.5).color(theme::MUTED)).wrap());
                ui.add_space(18.0);
                ui.ctx().request_repaint_after(Duration::from_millis(200));
                let t = ui.input(|i| i.time) as f32;
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), Sense::hover());
                ui.painter().rect_filled(rect, 2.0, theme::CARD_BORDER);
                let frac = self.scan_snapshot().and_then(|s| s.fraction());
                match frac {
                    Some(f) => {
                        let mut r = rect;
                        r.set_width((rect.width() * f).max(4.0));
                        ui.painter().rect_filled(r, 2.0, theme::ACCENT);
                    }
                    None => {
                        let w = rect.width() * 0.28;
                        let x = rect.left() + (rect.width() + w) * (t * 0.45).fract() - w;
                        let r = Rect::from_min_max(
                            Pos2::new(x.max(rect.left()), rect.top()),
                            Pos2::new((x + w).min(rect.right()), rect.bottom()),
                        );
                        ui.painter().rect_filled(r, 2.0, theme::ACCENT);
                    }
                }
                ui.add_space(10.0);
                let elapsed = self.started_at.map(|s| s.elapsed()).unwrap_or_default();
                ui.label(RichText::new(format_elapsed(elapsed)).size(13.0).color(theme::MUTED));
                ui.add_space(20.0);
                if link_btn(ui, "Cancelar") {
                    self.cancel_job();
                }
            }
            TargetScan::Done(r) => {
                let name = r
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| r.path.display().to_string());
                let clean = !r.cancelled && r.threats.is_empty();
                let (title, desc, color, cat) = if r.cancelled {
                    (
                        "Análisis cancelado".to_string(),
                        "El archivo no quedó revisado por completo.".to_string(),
                        theme::AMBER,
                        "sad",
                    )
                } else if r.threats.is_empty() {
                    (
                        "Sin amenazas".to_string(),
                        if r.is_dir {
                            format!(
                                "{} archivo{} revisado{}, ninguno con amenazas.",
                                format_number(r.files),
                                if r.files == 1 { "" } else { "s" },
                                if r.files == 1 { "" } else { "s" },
                            )
                        } else {
                            "Este archivo está limpio.".to_string()
                        },
                        theme::GREEN,
                        "happy",
                    )
                } else if r.is_dir {
                    let n = r.threats.len();
                    (
                        format!("{n} amenaza{}", if n == 1 { "" } else { "s" }),
                        format!(
                            "De {} archivo{}.",
                            format_number(r.files),
                            if r.files == 1 { "" } else { "s" },
                        ),
                        theme::RED,
                        "scared",
                    )
                } else {
                    let (n, _, q) = &r.threats[0];
                    let status = if *q { "En cuarentena" } else { "Pendiente de revisar" };
                    (n.clone(), status.to_string(), theme::RED, "scared")
                };
                theme::card().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let tex = match cat {
                            "sad" => self.sad.as_ref().or(self.logo.as_ref()),
                            "scared" => self.scared.as_ref().or(self.logo.as_ref()),
                            _ => self.logo.as_ref(),
                        };
                        if let Some(tex) = tex {
                            paint_logo(ui, tex, 72.0);
                        }
                        ui.add_space(12.0);
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&title).size(22.0).color(color).strong());
                            ui.add(egui::Label::new(RichText::new(&desc).size(13.5).color(theme::MUTED)).wrap());
                            if !r.is_dir && !r.threats.is_empty() && r.threats[0].2 {
                                ui.add_space(2.0);
                                ui.label(RichText::new("En cuarentena").size(13.0).color(theme::ACCENT).strong());
                            }
                        });
                    });
                });
                ui.add_space(14.0);
                theme::card().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(&name).size(16.0).color(theme::TEXT).strong());
                    ui.add_space(8.0);
                    fact_row(ui, "Ruta", &r.path.display().to_string());
                    if !r.is_dir {
                        if let Some(sz) = r.size {
                            fact_row(ui, "Tamaño", &human_size(sz));
                        }
                        fact_row(ui, "Tipo", &r.kind);
                        if let Some(h) = &r.sha256 {
                            fact_row(ui, "SHA-256", h);
                        } else if r.sha_pending {
                            fact_row(ui, "SHA-256", "Calculando…");
                        }
                    } else {
                        fact_row(ui, "Tipo", "Carpeta");
                        fact_row(ui, "Archivos", &format_number(r.files));
                        fact_row(ui, "Amenazas", &r.threats.len().to_string());
                    }
                    fact_row(ui, "Duración", &format_elapsed(r.duration));
                    fact_row(ui, "Hora", &format_when(r.when));
                });
                if r.is_dir && !r.threats.is_empty() {
                    ui.add_space(14.0);
                    theme::card().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new("Amenazas encontradas").size(13.0).color(theme::DIM));
                        ui.add_space(8.0);
                        for (i, (n, path, q)) in r.threats.iter().take(8).enumerate() {
                            if i > 0 {
                                ui.add_space(6.0);
                            }
                            ui.label(RichText::new(n).size(13.5).color(theme::RED).strong());
                            ui.add(egui::Label::new(RichText::new(path).size(12.0).color(theme::MUTED)).wrap());
                            ui.label(
                                RichText::new(if *q { "En cuarentena" } else { "Pendiente" })
                                    .size(12.0)
                                    .color(if *q { theme::ACCENT } else { theme::AMBER }),
                            );
                        }
                        if r.threats.len() > 8 {
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!("Y {} más. Ábrelas en Amenazas.", r.threats.len() - 8))
                                    .size(12.5)
                                    .color(theme::MUTED),
                            );
                        }
                    });
                }
                ui.add_space(18.0);
                let mut listo = false;
                let mut reveal = false;
                let mut other = false;
                let mut other_dir = false;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 16.0;
                    if plain_btn(ui, "Listo", true, true) {
                        listo = true;
                    }
                    if link_btn(ui, "Ver en carpeta") {
                        reveal = true;
                    }
                    if link_btn(ui, "Escanear otro") {
                        other = true;
                    }
                    if link_btn(ui, "Elegir carpeta") {
                        other_dir = true;
                    }
                });
                if listo {
                    self.close_focused_scan(ui.ctx(), true);
                }
                if reveal {
                    reveal_in_explorer(&r.path);
                }
                if other {
                    if let Some(f) = rfd::FileDialog::new()
                        .set_title("Elegir archivo para escanear")
                        .pick_file()
                    {
                        let ctx = ui.ctx().clone();
                        self.start_focused_scan(f, self.compact_scan, &ctx);
                    }
                }
                if other_dir {
                    if let Some(f) = rfd::FileDialog::new()
                        .set_title("Elegir carpeta para escanear")
                        .pick_folder()
                    {
                        let ctx = ui.ctx().clone();
                        self.start_focused_scan(f, self.compact_scan, &ctx);
                    }
                }
            }
        }
    }

    fn ui_scan_options(&mut self, ui: &mut Ui) {
        ui.label(RichText::new("TIPO DE ANÁLISIS").size(11.0).color(theme::DIM));
        ui.add_space(8.0);
        let folder_desc = match &self.scan_folder {
            Some(f) => f.display().to_string(),
            None => "Elige una carpeta o un disco externo.".to_string(),
        };
        let options = [
            (ScanChoice::Quick, "Rápido", "Descargas, Escritorio, archivos temporales y programas que arrancan con Windows. Tarda unos minutos.".to_string()),
            (ScanChoice::Deep, "Profundo", "Todos los discos, incluidos los archivos comprimidos. Puede tardar horas; puedes seguir usando el PC.".to_string()),
            (ScanChoice::Folder, "Carpeta", folder_desc),
        ];
        divider(ui);
        for (choice, title, desc) in options {
            if scan_option_row(ui, self.scan_choice == choice, title, &desc) {
                self.scan_choice = choice;
                if choice == ScanChoice::Folder && self.scan_folder.is_none() {
                    self.pick_scan_folder();
                }
            }
            divider(ui);
        }
        ui.add_space(24.0);
        let protection = self.protection_on;
        let mut start = false;
        let mut change_folder = false;
        let mut report = false;
        let can_start = protection && (self.scan_choice != ScanChoice::Folder || self.scan_folder.is_some());
        let folder_mode = self.scan_choice == ScanChoice::Folder;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            if plain_btn(ui, "Iniciar análisis", true, can_start) {
                start = true;
            }
            if folder_mode && link_btn(ui, "Cambiar carpeta") {
                change_folder = true;
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if link_btn(ui, "Ver último informe") {
                    report = true;
                }
            });
        });
        if start {
            match self.scan_choice {
                ScanChoice::Quick => self.start_quick_scan(),
                ScanChoice::Deep => self.start_deep_scan(),
                ScanChoice::Folder => {
                    if let Some(f) = self.scan_folder.clone() {
                        self.start_scan_targets(vec![f], "Análisis de carpeta", clam::ScanProfile::Standard);
                    }
                }
            }
        }
        if change_folder {
            self.pick_scan_folder();
        }
        if report {
            self.open_report();
        }
        if !protection {
            ui.add_space(8.0);
            ui.label(RichText::new("La protección está desactivada. Actívala en Inicio para analizar.").size(13.0).color(theme::RED));
        }
        if !self.status_message.is_empty() {
            ui.add_space(16.0);
            ui.label(RichText::new(&self.status_message).size(13.5).color(theme::MUTED));
        }
        if let Some(err) = &self.last_error {
            ui.add_space(8.0);
            ui.label(RichText::new(err).size(13.0).color(theme::RED));
        }
    }

    fn pick_scan_folder(&mut self) {
        if let Some(folder) = rfd::FileDialog::new().set_title("Elegir carpeta para escanear").pick_folder() {
            self.scan_folder = Some(folder);
            self.scan_choice = ScanChoice::Folder;
        } else if self.scan_folder.is_none() {
            self.scan_choice = ScanChoice::Quick;
        }
    }

    fn ui_scan_running(&mut self, ui: &mut Ui) {
        let Some(snap) = self.scan_snapshot() else { return };
        ui.ctx().request_repaint_after(Duration::from_millis(300));
        let label = if self.running_label.is_empty() { "Análisis".to_string() } else { self.running_label.clone() };
        ui.label(RichText::new(format!("{label} en curso")).size(18.0).color(theme::TEXT).strong());
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            let pct = match snap.fraction() {
                Some(f) => format!("{}%", (f * 100.0).floor() as u32),
                None => "—".to_string(),
            };
            ui.label(RichText::new(pct).size(32.0).color(theme::TEXT));
            ui.add_space(8.0);
            ui.vertical(|ui| {
                ui.add_space(12.0);
                let counts = if snap.total > 0 && !snap.counting {
                    format!("{} de {} archivos", format_number(snap.seen), format_number(snap.total))
                } else {
                    format!("{} archivos revisados · calculando el total", format_number(snap.seen))
                };
                ui.label(RichText::new(counts).size(13.5).color(theme::MUTED));
            });
        });
        ui.add_space(8.0);
        let t = ui.input(|i| i.time) as f32;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 4.0), Sense::hover());
        ui.painter().rect_filled(rect, 2.0, theme::CARD_BORDER);
        match snap.fraction() {
            Some(f) => {
                let mut r = rect;
                r.set_width((rect.width() * f).max(4.0));
                ui.painter().rect_filled(r, 2.0, theme::ACCENT);
            }
            None => {
                let w = rect.width() * 0.25;
                let x = rect.left() + (rect.width() + w) * (t * 0.4).fract() - w;
                let r = Rect::from_min_max(
                    Pos2::new(x.max(rect.left()), rect.top()),
                    Pos2::new((x + w).min(rect.right()), rect.bottom()),
                );
                ui.painter().rect_filled(r, 2.0, theme::ACCENT);
            }
        }
        ui.add_space(16.0);
        let elapsed = self.started_at.map(|s| s.elapsed()).unwrap_or_default();
        egui::Grid::new("scan-facts").num_columns(2).spacing([24.0, 8.0]).show(ui, |ui| {
            ui.label(RichText::new("Amenazas").size(13.0).color(theme::DIM));
            ui.label(
                RichText::new(snap.threats.to_string())
                    .size(13.5)
                    .color(if snap.threats > 0 { theme::RED } else { theme::TEXT }),
            );
            ui.end_row();
            ui.label(RichText::new("Tiempo").size(13.0).color(theme::DIM));
            ui.label(RichText::new(format_elapsed(elapsed)).size(13.5).color(theme::TEXT));
            ui.end_row();
            ui.label(RichText::new("Revisando").size(13.0).color(theme::DIM));
            let w = (ui.available_width() / 7.5).max(20.0) as usize;
            let n = snap.current.chars().count();
            let cur: String = if n > w {
                format!("…{}", snap.current.chars().skip(n - w + 1).collect::<String>())
            } else {
                snap.current.clone()
            };
            ui.label(RichText::new(if cur.is_empty() { "preparando…".to_string() } else { cur }).size(13.0).color(theme::MUTED));
            ui.end_row();
        });
        ui.add_space(24.0);
        if plain_btn(ui, "Cancelar análisis", false, true) {
            self.cancel_job();
        }
    }

    fn ui_realtime(&mut self, ui: &mut Ui) {
        use crate::settings::{self, MemoryMode};
        self.ui_page_title(
            ui,
            "Tiempo real",
            "Valkorguard revisa al instante los archivos nuevos o modificados en estas carpetas.",
        );
        let mut st = settings::load();
        let active = self.realtime.is_some();
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
            ui.painter().circle_filled(
                r.center(),
                4.0,
                if active { theme::GREEN } else { theme::RED },
            );
            ui.label(
                RichText::new(if active {
                    format!("Activa · {} archivos revisados en esta sesión", format_number(self.rt_checked))
                } else if !self.protection_on {
                    "Desactivada · la protección está apagada".to_string()
                } else {
                    "Detenida".to_string()
                })
                .size(14.0)
                .color(theme::TEXT),
            );
        });
        ui.add_space(16.0);
        divider(ui);
        ui.add_space(8.0);
        let folders = settings::effective_watch_folders(&st);
        let liviano = st.memory_mode == MemoryMode::Liviano;
        let mut remove: Option<usize> = None;
        for (i, p) in folders.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(ico::FOLDER).size(15.0).color(theme::MUTED));
                ui.label(RichText::new(settings::long_path(p).display().to_string()).size(14.0).color(theme::TEXT));
                if !liviano {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.add_space(8.0);
                        if link_btn(ui, "Quitar") {
                            remove = Some(i);
                        }
                    });
                }
            });
            ui.add_space(6.0);
            divider(ui);
            ui.add_space(6.0);
        }
        let mut changed = false;
        if let Some(i) = remove {
            let mut list: Vec<String> = folders.iter().map(|p| p.display().to_string()).collect();
            list.remove(i);
            st.watch_folders = list;
            changed = true;
        }
        if liviano {
            ui.label(RichText::new("En modo Liviano solo se vigila Descargas. Cambia el modo en Ajustes para elegir carpetas.").size(13.0).color(theme::MUTED));
        } else {
            ui.add_space(8.0);
            if seg_btn(ui, ico::PLUS, "Añadir carpeta", false, Seg::Single) {
                if let Some(dir) = rfd::FileDialog::new().set_title("Elegir carpeta para vigilar").pick_folder() {
                    let dir = settings::long_path(&dir);
                    let lower = dir.display().to_string().to_lowercase();
                    let exists = folders.iter().any(|f| {
                        let fl = f.display().to_string().to_lowercase();
                        lower == fl || lower.starts_with(&(fl.clone() + "\\"))
                    });
                    if exists {
                        self.folder_warning = Some("Esa carpeta ya está incluida (o está dentro de una que ya se vigila).".into());
                    } else {
                        let is_root = dir.parent().is_none() || lower.len() <= 3;
                        let big = is_root
                            || lower == r"c:\users"
                            || lower.starts_with(r"c:\windows")
                            || lower.starts_with(r"c:\program files");
                        let mut list: Vec<String> = folders
                            .iter()
                            .map(|p| p.display().to_string())
                            .filter(|f| !f.to_lowercase().starts_with(&(lower.clone() + "\\")))
                            .collect();
                        list.push(dir.display().to_string());
                        st.watch_folders = list;
                        changed = true;
                        self.folder_warning = if big {
                            Some("Ojo: vigilar una carpeta tan grande puede subir mucho el uso de procesador y memoria.".into())
                        } else {
                            None
                        };
                    }
                }
            }
        }
        if let Some(w) = &self.folder_warning {
            ui.add_space(8.0);
            ui.label(RichText::new(w).size(13.0).color(theme::AMBER));
        }
        if changed {
            let _ = settings::save(&st);
            let ctx = ui.ctx().clone();
            self.restart_realtime(&ctx);
        }
    }

    fn ui_news(&mut self, ui: &mut Ui) {
        self.ui_page_title(
            ui,
            "Novedades",
            "Lo que incluye cada versión de Valkorguard.",
        );
        ui.scope(|ui| {
                for (i, entry) in crate::changelog::ENTRIES.iter().enumerate() {
                    self.ui_changelog_card(ui, entry, i == 0);
                    ui.add_space(12.0);
                }
            });
    }

    fn ui_changelog_card(&self, ui: &mut Ui, entry: &crate::changelog::Entry, latest: bool) {
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let badge = Frame::new()
                    .fill(if latest { theme::ACCENT_DIM } else { theme::BTN })
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(10, 4));
                badge.show(ui, |ui| {
                    ui.label(
                        RichText::new(entry.version)
                            .size(13.0)
                            .color(if latest { theme::ACCENT } else { theme::TEXT })
                            .strong(),
                    );
                });
                ui.label(
                    RichText::new(entry.date)
                        .size(13.0)
                        .color(theme::MUTED),
                );
            });
            ui.add_space(8.0);
            for item in entry.items {
                check_item(ui, item);
            }
        });
    }

    fn ui_whats_new(&mut self, ctx: &Context) {
        let Some(entry) = crate::changelog::latest() else {
            self.show_whats_new = false;
            return;
        };
        let mut open = true;
        let mut dismiss = false;
        let screen = ctx.screen_rect();
        let win_w = (screen.width() - 80.0).clamp(300.0, 560.0);
        let list_h = (screen.height() - 260.0).max(120.0);
        egui::Window::new("Novedades")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .min_width(win_w)
            .max_width(win_w)
            .constrain(true)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(win_w);
                ui.label(
                    RichText::new(format!("{} — {}", entry.version, entry.date))
                        .size(18.0)
                        .color(theme::TEXT)
                        .strong(),
                );
                ui.add_space(10.0);
                ScrollArea::vertical()
                    .max_height(list_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for item in entry.items {
                            check_item(ui, item);
                        }
                    });
                ui.add_space(16.0);
                if action_btn(ui, ico::CHECK, "Entendido", true, true, None) {
                    dismiss = true;
                }
            });
        if dismiss || !open {
            let mut s = crate::settings::load();
            s.last_seen_version = crate::version::SEMVER.to_string();
            let _ = crate::settings::save(&s);
            self.show_whats_new = false;
        }
    }

    fn ui_progress(&mut self, ui: &mut Ui) {
        if !self.busy() && self.status_message.is_empty() && self.last_error.is_none() {
            return;
        }
        if self.busy() {
            theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                    let c = rect.center();
                    let t = self
                        .started_at
                        .map(|s| s.elapsed().as_secs_f32())
                        .unwrap_or(0.0);
                    let progress = 0.15 + 0.85 * (t * 0.2).fract();
                    ui.painter()
                        .circle_stroke(c, 20.0, Stroke::new(5.0, theme::CARD_BORDER));
                    paint_arc(
                        ui.painter(),
                        c,
                        20.0,
                        -std::f32::consts::FRAC_PI_2 + t,
                        -std::f32::consts::FRAC_PI_2 + t + std::f32::consts::TAU * progress,
                        Stroke::new(5.0, theme::ACCENT),
                    );
                    ui.vertical(|ui| {
                        let snap = self.scan_snapshot();
                        let label = if self.files_seen > 0 {
                            let mut s = format!(
                                "{} archivos · {} amenazas",
                                format_number(self.files_seen),
                                self.threats_found
                            );
                            if let Some(sk) = snap.as_ref().map(|x| x.skipped).filter(|n| *n > 0) {
                                s.push_str(&format!(" · {} omitidos", format_number(sk)));
                            }
                            s
                        } else if snap.as_ref().map(|x| x.total > 0 || x.skipped > 0).unwrap_or(false) {
                            let x = snap.as_ref().unwrap();
                            let mut s = format!("Preparando… {} archivos", format_number(x.total.max(x.skipped)));
                            if x.skipped > 0 {
                                s.push_str(&format!(" · {} omitidos", format_number(x.skipped)));
                            }
                            s
                        } else {
                            "Preparando el escaneo…".to_string()
                        };
                        ui.label(RichText::new(label).size(15.0).color(theme::TEXT).strong());
                        if !self.current_file.is_empty() {
                            ui.label(
                                RichText::new(truncate(&self.current_file, 90))
                                    .size(12.5)
                                    .color(theme::MUTED),
                            );
                        }
                    });
                });
            });
        } else if !self.status_message.is_empty() {
            ui.label(RichText::new(&self.status_message).size(14.0).color(theme::TEXT));
        }
        if let Some(err) = &self.last_error {
            ui.label(RichText::new(err).size(13.0).color(theme::RED));
        }
    }

    fn ui_activity(&mut self, ui: &mut Ui) {
        let header = if self.activity.is_empty() {
            "Actividad".to_string()
        } else {
            format!("Actividad · {}", self.activity.len())
        };
        let tech = if let Some(job) = &self.job { job.progress.snapshot_tech() } else { self.tech_log.clone() };
        ui.horizontal(|ui| {
            ui.label(RichText::new(&header).size(14.0).color(theme::TEXT).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.activity.is_empty() {
                    if link_btn(ui, "Limpiar") {
                        self.clear_activity();
                    }
                    ui.add_space(12.0);
                }
                if self.activity.len() > 5 {
                    let lab = if self.activity_expanded { "Ver menos" } else { "Ver todo" };
                    if link_btn(ui, lab) {
                        self.activity_expanded = !self.activity_expanded;
                    }
                }
            });
        });
        ui.add_space(8.0);
        if self.activity.is_empty() {
            ui.label(RichText::new("Aquí vas a ver el avance de los análisis, las descargas y las actualizaciones.").size(13.0).color(theme::DIM));
        } else {
            // Líneas idénticas seguidas se juntan en una con "×N".
            let limit = if self.activity_expanded { 40 } else { 5 };
            let mut rows: Vec<(String, usize)> = Vec::new();
            for line in self.activity.iter().rev() {
                let key = classify_activity(line).2;
                if let Some((prev, n)) = rows.last_mut() {
                    if classify_activity(prev).2 == key {
                        *n += 1;
                        continue;
                    }
                }
                if rows.len() >= limit {
                    break;
                }
                rows.push((line.clone(), 1));
            }
            for (i, (line, n)) in rows.iter().enumerate() {
                let (icon, col, text, when) = classify_activity(line);
                if i > 0 {
                    let r = ui.available_rect_before_wrap();
                    ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, theme::CARD_BORDER.gamma_multiply(0.7)));
                    ui.add_space(8.0);
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(15.0).color(col));
                    ui.add(egui::Label::new(RichText::new(text).size(13.0).color(theme::TEXT)).wrap());
                    if *n > 1 {
                        ui.label(RichText::new(format!("×{n}")).size(12.0).color(theme::DIM));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !when.is_empty() {
                            ui.label(RichText::new(when).size(12.0).color(theme::DIM));
                        }
                    });
                });
                ui.add_space(8.0);
            }
        }
        if !tech.is_empty() {
            ui.add_space(8.0);
            egui::CollapsingHeader::new(RichText::new("Registro técnico").size(12.5).color(theme::DIM))
                .id_salt("techlog")
                .show(ui, |ui| {
                    ui.scope(|ui| {
                        let skip = tech.len().saturating_sub(60);
                        for line in tech.iter().skip(skip) {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(line).size(11.5).color(theme::DIM).family(egui::FontFamily::Monospace),
                                )
                                .wrap(),
                            );
                        }
                    });
                });
        }
    }

    fn ui_footer(&self, ui: &mut Ui) {
        ui.label(
            RichText::new(protection_footer(&self.info))
                .size(13.0)
                .color(theme::MUTED),
        );
    }

    fn ui_settings(&mut self, ui: &mut Ui) {
        use crate::settings::{self, MemoryMode};
        self.ui_page_title(ui, "Ajustes", "");
        let mut st = settings::load();
        let mut dirty = false;

        ui.label(RichText::new("General").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_width(ui.available_width());
            let mut on = tray::autostart_enabled();
            if ui
                .checkbox(&mut on, RichText::new("Iniciar con Windows").size(14.0))
                .changed()
            {
                tray::set_autostart(on);
                st.autostart = on;
                dirty = true;
            }
            ui.label(
                RichText::new("Valkorguard arranca minimizado en la bandeja al encender el PC.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
        });
        ui.add_space(24.0);

        ui.label(RichText::new("Modo juego").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut auto = st.game_mode_auto;
            if ui.checkbox(&mut auto, RichText::new("Activar automáticamente en un juego o en pantalla completa").size(14.0)).changed() {
                st.game_mode_auto = auto;
                crate::game::set_auto(auto);
                dirty = true;
            }
            ui.label(
                RichText::new("Se silencian los avisos y se posponen los análisis pesados. La protección en tiempo real sigue activa. También puedes encenderlo a mano desde el icono junto al reloj o desde Inicio.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
            ui.add_space(8.0);
            let mut now = crate::game::is_active();
            if ui.checkbox(&mut now, RichText::new("Activar ahora").size(14.0)).changed() {
                crate::game::set_manual(now);
                let _ = crate::game::poll();
                if !crate::game::is_active() {
                    self.flush_game_toasts();
                }
                self.sync_tray();
            }
            if crate::game::is_active() {
                ui.label(RichText::new("Activo: los avisos están en pausa.").size(12.5).color(theme::MUTED));
            }
        });
        ui.add_space(24.0);

        ui.label(RichText::new("Análisis").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut on = st.include_media;
            if ui.checkbox(&mut on, RichText::new("Incluir videos y fotos en los análisis").size(14.0)).changed() {
                st.include_media = on;
                dirty = true;
            }
            ui.label(
                RichText::new("Por defecto el análisis rápido y el de USB omiten videos, audio y fotos grandes: casi nunca traen virus y alargan mucho el análisis. El análisis profundo siempre los incluye. Los archivos de más de 2 GB se omiten.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
            ui.add_space(10.0);
            let mut extra = st.extra_engine;
            if ui.checkbox(&mut extra, RichText::new("Revisión adicional de programas, scripts y documentos").size(14.0)).changed() {
                st.extra_engine = extra;
                dirty = true;
            }
            ui.label(
                RichText::new("Una segunda revisión con reglas de detección y una lista de malware conocido. Se aplica a los análisis, las descargas y el menú contextual, y no mantiene memoria ocupada.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Clave de abuse.ch (opcional)").size(13.0).color(theme::TEXT));
                let mut key = st.bazaar_key.clone();
                let r = ui.add(
                    egui::TextEdit::singleline(&mut key)
                        .password(true)
                        .desired_width(260.0)
                        .hint_text("Pega aquí tu clave gratuita"),
                );
                if r.changed() {
                    st.bazaar_key = key.trim().to_string();
                    dirty = true;
                }
                if r.lost_focus() {
                    crate::bazaar::refresh_async(true);
                }
            });
            ui.label(
                RichText::new("Con la clave se descarga cada día la lista de malware conocido. Se obtiene gratis en auth.abuse.ch.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Clave de Have I Been Pwned (opcional)").size(13.0).color(theme::TEXT));
                let mut key = st.hibp_key.clone();
                let r = ui.add(
                    egui::TextEdit::singleline(&mut key)
                        .password(true)
                        .desired_width(200.0)
                        .hint_text("Solo si tienes una"),
                );
                if r.changed() {
                    st.hibp_key = key.trim().to_string();
                    dirty = true;
                }
            });
            ui.label(
                RichText::new("Los correos se comprueban sin clave con un servicio abierto. Si tienes una clave de pago de Have I Been Pwned, aparece además una segunda comprobación en Privacidad › Contraseñas filtradas.")
                    .size(12.0)
                    .color(theme::MUTED),
            );
        });
        ui.add_space(24.0);

        ui.label(RichText::new("Al detectar una amenaza").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut aq = st.auto_quarantine;
            ui.radio_value(&mut aq, true, RichText::new("Enviar a cuarentena automáticamente (recomendado)").size(14.0));
            ui.add_space(4.0);
            ui.radio_value(&mut aq, false, RichText::new("Solo avisar y dejar que yo decida").size(14.0));
            ui.add_space(8.0);
            ui.add(egui::Label::new(
                RichText::new("Vale para los análisis manuales, los programados y la protección en tiempo real. Los archivos de Windows y de Program Files nunca se aíslan solos: se marcan para que los revises.")
                    .size(12.5)
                    .color(theme::MUTED),
            ).wrap());
            if aq != st.auto_quarantine {
                st.auto_quarantine = aq;
                dirty = true;
            }
        });
        ui.add_space(24.0);

        ui.label(RichText::new("Dispositivos y descargas").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut cm = st.context_menu;
            if ui.checkbox(&mut cm, RichText::new("Mostrar \"Escanear con Valkorguard\" en el menú del clic derecho").size(14.0)).changed() {
                st.context_menu = cm;
                dirty = true;
                if let Err(e) = crate::usb::set_context_menu(cm) {
                    self.last_error = Some(e);
                }
            }
            ui.label(RichText::new("En Windows 11 el comando aparece en \"Mostrar más opciones\" (clic derecho + Mayús, o la última línea del menú).").size(12.0).color(theme::MUTED));
            ui.add_space(8.0);
            let mut toast = st.download_toast;
            if ui.checkbox(&mut toast, RichText::new("Avisar cuando una descarga (programas y archivos comprimidos) resulte limpia").size(14.0)).changed() {
                st.download_toast = toast;
                dirty = true;
            }
        });
        ui.add_space(24.0);

        if self.ui_exclusions(ui, &mut st) {
            dirty = true;
        }
        ui.add_space(24.0);

        self.ui_schedule(ui, &mut st);
        ui.add_space(24.0);

        ui.label(RichText::new("Firmas").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        let updating = self
            .job
            .as_ref()
            .map(|j| j.kind == JobKind::Update)
            .unwrap_or(false);
        let busy = self.busy();
        let last = self
            .info
            .sigs_updated
            .map(format_when)
            .unwrap_or_else(|| "nunca".into());
        let mut do_update = false;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(format!("Última actualización: {last}"))
                    .size(14.0)
                    .color(theme::TEXT),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let label = if updating { "Actualizando…" } else { "Actualizar ahora" };
                if action_btn(ui, ico::ARROWS_CLOCKWISE, label, true, !busy, Some(200.0)) {
                    do_update = true;
                }
                if updating {
                    ui.add(egui::Spinner::new().size(22.0).color(theme::ACCENT));
                }
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Actualización automática").size(14.0));
                let cur = st.auto_update_hours;
                let text = match cur {
                    0 => "Desactivada",
                    6 => "Cada 6 horas",
                    _ => "Diaria",
                };
                egui::ComboBox::from_id_salt("autoupd")
                    .selected_text(text)
                    .show_ui(ui, |ui| {
                        for (h, t) in [(0u32, "Desactivada"), (6, "Cada 6 horas"), (24, "Diaria")] {
                            if ui.selectable_label(cur == h, t).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && cur != h {
                                st.auto_update_hours = h;
                                dirty = true;
                            }
                        }
                    });
            });
        });
        if dirty {
            let _ = settings::save(&st);
        }
        if do_update {
            self.start_update_sigs();
        }
        if updating || (!busy && !self.status_message.is_empty() && self.tab == Tab::Settings) {
            ui.add_space(8.0);
            self.ui_progress(ui);
        }
        ui.add_space(24.0);

        ui.label(
            RichText::new("Modo de memoria")
                .size(18.0)
                .color(theme::TEXT)
                .strong(),
        );
        ui.label(
            RichText::new("Elige cuánta memoria puede usar Valkorguard para la protección en tiempo real.")
                .size(13.0)
                .color(theme::MUTED),
        );
        ui.add_space(12.0);
        let mut settings = settings::load();
        let mut changed = false;
        for mode in [MemoryMode::Normal, MemoryMode::Ahorro, MemoryMode::Liviano] {
            let selected = settings.memory_mode == mode;
            if ui
                .radio(selected, format!("{} — {}", mode.label(), mode.description()))
                .clicked()
                && !selected
            {
                settings.memory_mode = mode;
                changed = true;
            }
            ui.add_space(6.0);
        }
        if settings.memory_mode == MemoryMode::Ahorro {
            ui.add_space(8.0);
            ui.label(RichText::new("Liberar memoria tras estos minutos sin actividad").color(theme::MUTED));
            let mut mins = settings.idle_stop_minutes as f32;
            if ui.add(egui::Slider::new(&mut mins, 1.0..=60.0).integer().suffix(" min")).changed() {
                settings.idle_stop_minutes = mins as u32;
                changed = true;
            }
        }
        if changed {
            if let Err(e) = settings::save(&settings) {
                self.last_error = Some(e);
            } else {
                self.status_message = format!("Modo {} guardado.", settings.memory_mode.label());
            }
        }
}

    fn ui_schedule(&mut self, ui: &mut Ui, st: &mut crate::settings::Settings) {
        use crate::schedule::{DAY_NAMES, DAY_SHORT};
        use crate::settings::Freq;
        ui.label(RichText::new("Análisis programado").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        let before = st.schedule.clone();
        let sc = &mut st.schedule;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.checkbox(&mut sc.enabled, RichText::new("Analizar automáticamente").size(14.0));
            ui.add_space(8.0);
            ui.add_enabled_ui(sc.enabled, |ui| {
                egui::Grid::new("sched-grid")
                    .num_columns(2)
                    .spacing([24.0, 12.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Frecuencia").size(14.0).color(theme::MUTED));
                        let ftext = match sc.freq {
                            Freq::Daily => "Todos los días",
                            Freq::Days => "Días de la semana",
                            Freq::Weekly => "Una vez a la semana",
                        };
                        egui::ComboBox::from_id_salt("sched-freq")
                            .selected_text(ftext)
                            .width(200.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut sc.freq, Freq::Daily, "Todos los días");
                                ui.selectable_value(&mut sc.freq, Freq::Days, "Días de la semana");
                                ui.selectable_value(&mut sc.freq, Freq::Weekly, "Una vez a la semana");
                            });
                        ui.end_row();

                        match sc.freq {
                            Freq::Days => {
                                ui.label(RichText::new("Días").size(14.0).color(theme::MUTED));
                                ui.horizontal(|ui| {
                                    for i in 0..7 {
                                        let r = ui
                                            .selectable_label(sc.days[i], RichText::new(DAY_SHORT[i]).size(14.0))
                                            .on_hover_text(DAY_NAMES[i]);
                                        if r.clicked() {
                                            sc.days[i] = !sc.days[i];
                                        }
                                    }
                                });
                                ui.end_row();
                            }
                            Freq::Weekly => {
                                ui.label(RichText::new("Día").size(14.0).color(theme::MUTED));
                                egui::ComboBox::from_id_salt("sched-day")
                                    .selected_text(DAY_NAMES[sc.weekday as usize % 7])
                                    .width(200.0)
                                    .show_ui(ui, |ui| {
                                        for i in 0..7u8 {
                                            ui.selectable_value(&mut sc.weekday, i, DAY_NAMES[i as usize]);
                                        }
                                    });
                                ui.end_row();
                            }
                            Freq::Daily => {}
                        }

                        ui.label(RichText::new("Hora").size(14.0).color(theme::MUTED));
                        ui.horizontal(|ui| {
                            let mut h = sc.hour as i32;
                            let mut m = sc.minute as i32;
                            ui.add(
                                egui::DragValue::new(&mut h)
                                    .range(0..=23)
                                    .custom_formatter(|v, _| format!("{:02}", v as i32)),
                            );
                            ui.label(":");
                            ui.add(
                                egui::DragValue::new(&mut m)
                                    .range(0..=59)
                                    .custom_formatter(|v, _| format!("{:02}", v as i32)),
                            );
                            sc.hour = h.clamp(0, 23) as u8;
                            sc.minute = m.clamp(0, 59) as u8;
                        });
                        ui.end_row();

                        ui.label(RichText::new("Tipo").size(14.0).color(theme::MUTED));
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut sc.deep, false, "Rápido");
                            ui.add_space(12.0);
                            ui.radio_value(&mut sc.deep, true, "Profundo");
                        });
                        ui.end_row();
                    });
                ui.add_space(8.0);
                ui.checkbox(
                    &mut sc.catch_up,
                    RichText::new("Si el PC estaba apagado a esa hora, analizar al encenderlo").size(14.0),
                );
            });
            ui.add_space(12.0);
            let next = crate::schedule::next_run(sc)
                .map(|d| format!("Próximo análisis: {}", when_future(d)))
                .unwrap_or_else(|| {
                    if sc.enabled {
                        "Elige al menos un día.".into()
                    } else {
                        "El análisis programado está apagado.".into()
                    }
                });
            ui.label(RichText::new(next).size(13.5).color(theme::TEXT));
            if let Ok(g) = self.sched_result.lock() {
                if let Some(Err(e)) = g.as_ref() {
                    ui.add(egui::Label::new(RichText::new(e).size(12.5).color(theme::RED)).wrap());
                }
            }
        });
        if st.schedule != before {
            let _ = crate::settings::save(st);
            self.sched_dirty_at = Some(Instant::now());
        }
    }

    fn ui_about(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            if let Some(tex) = &self.logo {
                let size = Vec2::splat(72.0);
                let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
                ui.painter().image(
                    tex.id(),
                    rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );
            }
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Valkorguard")
                        .size(22.0)
                        .color(theme::TEXT)
                        .strong(),
                );
                ui.label(
                    RichText::new(crate::version::DISPLAY)
                        .size(16.0)
                        .color(theme::ACCENT)
                        .strong(),
                );
            });
        });
        ui.add_space(16.0);
        ui.label(
            RichText::new("Usa el motor ClamAV® (GPLv2), un producto independiente de Cisco Systems")
                .size(14.0)
                .color(theme::TEXT),
        );
        ui.hyperlink_to("https://www.clamav.net", "https://www.clamav.net");
        ui.add_space(10.0);
        ui.label(
            RichText::new("Valkorguard no incluye ni enlaza el código de ClamAV; lo ejecuta como un proceso externo independiente (su motor de análisis y su actualizador de firmas). Así el programa puede distribuirse por separado.")
                .size(13.5)
                .color(theme::MUTED),
        );
        ui.add_space(10.0);
        ui.add(egui::Label::new(
            RichText::new("La protección anti-ransomware usa el Acceso controlado a carpetas de Windows Defender (función de Microsoft Windows) junto con la vigilancia propia de Valkorguard.")
                .size(13.0)
                .color(theme::MUTED),
        ).wrap());
        ui.add_space(10.0);
        ui.add(egui::Label::new(
            RichText::new("Revisión adicional: reglas YARA, con el motor YARA-X (BSD-3-Clause, VirusTotal) y colecciones comunitarias de reglas: Yara-Rules (GPL-2.0) y ReversingLabs (MIT). Además, una lista de malware conocido de MalwareBazaar (abuse.ch, CC0), que se consulta con una clave gratuita. El bloqueo de anuncios usa como servidor DNS AdGuard DNS (adguard-dns.io), con su variante Family para el contenido adulto.")
                .size(13.0)
                .color(theme::MUTED),
        ).wrap());
        ui.add_space(4.0);
        ui.hyperlink_to("https://virustotal.github.io/yara-x", "https://virustotal.github.io/yara-x");
        ui.hyperlink_to("https://bazaar.abuse.ch", "https://bazaar.abuse.ch");
        ui.add_space(10.0);
        ui.add(egui::Label::new(
            RichText::new("Red Wi-Fi: los fabricantes salen de la lista pública de direcciones MAC de la IEEE, en el formato recortado del proyecto Wireshark. Contraseñas: Pwned Passwords de Have I Been Pwned (consulta por rangos, sin enviar la contraseña). Correos: XposedOrNot, un servicio abierto y gratuito de filtraciones (xposedornot.com). Frases de contraseña: lista larga de palabras de la EFF (CC BY 3.0). Conexiones: país y ASN de DB-IP IP to Country Lite y DB-IP ASN Lite (CC BY 4.0, db-ip.com); listas abiertas de Feodo Tracker (abuse.ch), Spamhaus DROP y nodos de salida de Tor (The Tor Project).")
                .size(13.0)
                .color(theme::MUTED),
        ).wrap());
        ui.add_space(4.0);
        ui.hyperlink_to("https://xposedornot.com", "https://xposedornot.com");
        ui.label(
            RichText::new(format!("Reglas: {}", crate::yara::status_text()))
                .size(12.5)
                .color(theme::DIM),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new(format!("Versión {} ({})", crate::version::DISPLAY, crate::version::SEMVER))
                .size(12.5)
                .color(theme::DIM),
        );
        ui.label(
            RichText::new(format!("Ruta del motor: {}", crate::clam::clam_dir().display()))
                .size(12.5)
                .color(theme::DIM),
        );
        if !self.info.version.is_empty() {
            ui.label(
                RichText::new(format!("Motor: {}", self.info.version))
                    .size(12.5)
                    .color(theme::DIM),
            );
        }
        if let Some(n) = self.info.signatures {
            ui.label(
                RichText::new(format!("Firmas cargadas: {}", format_number(n)))
                    .size(12.5)
                    .color(theme::DIM),
            );
        }
    }

    fn ui_threats(&mut self, ui: &mut Ui) {
        let total = self.pending.len();
        let n_quar = self.pending.iter().filter(|p| p.status == ThreatStatus::Quarantined).count();
        let n_open = self
            .pending
            .iter()
            .filter(|p| matches!(p.status, ThreatStatus::Open | ThreatStatus::Error(_)))
            .count();
        let n_done = total - n_open;
        let summary = if total == 0 {
            String::new()
        } else {
            let mut parts = vec![format!("{total} amenaza{}", if total == 1 { "" } else { "s" })];
            if n_quar > 0 {
                parts.push(format!("{n_quar} en cuarentena"));
            }
            if n_open > 0 {
                parts.push(format!("{n_open} pendiente{}", if n_open == 1 { "" } else { "s" }));
            }
            parts.join(" · ")
        };
        self.ui_page_title(ui, "Amenazas", &summary);

        if self.pending.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                if let Some(tex) = &self.logo {
                    paint_logo(ui, tex, 96.0);
                }
                ui.add_space(12.0);
                ui.label(RichText::new("No se detectaron amenazas").size(17.0).color(theme::TEXT).strong());
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Cuando un análisis o la protección en tiempo real encuentre algo, aparecerá aquí.")
                        .size(13.0)
                        .color(theme::MUTED),
                );
            });
            ui.add_space(32.0);
            threats_footer(ui);
            return;
        }

        // Filtros + acción en lote.
        let mut quar_all = false;
        ui.horizontal(|ui| {
            for (k, label, count) in [(0u8, "Todas", total), (1, "Pendientes", n_open), (2, "Resueltas", n_done)] {
                if filter_tab(ui, &format!("{label}  {count}"), self.threat_filter == k) {
                    self.threat_filter = k;
                }
                ui.add_space(4.0);
            }
            if n_open > 0 && !self.busy() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if outline_btn(ui, "Aislar todas las pendientes") {
                        quar_all = true;
                    }
                });
            }
        });
        ui.add_space(8.0);

        let filter = self.threat_filter;
        let visible: Vec<usize> = self
            .pending
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                let open = matches!(p.status, ThreatStatus::Open | ThreatStatus::Error(_));
                match filter {
                    1 => open,
                    2 => !open,
                    _ => true,
                }
            })
            .map(|(i, _)| i)
            .collect();

        let mut quar_idx = None;
        let mut del_idx = None;
        let mut ign_idx = None;
        let mut excl_idx: Option<usize> = None;
        let mut go_quar = false;
        if visible.is_empty() {
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let msg = if filter == 1 { "No hay amenazas pendientes." } else { "Todavía no hay amenazas resueltas." };
                ui.label(RichText::new(msg).size(13.5).color(theme::MUTED));
            });
        } else {
            theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for (row, &i) in visible.iter().enumerate() {
                    let item = &self.pending[i];
                    if row > 0 {
                        let y = ui.cursor().top();
                        let r = ui.max_rect();
                        ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                    }
                    let path = Path::new(&item.threat.path);
                    let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| item.threat.path.clone());
                    let folder = path.parent().map(|p| p.display().to_string()).unwrap_or_default();
                    let (threat, sev, sev_col) = friendly_threat(&item.threat.virus);
                    let open = matches!(item.status, ThreatStatus::Open | ThreatStatus::Error(_));
                    let (chip, chip_col) = match &item.status {
                        ThreatStatus::Open => ("Pendiente", theme::AMBER),
                        ThreatStatus::Quarantined => ("En cuarentena", theme::GREEN),
                        ThreatStatus::Ignored => ("Ignorada", theme::DIM),
                        ThreatStatus::Deleted => ("Eliminada", theme::MUTED),
                        ThreatStatus::Error(_) => ("Error", theme::RED),
                    };
                    Frame::new().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let icon_col = if open { theme::AMBER } else { theme::MUTED };
                            ui.label(RichText::new(file_icon(&name)).size(22.0).color(icon_col));
                            ui.add_space(6.0);
                            let right_w = if open { 300.0 } else if item.status == ThreatStatus::Quarantined { 150.0 } else { 20.0 };
                            let text_w = (ui.available_width() - right_w).max(160.0);
                            ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.set_max_width(text_w);
                                ui.add(egui::Label::new(RichText::new(&name).size(14.5).color(theme::TEXT).strong()).truncate());
                                ui.add(egui::Label::new(RichText::new(&folder).size(12.0).color(theme::MUTED)).truncate())
                                    .on_hover_text(&item.threat.path);
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    severity_tag(ui, sev, sev_col);
                                    ui.add_space(4.0);
                                    ui.label(RichText::new(&threat).size(12.5).color(theme::TEXT));
                                    ui.label(RichText::new("·").size(12.5).color(theme::DIM));
                                    status_chip(ui, chip, chip_col);
                                    ui.label(RichText::new("·").size(12.5).color(theme::DIM));
                                    ui.label(RichText::new(relative_when(&item.found_at)).size(12.5).color(theme::MUTED));
                                });
                                if let ThreatStatus::Error(e) = &item.status {
                                    ui.add(egui::Label::new(RichText::new(e).size(12.0).color(theme::RED)).wrap());
                                }
                                if open && quarantine::is_system_path(&item.threat.path) {
                                    ui.add(egui::Label::new(
                                        RichText::new("Archivo del sistema: no se aisló solo para no afectar a Windows. Revísalo antes de decidir.")
                                            .size(12.0)
                                            .color(theme::AMBER),
                                    ).wrap());
                                }
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if open {
                                    if text_btn(ui, "Excluir", theme::MUTED) {
                                        excl_idx = Some(i);
                                    }
                                    if text_btn(ui, "Ignorar", theme::MUTED) {
                                        ign_idx = Some(i);
                                    }
                                    if text_btn(ui, "Eliminar", theme::RED) {
                                        del_idx = Some(i);
                                    }
                                    ui.add_space(4.0);
                                    if outline_btn(ui, "Aislar") {
                                        quar_idx = Some(i);
                                    }
                                } else if item.status == ThreatStatus::Quarantined {
                                    if outline_btn(ui, "Ver en cuarentena") {
                                        go_quar = true;
                                    }
                                }
                            });
                        });
                    });
                }
            });
        }
        ui.add_space(12.0);
        threats_footer(ui);

        if quar_all {
            self.confirm = Some(Confirm::QuarAll);
        }
        if go_quar {
            self.tab = Tab::Quarantine;
        }
        if let Some(i) = quar_idx {
            self.quarantine_one(i);
        }
        if let Some(i) = del_idx {
            self.confirm = Some(Confirm::DeleteThreat(i));
        }
        if let Some(i) = ign_idx {
            self.ignore_threat(i);
        }
        if let Some(i) = excl_idx {
            if let Some(p) = self.pending.get(i).map(|t| t.threat.path.clone()) {
                self.add_exclusion(&p);
                self.ignore_threat(i);
            }
        }
    }

    /// Agrega una ruta (o extensión) a las exclusiones y la guarda.
    fn add_exclusion(&mut self, entry: &str) {
        let e = entry.trim().trim_matches('"').to_string();
        if e.is_empty() {
            return;
        }
        let mut st = crate::settings::load();
        if !st.exclusions.iter().any(|x| x.eq_ignore_ascii_case(&e)) {
            st.exclusions.push(e.clone());
            let _ = crate::settings::save(&st);
            self.push(&format!("Excluido de los análisis: {e}"));
        }
    }

    fn ui_exclusions(&mut self, ui: &mut Ui, st: &mut crate::settings::Settings) -> bool {
        let mut dirty = false;
        ui.label(RichText::new("Exclusiones").size(18.0).color(theme::TEXT).strong());
        ui.add_space(8.0);
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(egui::Label::new(
                RichText::new("Valkorguard no revisa estas carpetas, archivos ni tipos de archivo en los análisis manuales, programados ni en tiempo real. Excluye solo lo que sabes que es seguro.")
                    .size(12.5)
                    .color(theme::MUTED),
            ).wrap());
            ui.add_space(10.0);
            let mut remove: Option<usize> = None;
            if st.exclusions.is_empty() {
                ui.label(RichText::new("No hay exclusiones.").size(13.0).color(theme::DIM));
            } else {
                for (i, e) in st.exclusions.iter().enumerate() {
                    let (kind, text) = crate::exclusions::describe(e);
                    let icon = match kind {
                        "Extensión" => ico::FILE_DASHED,
                        "Archivo" => ico::FILE,
                        _ => ico::FOLDER,
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(icon).size(15.0).color(theme::MUTED));
                        ui.label(RichText::new(kind).size(12.0).color(theme::DIM));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if text_btn(ui, "Quitar", theme::RED) {
                                remove = Some(i);
                            }
                            ui.add(egui::Label::new(RichText::new(&text).size(13.5).color(theme::TEXT)).truncate())
                                .on_hover_text(e);
                        });
                    });
                }
            }
            if let Some(i) = remove {
                st.exclusions.remove(i);
                dirty = true;
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if outline_btn(ui, "Agregar carpeta") {
                    if let Some(d) = rfd::FileDialog::new().set_title("Carpeta que no se analizará").pick_folder() {
                        let s = d.display().to_string();
                        if !st.exclusions.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                            st.exclusions.push(s);
                            dirty = true;
                        }
                    }
                }
                if outline_btn(ui, "Agregar archivo") {
                    if let Some(f) = rfd::FileDialog::new().set_title("Archivo que no se analizará").pick_file() {
                        let s = f.display().to_string();
                        if !st.exclusions.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                            st.exclusions.push(s);
                            dirty = true;
                        }
                    }
                }
                ui.add_space(8.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.excl_ext_input)
                        .hint_text(".iso")
                        .desired_width(90.0),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if outline_btn(ui, "Agregar extensión") || enter {
                    let raw = self.excl_ext_input.trim().trim_start_matches('*').trim_start_matches('.').to_lowercase();
                    if !raw.is_empty() && !raw.contains(['\\', '/', ':', ' ']) {
                        let s = format!(".{raw}");
                        if !st.exclusions.iter().any(|x| x.eq_ignore_ascii_case(&s)) {
                            st.exclusions.push(s);
                            dirty = true;
                        }
                        self.excl_ext_input.clear();
                    }
                }
            });
        });
        dirty
    }

    // ---------------- Capas de protección ----------------

    /// Capas que faltan para estar "Protegido": (nombre largo, nombre corto).
    fn missing_layers(&self) -> Vec<(&'static str, &'static str)> {
        let mut v = Vec::new();
        if !self.protection_on {
            return v;
        }
        if self.realtime.is_none() {
            v.push(("Protección en tiempo real", "tiempo real"));
        }
        if let Some(st) = self.cfa.lock().ok().and_then(|g| g.clone()) {
            if st.mode.is_some() && st.mode != Some(1) {
                v.push(("Anti-ransomware (acceso controlado)", "anti-ransomware"));
            }
        }
        let st = crate::settings::load();
        if !st.ransom_watch {
            v.push(("Vigilancia de cambios masivos", "vigilancia"));
        }
        if !st.behavior_watch || (self.beh_on && self.behavior.is_none()) {
            v.push(("Monitor de comportamiento", "comportamiento"));
        }
        if !st.usb_scan {
            v.push(("Análisis de USB", "USB"));
        }
        v
    }

    fn effective_tray(&self) -> TrayStatus {
        if !self.protection_on {
            TrayStatus::Off
        } else if self.ransom_alert.is_some() || self.beh_pending() > 0 {
            TrayStatus::Alert
        } else {
            let t = tray_status(&self.info, &self.pending);
            if t == TrayStatus::Ok && !self.missing_layers().is_empty() {
                TrayStatus::Warn
            } else {
                t
            }
        }
    }

    fn activate_all(&mut self, ctx: &Context) {
        let mut st = crate::settings::load();
        if !st.ransom_watch || !st.behavior_watch || !st.usb_scan || !st.realtime_on {
            st.ransom_watch = true;
            st.behavior_watch = true;
            st.usb_scan = true;
            st.realtime_on = true;
            let _ = crate::settings::save(&st);
            self.ransom_check = Instant::now() - Duration::from_secs(10);
        }
        if self.realtime.is_none() {
            self.restart_realtime(ctx);
        }
        let cfa_off = self
            .cfa
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .map(|s| s.mode.is_some() && s.mode != Some(1))
            .unwrap_or(false);
        if cfa_off {
            self.cfa_apply(crate::ransomware::Change::SetMode(true), "Acceso controlado activado.".into());
        }
        self.push("Activando todas las capas de protección…");
        self.sync_tray();
    }

    fn ui_layers_card(&mut self, ui: &mut Ui) {
        let missing = self.missing_layers();
        if missing.is_empty() {
            return;
        }
        let cfa = self.cfa.lock().ok().and_then(|g| g.clone());
        let busy = self.cfa_busy.load(std::sync::atomic::Ordering::SeqCst);
        let rows: Vec<(&str, bool)> = vec![
            ("Protección en tiempo real", self.realtime.is_some()),
            ("Anti-ransomware (acceso controlado)", cfa.as_ref().map(|s| s.mode == Some(1)).unwrap_or(true)),
            ("Vigilancia de cambios masivos", crate::settings::load().ransom_watch),
            ("Monitor de comportamiento", crate::settings::load().behavior_watch && self.behavior.is_some()),
        ];
        let go = false;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let tw = (ui.available_width() - 150.0).max(160.0);
                ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_max_width(tw);
                    ui.label(RichText::new("Completa tu protección").size(15.0).color(theme::TEXT).strong());
                    ui.add(egui::Label::new(RichText::new("Valkorguard marca \"Protegido\" solo cuando todas las capas están activas.").size(12.5).color(theme::MUTED)).wrap());
                    ui.add_space(6.0);
                    for (name, ok) in &rows {
                        ui.horizontal(|ui| {
                            let (icon, col) = if *ok { (ico::CHECK_CIRCLE, theme::GREEN) } else { (ico::CIRCLE_DASHED, theme::AMBER) };
                            ui.label(RichText::new(icon).size(15.0).color(col));
                            ui.label(RichText::new(*name).size(13.5).color(if *ok { theme::MUTED } else { theme::TEXT }));
                            if !*ok {
                                ui.label(RichText::new("· desactivada").size(12.5).color(theme::AMBER));
                            }
                        });
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if busy {
                        ui.add(egui::Spinner::new().size(18.0));
                    }
                });
            });
            ui.add_space(4.0);
            ui.label(RichText::new("Usa \"Activar todo\": el acceso controlado pide permiso de administrador una sola vez.").size(11.5).color(theme::DIM));
        });
        if go {
            let ctx = ui.ctx().clone();
            self.activate_all(&ctx);
        }
        ui.add_space(16.0);
    }

    // ---------------- Monitor de comportamiento ----------------

    fn beh_pending(&self) -> usize {
        self.beh_alerts.iter().filter(|a| a.status == 0).count()
    }

    fn poll_behavior(&mut self, ctx: &Context) {
        if self.app_start.elapsed() > Duration::from_secs(2) {
            let st = crate::settings::load();
            let want = self.protection_on && st.behavior_watch;
            if want != self.beh_on {
                self.beh_on = want;
                self.behavior = None;
                if want {
                    match crate::behavior::start(st.behavior_allow.clone(), ctx.clone()) {
                        Ok(m) => self.behavior = Some(m),
                        Err(e) => crate::applog(&format!("comportamiento: no se pudo iniciar: {e}")),
                    }
                }
            }
        }
        let mut evs = Vec::new();
        if let Some(m) = &self.behavior {
            while let Ok(e) = m.rx.try_recv() {
                evs.push(e);
            }
        }
        // Poda: solo 7 días y como máximo 200 alertas (también en memoria), una vez por minuto.
        {
            static LAST_PRUNE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            if now.saturating_sub(LAST_PRUNE.load(std::sync::atomic::Ordering::Relaxed)) >= 60 && !self.beh_alerts.iter().any(|a| a.status == 4) {
                LAST_PRUNE.store(now, std::sync::atomic::Ordering::Relaxed);
                let limit = Local::now() - chrono::Duration::days(7);
                self.beh_alerts.retain(|a| a.status == 0 || chrono::DateTime::parse_from_rfc3339(&a.last).map(|d| d >= limit).unwrap_or(true));
                self.beh_alerts.truncate(200);
            }
        }
        if !evs.is_empty() {
            let allow = crate::settings::load().behavior_allow;
            let mut n = 0;
            let mut last = String::new();
            for e in evs {
                if allow.iter().any(|a| a.eq_ignore_ascii_case(&e.allow_key)) {
                    continue;
                }
                // Misma alerta (clave + detalle): se agrupa en una sola fila con contador.
                let now_s = Local::now().to_rfc3339();
                if let Some(pos) = self.beh_alerts.iter().position(|a| a.ev.allow_key == e.allow_key && a.ev.detail.eq_ignore_ascii_case(&e.detail)) {
                    let busy_any = self.beh_alerts.iter().any(|a| a.status == 4);
                    let was_resolved = self.beh_alerts[pos].status != 0 && self.beh_alerts[pos].status != 4;
                    {
                        let a = &mut self.beh_alerts[pos];
                        a.count = a.count.saturating_add(1);
                        a.last = now_s;
                        if was_resolved {
                            a.ev = e.clone();
                            a.status = 0;
                            a.note.clear();
                        }
                    }
                    if !busy_any && pos > 0 {
                        let it = self.beh_alerts.remove(pos);
                        self.beh_alerts.insert(0, it);
                    }
                    if was_resolved {
                        last = e.title.clone();
                        n += 1;
                    }
                    continue;
                }
                crate::applog(&format!("comportamiento: {} — {}", e.title, e.detail));
                self.push(&format!("COMPORTAMIENTO: {}", e.title));
                last = e.title.clone();
                n += 1;
                self.beh_alerts.insert(0, BehAlert { ev: e, when: now_s.clone(), status: 0, note: String::new(), count: 1, last: now_s });
            }
            self.beh_alerts.truncate(200);
            if n == 1 {
                tray::toast(&format!("Actividad sospechosa: {last}"));
            } else if n > 1 {
                tray::toast(&format!("{n} actividades sospechosas. Revisa Comportamiento."));
            }
            self.sync_tray();
        }
        while let Ok((i, r)) = self.beh_done.1.try_recv() {
            if let Some(a) = self.beh_alerts.get_mut(i) {
                match r {
                    Ok((st, note)) => {
                        a.status = st;
                        a.note = note.unwrap_or_default();
                    }
                    Err(e) => {
                        a.status = 0;
                        a.note = e;
                    }
                }
            }
            self.quar = quarantine::load_index();
            self.startup_loaded = None;
            self.sync_tray();
        }
    }

    /// action: 1 = permitir, 2 = bloquear, 3 = cuarentena
    fn beh_action(&mut self, i: usize, action: u8) {
        use crate::behavior::Kind;
        let Some(a) = self.beh_alerts.get_mut(i) else { return };
        if action == 1 {
            let mut st = crate::settings::load();
            if !st.behavior_allow.iter().any(|x| x.eq_ignore_ascii_case(&a.ev.allow_key)) {
                st.behavior_allow.push(a.ev.allow_key.clone());
                let _ = crate::settings::save(&st);
            }
            a.status = 1;
            let t = a.ev.title.clone();
            self.push(&format!("Permitido: {t}"));
            self.sync_tray();
            return;
        }
        a.status = 4;
        a.note.clear();
        let kind = a.ev.kind.clone();
        let tx = self.beh_done.0.clone();
        let _ = std::thread::Builder::new().name("beh-action".into()).spawn(move || {
            let quar = |p: &Path, label: &str| -> Result<Option<String>, String> {
                if quarantine::is_system_path(&p.display().to_string()) {
                    return Err("Es un archivo de Windows o de un programa instalado; no se aísla para no dañar el sistema.".into());
                }
                quarantine::quarantine_file(p, label).map(|r| r.note)
            };
            let r: Result<(u8, Option<String>), String> = match (&kind, action) {
                (Kind::Process { pid, .. }, 2) => {
                    if crate::behavior::kill(*pid) { Ok((2, None)) } else { Err("El proceso ya terminó o Windows no permitió cerrarlo.".into()) }
                }
                (Kind::Process { pid, exe, cmd }, _) => {
                    crate::behavior::kill(*pid);
                    let script = cmd
                        .split('"')
                        .flat_map(|x| x.split_whitespace())
                        .map(PathBuf::from)
                        .find(|p| {
                            let e = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
                            ["ps1", "vbs", "vbe", "js", "jse", "bat", "cmd", "hta", "wsf"].contains(&e.as_str()) && p.is_file()
                        });
                    match script {
                        Some(p) => quar(&p, "Valkorguard.Comportamiento.Script").map(|n| (3, n)),
                        None => quar(Path::new(exe), "Valkorguard.Comportamiento.Proceso").map(|n| (3, n)),
                    }
                }
                (Kind::Script(p), _) => quar(p, "Valkorguard.Comportamiento.Script").map(|n| (3, n)),
                (Kind::Autostart(e), 2) => crate::behavior::set_enabled(e, false).map(|_| (2, None)),
                (Kind::Autostart(e), _) => {
                    let t = e.target.clone().unwrap_or_default();
                    let r = quar(&t, "Valkorguard.Comportamiento.Inicio");
                    let _ = crate::behavior::set_enabled(e, false);
                    r.map(|n| (3, n))
                }
                (Kind::Task(n), _) => crate::behavior::disable_task(n).map(|_| (2, None)),
                (Kind::Service(n, _), _) => crate::behavior::disable_service(n).map(|_| (2, None)),
            };
            let _ = tx.send((i, r));
        });
    }

    fn ui_behavior(&mut self, ui: &mut Ui) {
        use crate::behavior::Kind;
        let st = crate::settings::load();
        let pend = self.beh_pending();
        let active = self.behavior.is_some();
        let summary = if !active {
            "Monitor apagado".to_string()
        } else if pend == 0 {
            "Vigilando · sin alertas pendientes".to_string()
        } else {
            format!("Vigilando · {pend} alerta{} pendiente{}", if pend == 1 { "" } else { "s" }, if pend == 1 { "" } else { "s" })
        };
        self.ui_page_title(ui, "Comportamiento", &summary);

        let mut watch = st.behavior_watch;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(ico::EYE).size(26.0).color(if active { theme::GREEN } else { theme::MUTED }));
                ui.add_space(6.0);
                let tw = (ui.available_width() - 70.0).max(160.0);
                ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_max_width(tw);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Monitor de comportamiento").size(15.0).color(theme::TEXT).strong());
                        ui.add_space(6.0);
                        if active {
                            status_chip(ui, "Vigilando", theme::GREEN);
                        } else if !self.protection_on {
                            status_chip(ui, "En pausa", theme::AMBER);
                        } else {
                            status_chip(ui, "Apagado", theme::MUTED);
                        }
                    });
                    ui.add(egui::Label::new(
                        RichText::new("Avisa cuando algo nuevo se agrega al inicio de Windows (registro, carpeta Inicio, tareas o servicios), cuando aparecen scripts en Temp y cuando un proceso se comporta como malware: PowerShell oculto o codificado, scripts lanzados desde Temp u Office abriendo una consola.")
                            .size(12.5)
                            .color(theme::MUTED),
                    ).wrap());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(egui::Checkbox::without_text(&mut watch)).on_hover_cursor(egui::CursorIcon::PointingHand);
                });
            });
        });
        if watch != st.behavior_watch {
            let mut s2 = crate::settings::load();
            s2.behavior_watch = watch;
            let _ = crate::settings::save(&s2);
        }
        ui.add_space(20.0);

        if self.beh_alerts.is_empty() {
            ui.add_space(12.0);
            ui.vertical_centered(|ui| {
                if let Some(tex) = &self.logo {
                    paint_logo(ui, tex, 88.0);
                }
                ui.add_space(10.0);
                ui.label(RichText::new("Sin actividad sospechosa").size(17.0).color(theme::TEXT).strong());
                ui.add_space(4.0);
                ui.label(RichText::new("Si un programa intenta quedarse en el inicio o algo se comporta raro, aparecerá aquí.").size(13.0).color(theme::MUTED));
            });
            ui.add_space(24.0);
        } else {
            ui.label(RichText::new("Alertas").size(18.0).color(theme::TEXT).strong());
            ui.add_space(8.0);
            let mut act: Option<(usize, u8)> = None;
            let mut clear = false;
            let mut clear_all = false;
            let exp_id = egui::Id::new("beh_expanded");
            let mut expanded = ui.data(|d| d.get_temp::<bool>(exp_id)).unwrap_or(false);
            const BEH_SHOWN: usize = 6;
            let shown = if expanded { self.beh_alerts.len() } else { BEH_SHOWN.min(self.beh_alerts.len()) };
            let max_h = if expanded { 520.0 } else { f32::INFINITY };
            egui::ScrollArea::vertical().id_salt("beh_list_scroll").max_height(max_h).auto_shrink([false, true]).show(ui, |ui| {
            theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for (i, a) in self.beh_alerts.iter().enumerate().take(shown) {
                    if i > 0 {
                        let y = ui.cursor().top();
                        let r = ui.max_rect();
                        ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                    }
                    let (icon, kind_label) = match &a.ev.kind {
                        Kind::Autostart(_) => (ico::ROCKET_LAUNCH, "Inicio de Windows"),
                        Kind::Task(_) => (ico::CALENDAR_CHECK, "Tarea programada"),
                        Kind::Service(..) => (ico::GEAR_SIX, "Servicio"),
                        Kind::Script(_) => (ico::FILE_CODE, "Script en Temp"),
                        Kind::Process { .. } => (ico::TERMINAL_WINDOW, "Proceso"),
                    };
                    let (chip, col) = match a.status {
                        0 => ("Pendiente", theme::AMBER),
                        1 => ("Permitido", theme::DIM),
                        2 => ("Bloqueado", theme::GREEN),
                        3 => ("En cuarentena", theme::GREEN),
                        _ => ("Aplicando…", theme::ACCENT),
                    };
                    let can_quar = matches!(a.ev.kind, Kind::Process { .. } | Kind::Script(_) | Kind::Autostart(_));
                    let can_block = !matches!(a.ev.kind, Kind::Script(_));
                    Frame::new().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(icon).size(22.0).color(if a.status == 0 { theme::AMBER } else { theme::MUTED }));
                            ui.add_space(6.0);
                            let right_w = if a.status == 0 { 280.0 } else { 20.0 };
                            let tw = (ui.available_width() - right_w).max(160.0);
                            ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.set_max_width(tw);
                                ui.add(egui::Label::new(RichText::new(&a.ev.title).size(14.5).color(theme::TEXT).strong()).truncate());
                                ui.add(egui::Label::new(RichText::new(&a.ev.detail).size(12.0).color(theme::MUTED)).truncate())
                                    .on_hover_text(&a.ev.detail);
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    severity_tag(ui, kind_label, theme::ACCENT);
                                    ui.add_space(4.0);
                                    status_chip(ui, chip, col);
                                    ui.label(RichText::new("·").size(12.5).color(theme::DIM));
                                    if a.count > 1 {
                                        ui.label(RichText::new(format!("{} veces · última {}", a.count, relative_when(&a.last))).size(12.5).color(theme::MUTED));
                                    } else {
                                        ui.label(RichText::new(relative_when(&a.when)).size(12.5).color(theme::MUTED));
                                    }
                                });
                                if !a.note.is_empty() {
                                    let col = if a.status == 0 { theme::RED } else { theme::AMBER };
                                    ui.add(egui::Label::new(RichText::new(&a.note).size(12.0).color(col)).wrap());
                                }
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if a.status == 0 {
                                    if text_btn(ui, "Permitir", theme::MUTED) {
                                        act = Some((i, 1));
                                    }
                                    if can_quar && text_btn(ui, "Cuarentena", theme::RED) {
                                        act = Some((i, 3));
                                    }
                                    ui.add_space(4.0);
                                    if can_block && outline_btn(ui, "Bloquear") {
                                        act = Some((i, 2));
                                    }
                                } else if a.status == 4 {
                                    ui.add(egui::Spinner::new().size(16.0));
                                }
                            });
                        });
                    });
                }
            });
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if self.beh_alerts.len() > BEH_SHOWN {
                    let label = if expanded { "Ver menos".to_string() } else { format!("Ver todo ({})", self.beh_alerts.len()) };
                    if text_btn(ui, &label, theme::ACCENT) {
                        expanded = !expanded;
                    }
                }
                if self.beh_alerts.iter().any(|a| a.status != 0 && a.status != 4) && text_btn(ui, "Limpiar resueltas", theme::ACCENT) {
                    clear = true;
                }
                if text_btn(ui, "Descartar todo", theme::MUTED) {
                    clear_all = true;
                }
            });
            ui.data_mut(|d| d.insert_temp(exp_id, expanded));
            if clear_all {
                self.beh_alerts.retain(|a| a.status == 4);
            }
            if let Some((i, a)) = act {
                self.beh_action(i, a);
            }
            if clear {
                self.beh_alerts.retain(|a| a.status == 0 || a.status == 4);
            }
            ui.add_space(8.0);
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new(ico::INFO).size(13.0).color(theme::DIM));
            ui.add(egui::Label::new(
                RichText::new("Bloquear desactiva la entrada de inicio o cierra el proceso, y se puede revertir. La detección de inyección de código es básica: un bloqueo completo necesita un controlador del sistema firmado.")
                    .size(12.0)
                    .color(theme::DIM),
            ).wrap());
        });
    }

    // ---------------- Programas de inicio ----------------

    fn load_startup(&mut self) {
        if self.startup_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.startup_loaded = Some(Instant::now());
        let rows = Arc::clone(&self.startup_rows);
        let busy = Arc::clone(&self.startup_busy);
        let _ = std::thread::Builder::new().name("startup-list".into()).spawn(move || {
            let entries = crate::behavior::startup_programs();
            // Primero la lista (rápida), después firmas y editores.
            if let Ok(mut g) = rows.lock() {
                let old: Vec<StartupRow> = g.take().unwrap_or_default();
                *g = Some(
                    entries
                        .iter()
                        .map(|e| {
                            let sig = old.iter().find(|(o, _)| o.key() == e.key()).and_then(|(_, s)| s.clone());
                            (e.clone(), sig)
                        })
                        .collect(),
                );
            }
            let paths: Vec<PathBuf> = entries.iter().filter_map(|e| e.target.clone()).collect();
            let sigs = crate::behavior::signatures(&paths);
            if let Ok(mut g) = rows.lock() {
                *g = Some(
                    entries
                        .into_iter()
                        .map(|e| {
                            let s = e.target.as_ref().and_then(|t| sigs.get(&t.display().to_string().to_lowercase()).cloned());
                            (e, s)
                        })
                        .collect(),
                );
            }
            busy.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }

    fn ui_startup(&mut self, ui: &mut Ui) {
        use std::sync::atomic::Ordering as AO;
        if self.startup_loaded.map(|t| t.elapsed() > Duration::from_secs(90)).unwrap_or(true) {
            self.load_startup();
        }
        let busy = self.startup_busy.load(AO::SeqCst);
        if busy {
            ui.ctx().request_repaint_after(Duration::from_millis(400));
        }
        let rows: Vec<StartupRow> = self.startup_rows.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
        let active = rows.iter().filter(|(e, _)| e.enabled).count();
        let summary = if rows.is_empty() && busy {
            "Leyendo lo que arranca con Windows…".to_string()
        } else {
            format!("{} programa{} · {} activo{}", rows.len(), if rows.len() == 1 { "" } else { "s" }, active, if active == 1 { "" } else { "s" })
        };
        self.ui_page_title(ui, "Programas de inicio", &summary);

        let mut scan = false;
        let mut refresh = false;
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(RichText::new("Lo que arranca solo al encender el PC. Desactivar algo no lo desinstala y se puede volver a activar.").size(12.5).color(theme::MUTED)).wrap());
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if !self.busy() && !rows.is_empty() && outline_btn(ui, "Analizar todos") {
                scan = true;
            }
            ui.add_space(6.0);
            if busy {
                ui.add(egui::Spinner::new().size(16.0));
                ui.label(RichText::new("Revisando firmas…").size(12.5).color(theme::MUTED));
            } else if text_btn(ui, "Actualizar", theme::ACCENT) {
                refresh = true;
            }
        });
        if let Some(m) = self.startup_msg.lock().ok().and_then(|g| g.clone()) {
            ui.add_space(4.0);
            match m {
                Ok(t) => ui.label(RichText::new(format!("{}  {t}", ico::CHECK)).size(12.5).color(theme::GREEN)),
                Err(e) => ui.add(egui::Label::new(RichText::new(format!("{}  {e}", ico::WARNING)).size(12.5).color(theme::RED)).wrap()),
            };
        }
        ui.add_space(10.0);

        let mut toggle: Option<(crate::behavior::AutoEntry, bool)> = None;
        if rows.is_empty() && !busy {
            theme::card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new("No hay programas configurados para arrancar con Windows.").size(13.5).color(theme::MUTED));
            });
        } else {
            theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for (i, (e, sig)) in rows.iter().enumerate() {
                    if i > 0 {
                        let y = ui.cursor().top();
                        let r = ui.max_rect();
                        ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                    }
                    let (sig_txt, sig_col) = match sig.as_ref().map(|s| s.status.as_str()) {
                        None => ("Revisando…", theme::DIM),
                        Some("Valid") => ("Firmado", theme::GREEN),
                        Some("NotSigned") => ("Sin firma", theme::AMBER),
                        Some("Missing") => ("Archivo no encontrado", theme::AMBER),
                        Some(_) => ("Firma no válida", theme::RED),
                    };
                    let publisher = sig.as_ref().map(|s| s.publisher.clone()).filter(|p| !p.is_empty()).unwrap_or_else(|| "Editor desconocido".into());
                    Frame::new().inner_margin(Margin::symmetric(16, 11)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(file_icon(&e.target.as_ref().map(|t| t.display().to_string()).unwrap_or_default())).size(22.0).color(if e.enabled { theme::TEXT } else { theme::DIM }));
                            ui.add_space(6.0);
                            let tw = (ui.available_width() - 150.0).max(160.0);
                            ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.set_max_width(tw);
                                let name = e.name.trim_end_matches(".lnk").to_string();
                                ui.add(egui::Label::new(RichText::new(name).size(14.5).color(if e.enabled { theme::TEXT } else { theme::MUTED }).strong()).truncate());
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&publisher).size(12.5).color(theme::TEXT));
                                    ui.add_space(2.0);
                                    status_chip(ui, sig_txt, sig_col);
                                    ui.label(RichText::new("·").size(12.5).color(theme::DIM));
                                    ui.label(RichText::new(e.source.label()).size(12.5).color(theme::MUTED));
                                });
                                ui.add(egui::Label::new(RichText::new(&e.command).size(11.5).color(theme::DIM)).truncate())
                                    .on_hover_text(&e.command);
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if e.can_toggle() {
                                    let mut on = e.enabled;
                                    if toggle_switch(ui, &mut on).on_hover_text(if e.source.machine() { "Pide permiso de administrador" } else { "" }).changed() {
                                        toggle = Some((e.clone(), on));
                                    }
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(if e.enabled { "Activo" } else { "Desactivado" }).size(12.5).color(if e.enabled { theme::GREEN } else { theme::MUTED }));
                                } else {
                                    ui.label(RichText::new("Solo una vez").size(12.0).color(theme::DIM));
                                }
                            });
                        });
                    });
                }
            });
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(ico::INFO).size(13.0).color(theme::DIM));
            ui.add(egui::Label::new(
                RichText::new("\"Analizar todos\" revisa con el motor de Valkorguard cada programa de la lista. Las entradas de todos los usuarios piden permiso de administrador para cambiar.")
                    .size(12.0)
                    .color(theme::DIM),
            ).wrap());
        });

        if refresh {
            self.startup_loaded = None;
        }
        if scan {
            let mut targets: Vec<PathBuf> = rows
                .iter()
                .filter_map(|(e, s)| s.as_ref().and_then(|s| s.resolved.clone()).or_else(|| e.target.clone()))
                .filter(|p| p.is_file())
                .collect();
            targets.sort();
            targets.dedup();
            self.start_scan_targets(targets, "Análisis de programas de inicio", clam::ScanProfile::Standard);
            self.tab = Tab::Scan;
        }
        if let Some((e, on)) = toggle {
            let msg = Arc::clone(&self.startup_msg);
            let rows = Arc::clone(&self.startup_rows);
            // Cambio optimista en la lista; se relee al terminar.
            if let Ok(mut g) = rows.lock() {
                if let Some(v) = g.as_mut() {
                    for (x, _) in v.iter_mut() {
                        if x.key() == e.key() {
                            x.enabled = on;
                        }
                    }
                }
            }
            let _ = std::thread::Builder::new().name("startup-toggle".into()).spawn(move || {
                let r = crate::behavior::set_enabled(&e, on)
                    .map(|_| format!("{} {}", e.name.trim_end_matches(".lnk"), if on { "activado" } else { "desactivado" }));
                if let Err(err) = &r {
                    if let Ok(mut g) = rows.lock() {
                        if let Some(v) = g.as_mut() {
                            for (x, _) in v.iter_mut() {
                                if x.key() == e.key() {
                                    x.enabled = !on;
                                }
                            }
                        }
                    }
                    crate::applog(&format!("inicio: error al cambiar {}: {err}", e.name));
                } else {
                    crate::applog(&format!("inicio: {} {}", e.name, if on { "activado" } else { "desactivado" }));
                }
                if let Ok(mut g) = msg.lock() {
                    *g = Some(r);
                }
            });
        }
    }

    // ---------------- Anti-ransomware ----------------

    fn ransom_folders(&self) -> Vec<PathBuf> {
        let mut v = crate::ransomware::default_folders();
        if let Ok(g) = self.cfa.lock() {
            if let Some(st) = g.as_ref() {
                for f in &st.custom_folders {
                    let p = PathBuf::from(f);
                    if p.is_dir() && !v.iter().any(|x| x.as_os_str().eq_ignore_ascii_case(p.as_os_str())) {
                        v.push(p);
                    }
                }
            }
        }
        v
    }

    fn refresh_cfa(&mut self) {
        if self.cfa_busy.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        self.cfa_refreshed = Some(Instant::now());
        let cfa = Arc::clone(&self.cfa);
        let evs = Arc::clone(&self.cfa_events);
        let busy = Arc::clone(&self.cfa_busy);
        busy.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = std::thread::Builder::new().name("cfa-status".into()).spawn(move || {
            let st = crate::ransomware::read_status();
            if let Ok(mut g) = cfa.lock() {
                *g = Some(st);
            }
            let e = crate::ransomware::read_events(15);
            if let Ok(mut g) = evs.lock() {
                *g = e;
            }
            busy.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }

    fn cfa_apply(&mut self, change: crate::ransomware::Change, ok_msg: String) {
        if self.cfa_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let cfa = Arc::clone(&self.cfa);
        let evs = Arc::clone(&self.cfa_events);
        let busy = Arc::clone(&self.cfa_busy);
        let msg = Arc::clone(&self.cfa_msg);
        if let Ok(mut g) = msg.lock() {
            *g = None;
        }
        self.cfa_refreshed = Some(Instant::now());
        let _ = std::thread::Builder::new().name("cfa-apply".into()).spawn(move || {
            let r = crate::ransomware::apply_elevated(&change);
            let out = match r {
                Ok(apps) => {
                    if let Some(apps) = apps {
                        let mut st = crate::settings::load();
                        st.cfa_allowed_apps = apps;
                        let _ = crate::settings::save(&st);
                    }
                    crate::applog(&format!("anti-ransomware: {ok_msg}"));
                    Ok(ok_msg)
                }
                Err(e) => {
                    crate::applog(&format!("anti-ransomware: error: {e}"));
                    Err(e)
                }
            };
            if let Ok(mut g) = msg.lock() {
                *g = Some(out);
            }
            let st = crate::ransomware::read_status();
            if let Ok(mut g) = cfa.lock() {
                *g = Some(st);
            }
            let e = crate::ransomware::read_events(15);
            if let Ok(mut g) = evs.lock() {
                *g = e;
            }
            busy.store(false, std::sync::atomic::Ordering::SeqCst);
        });
    }

    fn poll_ransom(&mut self, ctx: &Context) {
        // Estado del Acceso controlado: al arrancar (con calma) y luego cada 10 min.
        let stale = self.cfa_refreshed.map(|t| t.elapsed() > Duration::from_secs(600)).unwrap_or(true);
        if stale && self.app_start.elapsed() > Duration::from_secs(8) {
            self.refresh_cfa();
        }
        if self.ransom_check.elapsed() > Duration::from_secs(3) {
            self.ransom_check = Instant::now();
            let want = self.protection_on && crate::settings::load().ransom_watch;
            let folders = if want { self.ransom_folders() } else { Vec::new() };
            let sig = folders.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("|");
            if sig != self.ransom_sig {
                self.ransom_sig = sig;
                self.ransom = None;
                if want && !folders.is_empty() {
                    match crate::ransomware::start(folders, ctx.clone()) {
                        Ok(m) => self.ransom = Some(m),
                        Err(e) => crate::applog(&format!("anti-ransomware: no se pudo iniciar: {e}")),
                    }
                }
            }
        }
        let mut alerts = Vec::new();
        if let Some(m) = &self.ransom {
            while let Ok(a) = m.rx.try_recv() {
                alerts.push(a);
            }
        }
        if let Some(a) = alerts.pop() {
            crate::applog(&format!("anti-ransomware: ALERTA {} en {}", a.reason, a.folder));
            self.push(&format!("POSIBLE RANSOMWARE: {} ({})", a.reason, a.folder));
            tray::toast(&format!("Posible ransomware: {}. Revisa Anti-ransomware.", a.reason.to_lowercase()));
            self.ransom_alert = Some((Local::now().to_rfc3339(), a));
            self.sync_tray();
        }
    }

    fn ui_ransomware(&mut self, ui: &mut Ui) {
        use crate::ransomware::Change;
        use std::sync::atomic::Ordering as AO;
        if self.cfa_refreshed.map(|t| t.elapsed() > Duration::from_secs(60)).unwrap_or(true) {
            self.refresh_cfa();
        }
        let busy = self.cfa_busy.load(AO::SeqCst);
        if busy {
            ui.ctx().request_repaint_after(Duration::from_millis(400));
        }
        let state = self.cfa.lock().ok().and_then(|g| g.clone());
        let events = self.cfa_events.lock().map(|g| g.clone()).unwrap_or_default();
        let msg = self.cfa_msg.lock().ok().and_then(|g| g.clone());
        let st = crate::settings::load();
        let folders_default = crate::ransomware::default_folders();
        let custom: Vec<String> = state.as_ref().map(|s| s.custom_folders.clone()).unwrap_or_default();
        let n_folders = folders_default.len() + custom.len();
        let on = state.as_ref().and_then(|s| s.mode) == Some(1);
        let audit = state.as_ref().and_then(|s| s.mode) == Some(2);
        let summary = match &state {
            None => "Consultando a Windows…".to_string(),
            Some(_) => format!(
                "Acceso controlado {} · {} carpetas protegidas",
                if on { "activado" } else if audit { "en modo auditoría" } else { "desactivado" },
                n_folders
            ),
        };
        self.ui_page_title(ui, "Anti-ransomware", &summary);

        // Alerta activa de la vigilancia.
        let mut dismiss = false;
        if let Some((when, a)) = &self.ransom_alert {
            Frame::new()
                .fill(theme::RED.gamma_multiply(0.10))
                .stroke(Stroke::new(1.0, theme::RED.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ico::WARNING_OCTAGON).size(24.0).color(theme::RED));
                        ui.add_space(6.0);
                        let tw = (ui.available_width() - 140.0).max(160.0);
                        ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_max_width(tw);
                            ui.label(RichText::new("Actividad sospechosa de ransomware").size(15.0).color(theme::TEXT).strong());
                            ui.add(egui::Label::new(RichText::new(format!("{} · {}", a.reason, relative_when(when))).size(12.5).color(theme::TEXT)).wrap());
                            ui.add(egui::Label::new(RichText::new(&a.folder).size(12.0).color(theme::MUTED)).truncate());
                            for f in a.sample.iter().take(3) {
                                ui.add(egui::Label::new(RichText::new(f).size(11.5).color(theme::DIM)).truncate());
                            }
                            ui.add_space(4.0);
                            ui.add(egui::Label::new(RichText::new("Si no reconoces esta actividad, desconecta el equipo de internet, no apagues el PC y ejecuta un análisis profundo.").size(12.0).color(theme::MUTED)).wrap());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if outline_btn(ui, "Ya lo revisé") {
                                dismiss = true;
                            }
                        });
                    });
                });
            ui.add_space(16.0);
        }
        if dismiss {
            self.ransom_alert = None;
            self.push("Alerta de ransomware revisada.");
            self.sync_tray();
        }

        // Acceso controlado a carpetas.
        let mut toggle: Option<bool> = None;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let (col, label) = match &state {
                    None => (theme::DIM, "Consultando…"),
                    Some(_) if on => (theme::GREEN, "Activado"),
                    Some(_) if audit => (theme::AMBER, "Solo auditoría"),
                    Some(_) => (theme::MUTED, "Desactivado"),
                };
                ui.label(RichText::new(ico::FOLDER_LOCK).size(26.0).color(if on { theme::GREEN } else { theme::MUTED }));
                ui.add_space(6.0);
                let tw = (ui.available_width() - 150.0).max(160.0);
                ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_max_width(tw);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Acceso controlado a carpetas").size(15.0).color(theme::TEXT).strong());
                        ui.add_space(6.0);
                        status_chip(ui, label, col);
                    });
                    ui.add(egui::Label::new(
                        RichText::new("Windows impide que programas desconocidos modifiquen tus carpetas protegidas. Es la barrera principal contra el ransomware.")
                            .size(12.5)
                            .color(theme::MUTED),
                    ).wrap());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if busy {
                        ui.add(egui::Spinner::new().size(18.0));
                    } else if let Some(s) = &state {
                        if s.mode.is_some() {
                            if on || audit {
                                if outline_btn(ui, "Desactivar") {
                                    toggle = Some(false);
                                }
                            } else if action_btn(ui, ico::SHIELD_CHECK, "Activar", true, true, Some(120.0)) {
                                toggle = Some(true);
                            }
                        }
                    }
                });
            });
            if let Some(s) = &state {
                let mut warn: Vec<String> = Vec::new();
                if !s.other_av.is_empty() {
                    warn.push(format!("Hay otro antivirus activo ({}). El Acceso controlado solo funciona con Windows Defender.", s.other_av.join(", ")));
                } else if !s.defender_active && s.mode.is_some() {
                    warn.push("Windows Defender no está activo como antivirus; el Acceso controlado podría no aplicarse.".into());
                }
                if s.policy {
                    warn.push("Una directiva de la organización controla este ajuste; puede que no se pueda cambiar desde aquí.".into());
                }
                if let Some(e) = &s.error {
                    warn.push(format!("No se pudo leer el estado: {e}"));
                }
                for w in warn {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(format!("{}  {w}", ico::WARNING)).size(12.5).color(theme::AMBER)).wrap());
                }
            }
            match &msg {
                Some(Ok(m)) => {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("{}  {m}", ico::CHECK)).size(12.5).color(theme::GREEN));
                }
                Some(Err(e)) => {
                    ui.add_space(6.0);
                    ui.add(egui::Label::new(RichText::new(format!("{}  {e}", ico::WARNING)).size(12.5).color(theme::RED)).wrap());
                }
                None => {}
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Los cambios piden permiso de administrador (Windows mostrará un aviso).").size(11.5).color(theme::DIM));
        });
        if let Some(v) = toggle {
            self.cfa_apply(Change::SetMode(v), if v { "Acceso controlado activado.".into() } else { "Acceso controlado desactivado.".into() });
        }
        ui.add_space(20.0);

        // Vigilancia de cambios masivos.
        let mut watch = st.ransom_watch;
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                let active = self.ransom.is_some();
                ui.label(RichText::new(ico::PULSE).size(26.0).color(if active { theme::GREEN } else { theme::MUTED }));
                ui.add_space(6.0);
                let tw = (ui.available_width() - 70.0).max(160.0);
                ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_max_width(tw);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Vigilancia de cambios masivos").size(15.0).color(theme::TEXT).strong());
                        ui.add_space(6.0);
                        if active {
                            status_chip(ui, "Vigilando", theme::GREEN);
                        } else if !self.protection_on {
                            status_chip(ui, "En pausa", theme::AMBER);
                        } else {
                            status_chip(ui, "Apagada", theme::MUTED);
                        }
                    });
                    ui.add(egui::Label::new(
                        RichText::new(format!(
                            "Avisa si {} o más archivos se modifican o renombran en menos de {} segundos, o si aparecen extensiones y notas de rescate típicas de ransomware.",
                            crate::ransomware::MASS_THRESHOLD,
                            crate::ransomware::WINDOW_SECS
                        ))
                        .size(12.5)
                        .color(theme::MUTED),
                    ).wrap());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(egui::Checkbox::without_text(&mut watch)).on_hover_cursor(egui::CursorIcon::PointingHand);
                });
            });
        });
        if watch != st.ransom_watch {
            let mut s2 = crate::settings::load();
            s2.ransom_watch = watch;
            let _ = crate::settings::save(&s2);
            self.ransom_check = Instant::now() - Duration::from_secs(10);
        }
        ui.add_space(20.0);

        // Carpetas protegidas.
        ui.horizontal(|ui| {
            ui.label(RichText::new("Carpetas protegidas").size(18.0).color(theme::TEXT).strong());
        });
        ui.add_space(8.0);
        let mut add_folder = false;
        let mut remove_folder: Option<String> = None;
        theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut rows: Vec<(String, String, bool)> = folders_default
                .iter()
                .map(|p| (p.display().to_string(), crate::ransomware::folder_label(p).to_string(), false))
                .collect();
            rows.extend(custom.iter().map(|c| (c.clone(), String::new(), true)));
            for (i, (path, label, removable)) in rows.iter().enumerate() {
                if i > 0 {
                    let y = ui.cursor().top();
                    let r = ui.max_rect();
                    ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                }
                Frame::new().inner_margin(Margin::symmetric(16, 9)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ico::FOLDER_SIMPLE).size(18.0).color(theme::MUTED));
                        ui.add_space(4.0);
                        let tw = (ui.available_width() - 110.0).max(120.0);
                        ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.set_max_width(tw);
                            if !label.is_empty() {
                                ui.label(RichText::new(label).size(13.5).color(theme::TEXT).strong());
                                ui.add_space(4.0);
                            }
                            ui.add(egui::Label::new(RichText::new(path).size(12.5).color(if label.is_empty() { theme::TEXT } else { theme::MUTED })).truncate());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if *removable {
                                if !busy && text_btn(ui, "Quitar", theme::RED) {
                                    remove_folder = Some(path.clone());
                                }
                            } else {
                                ui.label(RichText::new("Windows").size(11.5).color(theme::DIM));
                            }
                        });
                    });
                });
            }
            Frame::new().inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
                if !busy && outline_btn(ui, "Agregar carpeta") {
                    add_folder = true;
                }
            });
        });
        if add_folder {
            if let Some(d) = rfd::FileDialog::new().set_title("Carpeta a proteger contra ransomware").pick_folder() {
                let f = d.display().to_string();
                self.cfa_apply(Change::AddFolder(f.clone()), format!("Carpeta protegida: {f}"));
            }
        }
        if let Some(f) = remove_folder {
            self.cfa_apply(Change::RemoveFolder(f.clone()), format!("Carpeta quitada: {f}"));
        }
        ui.add_space(20.0);

        // Aplicaciones permitidas.
        ui.label(RichText::new("Aplicaciones permitidas").size(18.0).color(theme::TEXT).strong());
        ui.add_space(2.0);
        ui.label(RichText::new("Programas de confianza que sí pueden modificar las carpetas protegidas (juegos, editores, respaldos).").size(12.5).color(theme::MUTED));
        ui.add_space(8.0);
        let mut add_app = false;
        let mut remove_app: Option<String> = None;
        theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if st.cfa_allowed_apps.is_empty() {
                Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                    ui.label(RichText::new("Ninguna aplicación permitida.").size(13.0).color(theme::DIM));
                });
            }
            for (i, app) in st.cfa_allowed_apps.iter().enumerate() {
                if i > 0 {
                    let y = ui.cursor().top();
                    let r = ui.max_rect();
                    ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                }
                let pth = Path::new(app);
                let name = pth.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| app.clone());
                let folder = pth.parent().map(|p| p.display().to_string()).unwrap_or_default();
                Frame::new().inner_margin(Margin::symmetric(16, 9)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ico::APP_WINDOW).size(18.0).color(theme::MUTED));
                        ui.add_space(4.0);
                        let tw = (ui.available_width() - 90.0).max(120.0);
                        ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_max_width(tw);
                            ui.add(egui::Label::new(RichText::new(&name).size(13.5).color(theme::TEXT).strong()).truncate());
                            ui.add(egui::Label::new(RichText::new(&folder).size(12.0).color(theme::MUTED)).truncate());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if !busy && text_btn(ui, "Quitar", theme::RED) {
                                remove_app = Some(app.clone());
                            }
                        });
                    });
                });
            }
            Frame::new().inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
                if !busy && outline_btn(ui, "Permitir una aplicación") {
                    add_app = true;
                }
            });
        });
        if add_app {
            if let Some(f) = rfd::FileDialog::new().set_title("Aplicación permitida").add_filter("Programas", &["exe"]).pick_file() {
                let a = f.display().to_string();
                self.cfa_apply(Change::AddApp(a.clone()), format!("Aplicación permitida: {}", f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or(a)));
            }
        }
        if let Some(a) = remove_app {
            self.cfa_apply(Change::RemoveApp(a.clone()), "Aplicación quitada de la lista.".into());
        }
        ui.add_space(20.0);

        // Bloqueos recientes.
        ui.horizontal(|ui| {
            ui.label(RichText::new("Bloqueos recientes").size(18.0).color(theme::TEXT).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !busy && text_btn(ui, "Actualizar", theme::ACCENT) {
                    self.cfa_refreshed = None;
                }
            });
        });
        ui.add_space(8.0);
        theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if events.is_empty() {
                Frame::new().inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                    ui.label(RichText::new("Windows no ha bloqueado ningún cambio en las carpetas protegidas.").size(13.0).color(theme::DIM));
                });
            }
            for (i, e) in events.iter().enumerate() {
                if i > 0 {
                    let y = ui.cursor().top();
                    let r = ui.max_rect();
                    ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                }
                let pname = Path::new(&e.process).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| e.process.clone());
                Frame::new().inner_margin(Margin::symmetric(16, 9)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(ico::PROHIBIT).size(18.0).color(if e.audit { theme::AMBER } else { theme::RED }));
                        ui.add_space(4.0);
                        let tw = (ui.available_width() - 150.0).max(120.0);
                        ui.allocate_ui_with_layout(Vec2::new(tw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_max_width(tw);
                            ui.add(egui::Label::new(RichText::new(&pname).size(13.5).color(theme::TEXT).strong()).truncate())
                                .on_hover_text(&e.process);
                            ui.add(egui::Label::new(RichText::new(format!("Intentó modificar {}", e.target)).size(12.0).color(theme::MUTED)).truncate());
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(relative_when(&e.when)).size(12.0).color(theme::MUTED));
                            ui.add_space(6.0);
                            status_chip(ui, if e.audit { "Auditado" } else { "Bloqueado" }, if e.audit { theme::AMBER } else { theme::RED });
                        });
                    });
                });
            }
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(ico::INFO).size(13.0).color(theme::DIM));
            ui.add(egui::Label::new(
                RichText::new("Valkorguard usa el Acceso controlado a carpetas de Windows para bloquear y su propia vigilancia para avisarte. Ninguna protección reemplaza tener copias de seguridad.")
                    .size(12.0)
                    .color(theme::DIM),
            ).wrap());
        });
    }

    fn ui_quarantine(&mut self, ui: &mut Ui) {
        let total: u64 = self
            .quar
            .iter()
            .map(|q| {
                quarantine::quarantine_dir()
                    .join(&q.quar_file)
                    .metadata()
                    .map(|m| m.len())
                    .unwrap_or(0)
            })
            .sum();
        let n = self.quar.len();
        let summary = if n == 0 {
            String::new()
        } else {
            format!(
                "{} elemento{} aislado{} · {}",
                n,
                if n == 1 { "" } else { "s" },
                if n == 1 { "" } else { "s" },
                human_size(total)
            )
        };
        self.ui_page_title(ui, "Cuarentena", &summary);

        if self.quar.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                if let Some(tex) = &self.logo {
                    paint_logo(ui, tex, 96.0);
                }
                ui.add_space(12.0);
                ui.label(RichText::new("No hay nada en cuarentena").size(17.0).color(theme::TEXT).strong());
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Cuando Valkorguard aísle un archivo peligroso, lo verás aquí.")
                        .size(13.0)
                        .color(theme::MUTED),
                );
            });
            ui.add_space(32.0);
            quar_footer(ui);
            return;
        }

        // Barra de acciones en lote.
        self.quar_selected.retain(|id| self.quar.iter().any(|q| &q.id == id));
        let all = self.quar_selected.len() == n;
        let mut toggle_all = false;
        let mut bulk_delete = false;
        let mut bulk_restore = false;
        ui.horizontal(|ui| {
            let mut a = all;
            if ui.checkbox(&mut a, RichText::new("Seleccionar todo").size(13.5)).changed() {
                toggle_all = true;
            }
            let k = self.quar_selected.len();
            if k > 0 {
                ui.add_space(12.0);
                ui.label(RichText::new(format!("{k} seleccionado{}", if k == 1 { "" } else { "s" })).size(13.0).color(theme::MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if text_btn(ui, "Eliminar seleccionados", theme::RED) {
                        bulk_delete = true;
                    }
                    ui.add_space(8.0);
                    if outline_btn(ui, "Restaurar seleccionados") {
                        bulk_restore = true;
                    }
                });
            }
        });
        ui.add_space(8.0);

        let mut restore_ids: Vec<String> = Vec::new();
        let mut exclude_ids: Vec<String> = Vec::new();
        let mut delete_ids: Vec<String> = Vec::new();
        let mut toggles: Vec<String> = Vec::new();
        theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            for (idx, item) in self.quar.iter().enumerate() {
                if idx > 0 {
                    let y = ui.cursor().top();
                    let r = ui.max_rect();
                    ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                }
                let path = Path::new(&item.original_path);
                let name = path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| item.original_path.clone());
                let folder = path.parent().map(|p| p.display().to_string()).unwrap_or_default();
                let (threat, sev, sev_col) = friendly_threat(&item.virus_name);
                Frame::new().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let mut sel = self.quar_selected.contains(&item.id);
                        if ui.checkbox(&mut sel, "").changed() {
                            toggles.push(item.id.clone());
                        }
                        ui.label(RichText::new(file_icon(&name)).size(22.0).color(theme::MUTED));
                        ui.add_space(6.0);
                        let right_w = 330.0;
                        let text_w = (ui.available_width() - right_w).max(160.0);
                        ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            ui.set_max_width(text_w);
                            ui.add(egui::Label::new(RichText::new(&name).size(14.5).color(theme::TEXT).strong()).truncate());
                            ui.add(egui::Label::new(RichText::new(&folder).size(12.0).color(theme::MUTED)).truncate())
                                .on_hover_text(&item.original_path);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                severity_tag(ui, sev, sev_col);
                                ui.add_space(6.0);
                                ui.label(RichText::new(&threat).size(12.5).color(theme::TEXT));
                                ui.label(RichText::new("·").size(12.5).color(theme::DIM));
                                ui.label(RichText::new(relative_when(&item.quarantined_at)).size(12.5).color(theme::MUTED));
                            });
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if text_btn(ui, "Eliminar", theme::RED) {
                                delete_ids.push(item.id.clone());
                            }
                            ui.add_space(6.0);
                            if outline_btn(ui, "Restaurar") {
                                restore_ids.push(item.id.clone());
                            }
                            if text_btn(ui, "Restaurar y excluir", theme::TEXT) {
                                restore_ids.push(item.id.clone());
                                exclude_ids.push(item.id.clone());
                            }
                        });
                    });
                });
            }
        });
        ui.add_space(12.0);
        quar_footer(ui);

        if toggle_all {
            if all {
                self.quar_selected.clear();
            } else {
                self.quar_selected = self.quar.iter().map(|q| q.id.clone()).collect();
            }
        }
        for id in toggles {
            if !self.quar_selected.remove(&id) {
                self.quar_selected.insert(id);
            }
        }
        if bulk_restore {
            restore_ids.extend(self.quar_selected.iter().cloned());
        }
        if bulk_delete {
            self.confirm = Some(Confirm::DeleteQuarMany(self.quar_selected.iter().cloned().collect()));
        }
        if !restore_ids.is_empty() {
            for id in restore_ids {
                if let Some(item) = self.quar.iter().find(|i| i.id == id).cloned() {
                    match quarantine::restore(&item) {
                        Ok(path) => {
                            self.push(&format!("Restaurado en {}", path.display()));
                            quarantine::add_ignored(&item.original_path);
                            if exclude_ids.contains(&id) {
                                self.add_exclusion(&item.original_path);
                            }
                        }
                        Err(e) => self.last_error = Some(e),
                    }
                }
                self.quar_selected.remove(&id);
            }
            self.quar = quarantine::load_index();
        }
        if let Some(id) = delete_ids.pop() {
            self.confirm = Some(Confirm::DeleteQuar(id));
        }
    }

    fn ui_report_page(&mut self, ui: &mut Ui) {
        let Some(rep) = self.report.clone() else {
            self.tab = Tab::Scan;
            return;
        };
        let mut rep_restore: Option<String> = None;
        let mut rep_delete: Option<String> = None;
        let mut rescan = false;
        if link_btn(ui, &format!("{}  Volver", ico::ARROW_LEFT)) {
            self.tab = self.report_back;
        }
        ui.add_space(8.0);
        let sub = if rep.ended != "—" { format!("Terminado {}", rep.ended) } else { String::new() };
        self.ui_page_title(ui, "Informe del análisis", &sub);

        // Estado
        let (icon, title, desc, color) = if rep.cancelled {
            (
                ico::WARNING_CIRCLE,
                "Escaneo cancelado".to_string(),
                if rep.scanned == 0 {
                    "Se canceló mientras se preparaba el motor, así que no alcanzó a revisar archivos. Tu PC no quedó revisado.".to_string()
                } else {
                    "Tu PC no quedó revisado por completo. Vuelve a escanear cuando puedas.".to_string()
                },
                theme::AMBER,
            )
        } else if rep.infected > 0 {
            let n = rep.infected;
            (
                ico::WARNING,
                format!("{n} amenaza{} encontrada{}", if n == 1 { "" } else { "s" }, if n == 1 { "" } else { "s" }),
                "Abajo ves qué se hizo con cada archivo.".to_string(),
                theme::RED,
            )
        } else if rep.scanned == 0 {
            (
                ico::WARNING_CIRCLE,
                "No se revisó ningún archivo".to_string(),
                "Comprueba que la carpeta exista y que tengas permiso para leerla.".to_string(),
                theme::AMBER,
            )
        } else {
            (ico::CHECK_CIRCLE, "Sin amenazas".to_string(), "Todo lo revisado está limpio.".to_string(), theme::GREEN)
        };
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                if rep.cancelled {
                    if let Some(tex) = &self.sad {
                        paint_logo(ui, tex, 64.0);
                    }
                } else {
                    ui.label(RichText::new(icon).size(34.0).color(color));
                }
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new(&title).size(19.0).color(color).strong());
                    ui.add(egui::Label::new(RichText::new(&desc).size(13.5).color(theme::MUTED)).wrap());
                    if rep.cancelled {
                        ui.add_space(8.0);
                        if plain_btn(ui, "Volver a escanear", true, !self.busy()) {
                            rescan = true;
                        }
                    }
                });
            });
        });
        ui.add_space(12.0);

        // Datos
        theme::card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.columns(4, |cols| {
                let cells = [
                    ("Archivos revisados", format_number(rep.scanned)),
                    ("Amenazas", format_number(rep.infected)),
                    ("Duración", rep.duration.clone()),
                    ("Datos leídos", rep.data.clone()),
                ];
                for (k, (label, val)) in cells.iter().enumerate() {
                    cols[k].label(RichText::new(*label).size(12.0).color(theme::MUTED));
                    cols[k].label(RichText::new(val).size(17.0).color(theme::TEXT).strong());
                }
            });
        });
        ui.add_space(12.0);

        // Qué se analizó
        if !rep.targets.is_empty() {
            let deep = rep.targets.iter().any(|t| t.len() <= 3 && t.ends_with(":\\"));
            let kind = if deep {
                "Análisis profundo"
            } else if rep.targets.len() == 1 {
                "Carpeta"
            } else {
                "Análisis rápido"
            };
            let n = rep.targets.len();
            egui::CollapsingHeader::new(
                RichText::new(format!("Qué se analizó · {kind} · {n} ubicaci{}", if n == 1 { "ón" } else { "ones" }))
                    .size(14.0)
                    .color(theme::TEXT),
            )
            .id_salt("rep-targets")
            .default_open(false)
            .show(ui, |ui| {
                for t in &rep.targets {
                    ui.add(egui::Label::new(RichText::new(t).size(12.5).color(theme::MUTED)).wrap());
                }
            });
            ui.add_space(12.0);
        }

        // Amenazas
        if !rep.threats.is_empty() {
            ui.label(RichText::new("Amenazas").size(15.0).color(theme::TEXT).strong());
            ui.add_space(6.0);
            theme::card().inner_margin(Margin::symmetric(0, 4)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                for (idx, t) in rep.threats.iter().enumerate() {
                    if idx > 0 {
                        let y = ui.cursor().top();
                        let r = ui.max_rect();
                        ui.painter().hline((r.left() + 16.0)..=(r.right() - 16.0), y, Stroke::new(1.0, theme::CARD_BORDER));
                    }
                    let q = self.quar.iter().find(|i| i.original_path.eq_ignore_ascii_case(&t.path)).cloned();
                    let p = Path::new(&t.path);
                    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| t.path.clone());
                    let folder = p.parent().map(|x| x.display().to_string()).unwrap_or_default();
                    let (threat, sev, sev_col) = friendly_threat(&t.virus);
                    Frame::new().inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(file_icon(&name)).size(22.0).color(theme::MUTED));
                            ui.add_space(6.0);
                            let text_w = (ui.available_width() - 240.0).max(160.0);
                            ui.allocate_ui_with_layout(Vec2::new(text_w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.set_max_width(text_w);
                                ui.add(egui::Label::new(RichText::new(&name).size(14.5).color(theme::TEXT).strong()).truncate());
                                ui.add(egui::Label::new(RichText::new(&folder).size(12.0).color(theme::MUTED)).truncate());
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    severity_tag(ui, sev, sev_col);
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(&threat).size(12.5).color(theme::TEXT));
                                });
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if let Some(item) = &q {
                                    if text_btn(ui, "Eliminar", theme::RED) {
                                        rep_delete = Some(item.id.clone());
                                    }
                                    if outline_btn(ui, "Restaurar") {
                                        rep_restore = Some(item.id.clone());
                                    }
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(format!("{}  En cuarentena", ico::SHIELD_CHECK)).size(12.5).color(theme::GREEN));
                                } else if !p.exists() {
                                    ui.label(RichText::new("Ya no está en el equipo").size(12.5).color(theme::MUTED));
                                } else {
                                    ui.label(RichText::new("Pendiente · revisar en Amenazas").size(12.5).color(theme::AMBER));
                                }
                            });
                        });
                    });
                }
            });
            ui.add_space(12.0);
        }

        // Enlaces secundarios
        ui.horizontal(|ui| {
            if link_btn(ui, &format!("{}  Abrir archivo del informe", ico::FILE_TEXT)) {
                open_file(&PathBuf::from(&rep.path));
            }
        });
        ui.add_space(6.0);
        egui::CollapsingHeader::new(RichText::new("Registro técnico").size(12.5).color(theme::DIM))
            .id_salt("rep-raw")
            .show(ui, |ui| {
                let lines: Vec<&str> = rep.raw.lines().collect();
                let skip = lines.len().saturating_sub(200);
                ui.add(
                    egui::Label::new(
                        RichText::new(lines[skip..].join("\n")).size(11.5).color(theme::DIM).family(FontFamily::Monospace),
                    )
                    .wrap(),
                );
            });

        if rescan {
            if self.last_deep {
                self.start_deep_scan();
            } else {
                self.start_quick_scan();
            }
            self.tab = Tab::Scan;
        }
        if let Some(id) = rep_restore {
            if let Some(item) = self.quar.iter().find(|i| i.id == id).cloned() {
                match quarantine::restore(&item) {
                    Ok(path) => {
                        self.push(&format!("Restaurado en {}", path.display()));
                        quarantine::add_ignored(&item.original_path);
                    }
                    Err(e) => self.last_error = Some(e),
                }
                self.quar = quarantine::load_index();
            }
        }
        if let Some(id) = rep_delete {
            self.confirm = Some(Confirm::DeleteQuar(id));
        }
    }

    fn ui_confirm(&mut self, ctx: &Context) {
        let Some(kind) = &self.confirm else { return };
        let (title, body) = match kind {
            Confirm::DeleteThreat(i) => {
                let p = self
                    .pending
                    .get(*i)
                    .map(|t| t.threat.path.as_str())
                    .unwrap_or("");
                (
                    "Eliminar archivo".to_string(),
                    format!("Se va a eliminar de forma permanente:\n\n{p}\n\nEsto no se puede deshacer."),
                )
            }
            Confirm::QuarAll => (
                "Poner todo en cuarentena".into(),
                format!(
                    "Se van a aislar {} archivo(s) en la cuarentena. Podrás restaurarlos después.",
                    self.open_count()
                ),
            ),
            Confirm::DeleteQuar(_) => (
                "Eliminar definitivamente".into(),
                "El archivo se eliminará de la cuarentena para siempre y no se podrá restaurar.".into(),
            ),
            Confirm::DeleteQuarMany(ids) => (
                "Eliminar seleccionados".into(),
                format!("Se eliminarán {} archivo(s) de la cuarentena para siempre. No se podrán restaurar.", ids.len()),
            ),
        };

        let mut do_ok = false;
        let mut do_cancel = false;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.label(RichText::new(body).size(14.0).color(theme::TEXT));
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if small_btn(ui, ico::X, "Cancelar", theme::BTN, theme::TEXT) {
                        do_cancel = true;
                    }
                    if small_btn(ui, ico::CHECK, "Confirmar", theme::RED, Color32::WHITE) {
                        do_ok = true;
                    }
                });
            });
        if do_cancel {
            self.confirm = None;
        } else if do_ok {
            match self.confirm.take() {
                Some(Confirm::DeleteThreat(i)) => self.delete_threat(i),
                Some(Confirm::QuarAll) => self.quarantine_all(),
                Some(Confirm::DeleteQuarMany(ids)) => {
                    let mut ok = 0;
                    for id in &ids {
                        if let Some(item) = self.quar.iter().find(|i| &i.id == id).cloned() {
                            match quarantine::delete_quarantined(&item) {
                                Ok(()) => ok += 1,
                                Err(e) => self.last_error = Some(e),
                            }
                        }
                        self.quar_selected.remove(id);
                    }
                    self.push(&format!("{ok} archivo(s) eliminados de la cuarentena."));
                    self.quar = quarantine::load_index();
                }
                Some(Confirm::DeleteQuar(id)) => {
                    if let Some(item) = self.quar.iter().find(|i| i.id == id).cloned() {
                        match quarantine::delete_quarantined(&item) {
                            Ok(()) => self.push("Eliminado de la cuarentena."),
                            Err(e) => self.last_error = Some(e),
                        }
                        self.quar = quarantine::load_index();
                    }
                }
                None => {}
            }
        }
    }
}

fn load_scared(ctx: &Context) -> TextureHandle {
    let image = ColorImage::from_rgba_unmultiplied([256, 256], SCARED_RGBA);
    ctx.load_texture("valkorguard-scared", image, TextureOptions::LINEAR)
}

fn load_sad(ctx: &Context) -> TextureHandle {
    let image = ColorImage::from_rgba_unmultiplied([256, 256], SAD_RGBA);
    ctx.load_texture("valkorguard-sad", image, TextureOptions::LINEAR)
}

fn load_logo(ctx: &Context) -> TextureHandle {
    let image = ColorImage::from_rgba_unmultiplied([256, 256], LOGO_RGBA);
    ctx.load_texture("valkorguard-logo", image, TextureOptions::LINEAR)
}

/// "3 omitidos" o "3 omitidos (1 demasiado grande)".
fn omit_text(skipped: u64, large: u64) -> String {
    let base = if skipped == 1 { "1 omitido".to_string() } else { format!("{} omitidos", format_number(skipped)) };
    if large == 0 {
        base
    } else if large == 1 {
        format!("{base} (1 demasiado grande)")
    } else {
        format!("{base} ({} demasiado grandes)", format_number(large))
    }
}

fn activity_path() -> PathBuf {
    crate::clam::config_dir().join("activity.txt")
}

fn load_activity() -> Vec<String> {
    fs::read_to_string(activity_path())
        .ok()
        .map(|t| t.lines().map(|l| l.to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

fn persist_activity(lines: &[String]) {
    let _ = fs::create_dir_all(crate::clam::config_dir());
    let _ = fs::write(activity_path(), lines.join("
"));
}

fn load_pending(_info: &ClamInfo) -> Vec<PendingThreat> {
    let ignored = quarantine::load_ignored();
    threats_from_recent_logs()
        .into_iter()
        .filter(|t| !quarantine::is_quarantined(&t.path))
        .filter(|t| Path::new(&t.path).is_file())
        .filter(|t| !ignored.iter().any(|p| p.eq_ignore_ascii_case(&t.path)))
        .map(|t| PendingThreat {
            threat: t,
            status: ThreatStatus::Open,
            found_at: Local::now().to_rfc3339(),
        })
        .collect()
}

/// Fecha corta para la bandeja: "hoy 09:00", "ayer 21:30" o "28/11 09:00".
fn short_when(d: chrono::DateTime<Local>) -> String {
    let today = Local::now().date_naive();
    let day = d.date_naive();
    let hm = d.format("%H:%M");
    if day == today {
        format!("hoy {hm}")
    } else if Some(day) == today.pred_opt() {
        format!("ayer {hm}")
    } else {
        format!("{} {hm}", d.format("%d/%m"))
    }
}

fn tray_status(info: &ClamInfo, pending: &[PendingThreat]) -> TrayStatus {
    if pending.iter().any(|p| p.status == ThreatStatus::Open) {
        return TrayStatus::Alert;
    }
    match info.health() {
        Health::Protected => TrayStatus::Ok,
        Health::Threats => TrayStatus::Ok,
        Health::Stale | Health::Ready => TrayStatus::Warn,
        Health::Missing => TrayStatus::Warn,
    }
}

fn action_btn(
    ui: &mut Ui,
    icon: &str,
    text: &str,
    primary: bool,
    enabled: bool,
    width: Option<f32>,
) -> bool {
    let height = 48.0;
    let w = width.unwrap_or_else(|| ui.available_width());
    let size = Vec2::new(w, height);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let hovered = resp.hovered() && enabled;
    let fill = if !enabled {
        theme::BTN_DISABLED
    } else if primary {
        if hovered {
            theme::ACCENT_HOVER
        } else {
            theme::ACCENT
        }
    } else if hovered {
        theme::BTN_HOVER
    } else {
        theme::BTN
    };
    let stroke = if !enabled {
        Stroke::new(1.0, theme::BTN_DISABLED_BORDER)
    } else if primary {
        Stroke::NONE
    } else {
        Stroke::new(1.0, if hovered { theme::ACCENT } else { theme::BTN_BORDER })
    };
    let text_color = if !enabled {
        theme::TEXT_DISABLED
    } else if primary {
        theme::ACCENT_INK
    } else {
        theme::TEXT
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(6), fill);
    ui.painter()
        .rect_stroke(rect, CornerRadius::same(6), stroke, egui::StrokeKind::Inside);
    let label = format!("{icon}   {text}");
    let galley = ui.painter().layout_no_wrap(
        label,
        FontId::proportional(15.5),
        text_color,
    );
    let pos = rect.center() - galley.size() * 0.5;
    ui.painter().galley(pos, galley, text_color);
    if !enabled && resp.hovered() {
        resp.clone().on_hover_text("Disponible cuando termine el escaneo");
    }
    enabled && resp.clicked()
}

fn small_btn(ui: &mut Ui, icon: &str, text: &str, fill: Color32, fg: Color32) -> bool {
    let label = format!("{icon}  {text}");
    let galley = ui.painter().layout_no_wrap(
        label,
        FontId::proportional(13.5),
        fg,
    );
    let pad = Vec2::new(14.0, 8.0);
    let size = galley.size() + pad * 2.0;
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let fill = if resp.hovered() {
        fill.gamma_multiply(1.12)
    } else {
        fill
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(8), fill);
    let pos = rect.center() - galley.size() * 0.5;
    ui.painter().galley(pos, galley, fg);
    resp.clicked()
}

/// Botón pequeño del grupo inferior del menú (Novedades / Acerca de).
fn nav_mini(ui: &mut Ui, icon: &str, label: &str, active: bool, width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if active {
        ui.painter().rect_filled(rect, CornerRadius::same(6), Color32::from_rgb(0x19, 0x20, 0x2B));
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), theme::SIDEBAR_HOVER);
    }
    let color = if active || resp.hovered() { theme::TEXT } else { theme::MUTED };
    let galley = ui.painter().layout_no_wrap(format!("{icon}  {label}"), FontId::proportional(12.5), color);
    let pos = pos2(rect.center().x - galley.size().x * 0.5, rect.center().y - galley.size().y * 0.5);
    ui.painter().galley(pos, galley, color);
    resp.clicked()
}

fn nav_item_h(ui: &mut Ui, icon: &str, label: &str, active: bool, badge: Option<usize>, dot: Option<Color32>, height: f32, spin: bool) -> bool {
    nav_item_c(ui, icon, label, active, badge, dot, height, spin, false)
}

#[allow(clippy::too_many_arguments)]
fn nav_item_c(ui: &mut Ui, icon: &str, label: &str, active: bool, badge: Option<usize>, dot: Option<Color32>, height: f32, spin: bool, compact: bool) -> bool {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let hovered = resp.hovered();
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let painter = ui.painter();
    if active {
        painter.rect_filled(rect, CornerRadius::same(7), Color32::from_rgb(0x19, 0x20, 0x2B));
        let bar = Rect::from_min_max(
            pos2(rect.left(), rect.center().y - 9.0),
            pos2(rect.left() + 3.0, rect.center().y + 9.0),
        );
        painter.rect_filled(bar, CornerRadius::same(2), theme::ACCENT);
    } else if hovered {
        painter.rect_filled(rect, CornerRadius::same(7), theme::SIDEBAR_HOVER);
    }
    let text_col = if active || hovered { theme::TEXT } else { theme::MUTED };
    let icon_col = if active { theme::ACCENT_HOVER } else if hovered { theme::TEXT } else { theme::MUTED };
    let icon_x = if compact { rect.center().x } else { rect.left() + 24.0 };
    painter.text(
        pos2(icon_x, rect.center().y),
        egui::Align2::CENTER_CENTER,
        icon,
        FontId::proportional(17.0),
        icon_col,
    );
    if !compact {
        painter.text(
            pos2(rect.left() + 44.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            FontId::proportional(14.0),
            text_col,
        );
    } else {
        resp.clone().on_hover_text(label);
    }
    if spin {
        let t = ui.input(|i| i.time) as f32;
        let c = pos2(rect.right() - 18.0, rect.center().y);
        let a0 = t * 4.0;
        paint_arc(ui.painter(), c, 7.0, a0, a0 + std::f32::consts::TAU * 0.7, Stroke::new(2.0, theme::ACCENT));
    } else if let Some(n) = badge {
        let bg = ui.painter().layout_no_wrap(format!("{n}"), FontId::proportional(11.5), Color32::WHITE);
        let br = Rect::from_center_size(
            pos2(rect.right() - 20.0, rect.center().y),
            Vec2::new((bg.size().x + 12.0).max(20.0), 18.0),
        );
        ui.painter().rect_filled(br, CornerRadius::same(9), theme::RED);
        ui.painter().galley(br.center() - bg.size() * 0.5, bg, Color32::WHITE);
    } else if let Some(c) = dot {
        ui.painter().circle_filled(pos2(rect.right() - 18.0, rect.center().y), 3.5, c);
    }
    resp.clicked()
}

#[derive(Clone, Copy, PartialEq)]
enum Seg {
    Left,
    Right,
    Single,
}

fn seg_btn(ui: &mut Ui, icon: &str, text: &str, primary: bool, seg: Seg) -> bool {
    let label = if icon.is_empty() { text.to_string() } else { format!("{icon}  {text}") };
    let fg = if primary { Color32::WHITE } else { theme::TEXT };
    let galley = ui.painter().layout_no_wrap(label, FontId::proportional(14.5), fg);
    let size = Vec2::new(galley.size().x + 36.0, 40.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let hov = resp.hovered();
    let fill = match (primary, hov) {
        (true, false) => theme::ACCENT,
        (true, true) => theme::ACCENT_HOVER,
        (false, false) => theme::BTN,
        (false, true) => theme::BTN_HOVER,
    };
    let r = 6u8;
    let cr = match seg {
        Seg::Left => CornerRadius { nw: r, sw: r, ne: 0, se: 0 },
        Seg::Right => CornerRadius { nw: 0, sw: 0, ne: r, se: r },
        Seg::Single => CornerRadius::same(r),
    };
    ui.painter().rect_filled(rect, cr, fill);
    if !primary {
        ui.painter().rect_stroke(rect, cr, Stroke::new(1.0, theme::BTN_BORDER), egui::StrokeKind::Inside);
    }
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, fg);
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Enlace de texto en un rectángulo fijo, alineado a la derecha.
fn link_at(ui: &mut Ui, rect: Rect, text: &str) -> bool {
    let id = ui.id().with(("link_at", text, rect.min.x as i32, rect.min.y as i32));
    let resp = ui.interact(rect, id, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let col = if resp.hovered() { theme::ACCENT_HOVER } else { theme::ACCENT };
    ui.painter().text(pos2(rect.right(), rect.center().y), egui::Align2::RIGHT_CENTER, text, FontId::proportional(13.5), col);
    resp.clicked()
}

fn link_btn(ui: &mut Ui, text: &str) -> bool {
    let resp = ui.add(
        egui::Label::new(RichText::new(text).size(14.0).color(theme::ACCENT))
            .selectable(false)
            .sense(Sense::click()),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

fn divider(ui: &mut Ui) {
    let r = ui.available_rect_before_wrap();
    ui.painter().hline(r.x_range(), r.top(), Stroke::new(1.0, theme::CARD_BORDER));
    ui.add_space(1.0);
}

fn paint_logo(ui: &mut Ui, tex: &TextureHandle, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    ui.painter().circle_filled(
        c,
        size * 0.52,
        Color32::from_rgba_unmultiplied(230, 240, 255, 30),
    );
    ui.painter().image(
        tex.id(),
        rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
}

fn paint_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start: f32,
    end: f32,
    stroke: Stroke,
) {
    let span = (end - start).abs();
    if span < 0.02 {
        return;
    }
    let steps = ((span / 0.07) as usize).clamp(8, 96);
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = start + (end - start) * (i as f32 / steps as f32);
        pts.push(pos2(center.x + a.cos() * radius, center.y + a.sin() * radius));
    }
    painter.add(egui::Shape::line(pts, stroke));
}

fn protection_footer(info: &ClamInfo) -> String {
    if !info.installed {
        return "No se encontró el motor de análisis".into();
    }
    if let Some(dt) = info.sigs_updated {
        let when = format_when(dt).replace(" a las ", " ");
        if info.sigs_fresh {
            format!("Protección al día · firmas de {when}")
        } else {
            format!("Conviene actualizar las firmas · última vez {when}")
        }
    } else {
        "Protección lista · actualiza las firmas cuando puedas".into()
    }
}

fn is_raw_engine_line(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    l.contains("libclamav")
        || l.contains("clamscan")
        || l.contains("freshclam")
        || l.contains(": ok")
        || l.contains(" found")
        || l.contains("can't open")
        || l.contains("can't get file status")
        || l.contains("can't access file")
        || l.contains(": error")
        || l.contains("empty file")
        || l.starts_with("scanning ")
        || l.starts_with("scanned files")
        || l.starts_with("infected files")
        || l.starts_with("data scanned")
        || l.starts_with("time:")
        || l.contains("-----------")
}

fn file_kind(path: &Path, is_dir: bool) -> String {
    if is_dir {
        return "Carpeta".into();
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "txt" | "log" | "md" | "rtf" => "Documento de texto".into(),
        "pdf" => "PDF".into(),
        "doc" | "docx" | "odt" => "Documento".into(),
        "xls" | "xlsx" | "ods" | "csv" => "Hoja de cálculo".into(),
        "ppt" | "pptx" => "Presentación".into(),
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "bmp" | "svg" => "Imagen".into(),
        "mp3" | "wav" | "flac" | "m4a" => "Audio".into(),
        "mp4" | "mkv" | "avi" | "mov" | "webm" => "Video".into(),
        "zip" | "rar" | "7z" | "tar" | "gz" | "iso" => "Archivo comprimido".into(),
        "exe" | "msi" | "bat" | "cmd" | "com" => "Programa".into(),
        "dll" | "sys" => "Biblioteca del sistema".into(),
        "ps1" | "vbs" | "js" | "wsf" => "Script".into(),
        "" => "Archivo".into(),
        other => format!("Archivo .{other}"),
    }
}

fn fact_row(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).size(12.5).color(theme::DIM));
        ui.add_space(12.0);
        ui.add(
            egui::Label::new(
                RichText::new(value)
                    .size(12.5)
                    .color(theme::TEXT)
                    .family(if label == "SHA-256" {
                        FontFamily::Monospace
                    } else {
                        FontFamily::Proportional
                    }),
            )
            .wrap(),
        );
    });
    ui.add_space(4.0);
}

fn format_elapsed(d: Duration) -> String {
    let s = d.as_secs();
    if s < 60 {
        format!("{s}s")
    } else {
        format!("{}m {:02}s", s / 60, s % 60)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("…{t}")
    }
}

/// Foto del avance de un análisis, segura de compartir con otra ventana.
struct ScanSnap {
    seen: u64,
    total: u64,
    counting: bool,
    threats: u64,
    skipped: u64,
    current: String,
    finished: Option<bool>,
    /// Unidad USB que se está analizando (vacío si no es un análisis USB).
    usb: String,
}

impl ScanSnap {
    fn from(p: &crate::clam::ScanProgress) -> Self {
        use std::sync::atomic::Ordering;
        Self {
            seen: p.files_seen.load(Ordering::Relaxed),
            total: p.total_files.load(Ordering::Relaxed),
            counting: p.counting.load(Ordering::Relaxed),
            threats: p.threats.load(Ordering::Relaxed),
            skipped: p.skipped.load(Ordering::Relaxed),
            current: p.current_file.lock().map(|c| c.clone()).unwrap_or_default(),
            finished: p.finished.lock().ok().and_then(|f| f.map(|(_, c)| c)),
            usb: crate::usb::active().unwrap_or_default(),
        }
    }

    fn fraction(&self) -> Option<f32> {
        if self.finished.is_some() {
            return Some(1.0);
        }
        if self.counting || self.total == 0 {
            return None;
        }
        Some((self.seen as f32 / self.total as f32).clamp(0.0, 0.99))
    }

    fn headline(&self) -> String {
        if !self.usb.is_empty() {
            let l = crate::usb::short_letter(&self.usb);
            return match (self.finished, self.fraction()) {
                (Some(true), _) => format!("USB {l} · Análisis cancelado"),
                (Some(false), _) => format!("USB {l} · Análisis terminado"),
                (None, _) if self.seen == 0 && self.total == 0 && self.skipped == 0 => format!("Preparando USB {l}…"),
                (None, _) if self.seen == 0 => format!("Preparando USB {l} · {} archivos", format_number(self.total.max(self.skipped))),
                (None, Some(f)) => format!("Escaneando USB {l} · {}%", (f * 100.0).floor() as u32),
                (None, None) => format!("Escaneando USB {l}…"),
            };
        }
        match (self.finished, self.fraction()) {
            (Some(true), _) => "Análisis cancelado".into(),
            (Some(false), _) => "Análisis terminado".into(),
            (None, _) if self.seen == 0 && self.total == 0 && self.skipped == 0 => "Preparando el análisis…".into(),
            (None, _) if self.seen == 0 => format!("Preparando… {} archivos", format_number(self.total.max(self.skipped))),
            (None, Some(f)) => format!("Escaneando… {}%", (f * 100.0).floor() as u32),
            (None, None) => "Escaneando… calculando".into(),
        }
    }
}

fn when_future(d: chrono::DateTime<Local>) -> String {
    const MESES: [&str; 12] = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"];
    let today = Local::now().date_naive();
    let day = d.date_naive();
    let hm = d.format("%H:%M");
    if day == today {
        format!("hoy a las {hm}")
    } else if day == today + chrono::Duration::days(1) {
        format!("mañana a las {hm}")
    } else {
        let wd = crate::schedule::DAY_NAMES[day.weekday().num_days_from_monday() as usize].to_lowercase();
        format!("{wd} {} {} a las {hm}", day.day(), MESES[day.month0() as usize])
    }
}

fn human_size(b: u64) -> String {
    let f = b as f64;
    let s = if f >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} GB", f / 1024f64.powi(3))
    } else if f >= 1024.0 * 1024.0 {
        format!("{:.1} MB", f / 1024f64.powi(2))
    } else if f >= 1024.0 {
        format!("{:.1} KB", f / 1024.0)
    } else {
        format!("{b} B")
    };
    s.replace('.', ",")
}

fn paint_status_glow(painter: &eframe::egui::Painter, c: eframe::egui::Pos2, color: Color32) {
    for (r, a) in [(64.0, 4), (56.0, 6), (48.0, 8), (40.0, 11), (32.0, 14)] {
        painter.circle_filled(c, r, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a));
    }
}

fn ago_short(d: chrono::DateTime<Local>) -> String {
    let secs = (Local::now() - d).num_seconds().max(0);
    if secs < 90 {
        "ahora".into()
    } else if secs < 3600 {
        format!("{} min", secs / 60)
    } else if secs < 24 * 3600 {
        format!("{} h", secs / 3600)
    } else if secs < 48 * 3600 {
        d.format("%H:%M").to_string()
    } else {
        format!("{} d", secs / 86400)
    }
}

fn ago(d: chrono::DateTime<Local>) -> String {
    let secs = (Local::now() - d).num_seconds();
    if secs < 60 {
        "hace un momento".into()
    } else if secs < 3600 {
        format!("hace {} min", secs / 60)
    } else if secs < 86400 {
        let h = secs / 3600;
        format!("hace {h} hora{}", if h == 1 { "" } else { "s" })
    } else {
        short_when(d)
    }
}

fn strip_unofficial(s: &str) -> String {
    s.replace(".UNOFFICIAL", "").replace(" FOUND", "")
}

fn classify_activity(line: &str) -> (&'static str, Color32, String, String) {
    let line = line.trim();
    let (when, rest) = if line.len() >= 9 && line.as_bytes().get(2) == Some(&b':') && line.as_bytes().get(5) == Some(&b':') {
        let w = &line[..8];
        let r = line[8..].trim_start();
        (w.to_string(), r)
    } else {
        (String::new(), line)
    };
    let text = strip_unofficial(rest);
    let l = text.to_lowercase();
    let clean = l.contains("sin amenaza")
        || l.contains("correctamente")
        || l.contains("analizada")
        || (l.contains("terminado") && l.contains("sin amenaza"));
    let threat = (l.contains("amenaza") || l.contains("ransomware") || l.contains("infect"))
        && !l.contains("sin amenaza");
    let (icon, col) = if clean {
        (ico::CHECK_CIRCLE, theme::GREEN)
    } else if threat {
        (ico::WARNING, theme::RED)
    } else if l.contains("desactivado automáticamente") || l.contains("cancel") || l.contains("no se pudo") || l.contains("sin conexión") {
        (ico::WARNING, theme::AMBER)
    } else if l.contains("cuarentena") || l.contains("aisl") {
        (ico::LOCK_KEY, theme::ACCENT)
    } else if l.contains("usb") {
        (ico::USB, theme::ACCENT)
    } else if l.contains("descarga") {
        (ico::DOWNLOAD_SIMPLE, theme::GREEN)
    } else if l.contains("comportamiento") {
        (ico::EYE, theme::AMBER)
    } else if l.contains("análisis") || l.contains("analizando") || l.contains("iniciado") {
        (ico::MAGNIFYING_GLASS, theme::ACCENT)
    } else {
        (ico::CIRCLE, theme::DIM)
    };
    (icon, col, text, when)
}

fn relative_when(rfc: &str) -> String {
    let Ok(d) = chrono::DateTime::parse_from_rfc3339(rfc) else { return rfc.to_string() };
    let d = d.with_timezone(&Local);
    let secs = (Local::now() - d).num_seconds();
    if secs < 60 {
        "hace un momento".into()
    } else if secs < 3600 {
        format!("hace {} min", secs / 60)
    } else if secs < 6 * 3600 {
        let h = secs / 3600;
        format!("hace {h} hora{}", if h == 1 { "" } else { "s" })
    } else {
        format_when(d)
    }
}

/// Nombre de amenaza legible + etiqueta de gravedad (sin sufijos técnicos como .UNOFFICIAL).
fn friendly_threat(raw: &str) -> (String, &'static str, Color32) {
    if let Some(rule) = raw.trim().strip_prefix("YARA.") {
        return (format!("Detectado por reglas: {}", rule.replace('_', " ")), "Alta", theme::RED);
    }
    if let Some(fam) = raw.trim().strip_prefix("MalwareBazaar.") {
        return (format!("Malware conocido (MalwareBazaar): {}", fam.replace('_', " ")), "Alta", theme::RED);
    }
    let mut name = raw.trim().to_string();
    for suf in [".UNOFFICIAL", " FOUND"] {
        if let Some(x) = name.strip_suffix(suf) {
            name = x.to_string();
        }
    }
    let lower = name.to_lowercase();
    let parts: Vec<&str> = name.split(['.', '-', '/']).collect();
    let family = |k: &str| lower.contains(k);
    let (label, sev, col) = if family("eicar") || family("test") || family("prueba") {
        ("Archivo de prueba".to_string(), "Prueba", theme::ACCENT)
    } else if family("ransom") {
        ("Ransomware".to_string(), "Crítica", theme::RED)
    } else if family("trojan") || family("troyano") {
        ("Troyano".to_string(), "Alta", theme::RED)
    } else if family("worm") {
        ("Gusano".to_string(), "Alta", theme::RED)
    } else if family("backdoor") || family("rat") {
        ("Puerta trasera".to_string(), "Alta", theme::RED)
    } else if family("phish") || family("html.") {
        ("Phishing".to_string(), "Media", theme::AMBER)
    } else if family("pua") || family("adware") {
        ("Programa no deseado".to_string(), "Baja", theme::AMBER)
    } else if family("doc.") || family("xls.") || family("macro") {
        ("Documento con macros maliciosas".to_string(), "Media", theme::AMBER)
    } else if family("js.") || family("vbs") || family("powershell") || family("script") {
        ("Script malicioso".to_string(), "Media", theme::AMBER)
    } else if family("heuristic") || family("heur") {
        ("Comportamiento sospechoso".to_string(), "Media", theme::AMBER)
    } else {
        ("Malware".to_string(), "Alta", theme::RED)
    };
    // Conserva una pista corta de la familia (p. ej. "Troyano · Emotet").
    let hint = parts
        .iter()
        .rev()
        .find(|p| p.len() > 2 && p.chars().any(|c| c.is_alphabetic()) && !p.chars().all(|c| c.is_ascii_digit()))
        .map(|s| s.to_string())
        .filter(|h| !label.to_lowercase().contains(&h.to_lowercase()) && sev != "Prueba");
    match hint {
        Some(h) if label != "Malware" || !h.is_empty() => (format!("{label} · {h}"), sev, col),
        _ => (label, sev, col),
    }
}

fn severity_tag(ui: &mut Ui, text: &str, col: Color32) {
    Frame::new()
        .fill(col.gamma_multiply(0.18))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).color(col).strong());
        });
}

fn file_icon(name: &str) -> &'static str {
    let ext = Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
    match ext.as_str() {
        "exe" | "msi" | "dll" | "scr" | "com" => ico::APP_WINDOW,
        "zip" | "rar" | "7z" | "cab" | "gz" => ico::FILE_ZIP,
        "pdf" => ico::FILE_PDF,
        "doc" | "docx" | "docm" | "rtf" => ico::FILE_DOC,
        "xls" | "xlsx" | "xlsm" => ico::FILE_XLS,
        "js" | "vbs" | "ps1" | "bat" | "cmd" | "hta" => ico::FILE_CODE,
        "html" | "htm" => ico::FILE_HTML,
        "jpg" | "jpeg" | "png" | "gif" => ico::FILE_IMAGE,
        _ => ico::FILE,
    }
}

/// Botón secundario con borde (sobrio).
fn outline_btn(ui: &mut Ui, text: &str) -> bool {
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(13.0), theme::TEXT);
    let size = Vec2::new(galley.size().x + 24.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let stroke = if resp.hovered() { theme::MUTED } else { theme::CARD_BORDER.gamma_multiply(1.6) };
    if resp.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), theme::BTN);
    }
    ui.painter().rect_stroke(rect, CornerRadius::same(6), Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, theme::TEXT);
    resp.clicked()
}

/// Botón de texto discreto (p. ej. Eliminar en rojo suave).
fn text_btn(ui: &mut Ui, text: &str, col: Color32) -> bool {
    let c = col.gamma_multiply(0.85);
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(13.0), c);
    let size = Vec2::new(galley.size().x + 16.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter().rect_filled(rect, CornerRadius::same(6), col.gamma_multiply(0.12));
    }
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, c);
    resp.clicked()
}

fn threats_footer(ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(ico::INFO).size(13.0).color(theme::DIM));
        ui.add(egui::Label::new(
            RichText::new("Lo que se detecta va a cuarentena automáticamente (Ajustes → Al detectar una amenaza). Lo pendiente espera tu decisión.")
                .size(12.0)
                .color(theme::DIM),
        ).wrap());
    });
}

/// Pestaña de filtro sobria: texto y una línea de acento bajo la activa.
fn filter_tab(ui: &mut Ui, text: &str, selected: bool) -> bool {
    let col = if selected { theme::TEXT } else { theme::MUTED };
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(13.5), col);
    let size = Vec2::new(galley.size().x + 18.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        if !selected {
            ui.painter().rect_filled(rect, CornerRadius::same(6), theme::BTN);
        }
    }
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, col);
    if selected {
        let y = rect.bottom() - 1.0;
        ui.painter().hline((rect.left() + 6.0)..=(rect.right() - 6.0), y, Stroke::new(2.0, theme::ACCENT));
    }
    resp.clicked()
}

/// Interruptor sobrio (estilo Windows 11).
fn toggle_switch(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let size = Vec2::new(38.0, 20.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on { theme::ACCENT } else { theme::BTN };
    let stroke = if *on { theme::ACCENT } else { theme::MUTED };
    ui.painter().rect(rect, CornerRadius::same(10), bg, Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    let x = egui::lerp((rect.left() + 10.0)..=(rect.right() - 10.0), t);
    ui.painter().circle_filled(Pos2::new(x, rect.center().y), 6.0, if *on { theme::ACCENT_INK } else { theme::MUTED });
    resp
}

fn status_chip(ui: &mut Ui, text: &str, col: Color32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 3.5, col);
        ui.label(RichText::new(text).size(12.5).color(col));
    });
}

fn quar_footer(ui: &mut Ui) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(ico::LOCK_SIMPLE).size(13.0).color(theme::DIM));
        ui.add(egui::Label::new(
            RichText::new("Los archivos aislados se guardan cifrados en C:\\ProgramData\\Valkorguard\\cuarentena y no se pueden ejecutar.")
                .size(12.0)
                .color(theme::DIM),
        ).wrap());
    });
}

/// Fila con ✓ en una columna fija y el texto envuelto en el ancho restante.
fn check_item(ui: &mut Ui, text: &str) {
    let w = ui.available_width();
    ui.allocate_ui_with_layout(
        Vec2::new(w, 0.0),
        egui::Layout::left_to_right(egui::Align::Min),
        |ui| {
            ui.add_sized(
                [22.0, 20.0],
                egui::Label::new(RichText::new(ico::CHECK).size(14.0).color(theme::GREEN)),
            );
            let rest = (w - 30.0).max(80.0);
            ui.allocate_ui_with_layout(
                Vec2::new(rest, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_max_width(rest);
                    ui.add(egui::Label::new(RichText::new(text).size(14.0).color(theme::TEXT)).wrap());
                },
            );
        },
    );
    ui.add_space(4.0);
}

fn small_icon(ui: &mut Ui, icon: &str, hover: &str) -> bool {
    ui.add(
        egui::Label::new(RichText::new(icon).size(15.0).color(theme::MUTED))
            .selectable(false)
            .sense(Sense::click()),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .on_hover_text(hover)
        .clicked()
}

/// Tarjeta de avance. Devuelve (minimizar/ocultar, abrir, cancelar).
fn alpha_pill(ui: &mut Ui) {
    let col = theme::AMBER;
    let galley = ui.painter().layout_no_wrap("Alpha 1.0".to_string(), FontId::proportional(11.5), col.gamma_multiply(0.95));
    let size = Vec2::new(galley.size().x + 18.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(10), col.gamma_multiply(0.10));
    ui.painter().rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0, col.gamma_multiply(0.45)), egui::StrokeKind::Inside);
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, col);
}

fn usb_prompt_body(ui: &mut Ui, label: &str, can: bool, choice: &std::sync::atomic::AtomicU8) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(ico::USB).size(20.0).color(theme::ACCENT));
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.label(RichText::new("USB detectado").size(15.0).color(theme::TEXT).strong());
            ui.label(RichText::new(label).size(13.0).color(theme::MUTED));
        });
    });
    ui.add_space(12.0);
    ui.horizontal(|ui| {
        if plain_btn(ui, "Escanear", true, can) {
            choice.store(1, std::sync::atomic::Ordering::SeqCst);
        }
        ui.add_space(6.0);
        if plain_btn(ui, "Ignorar", false, true) {
            choice.store(2, std::sync::atomic::Ordering::SeqCst);
        }
    });
}

fn draw_scan_card(ui: &mut Ui, snap: &ScanSnap, in_app: bool) -> (bool, bool, bool) {
    let (mut hide, mut open, mut cancel) = (false, false, false);
    ui.horizontal(|ui| {
        ui.label(RichText::new(snap.headline()).size(15.0).color(theme::TEXT).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (icon, tip) = if in_app { (ico::MINUS, "Minimizar") } else { (ico::X, "Ocultar") };
            if small_icon(ui, icon, tip) {
                hide = true;
            }
        });
    });
    if !snap.usb.is_empty() {
        ui.label(RichText::new(format!("{}  {}", ico::USB, snap.usb)).size(12.5).color(theme::MUTED));
    }
    ui.add_space(8.0);
    let t = ui.input(|i| i.time) as f32;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    ui.painter().rect_filled(rect, 3.0, theme::CARD_BORDER);
    match snap.fraction() {
        Some(f) => {
            let mut r = rect;
            r.set_width((rect.width() * f).max(6.0));
            ui.painter().rect_filled(r, 3.0, theme::ACCENT);
        }
        None => {
            let w = rect.width() * 0.3;
            let x = rect.left() + (rect.width() + w) * (t * 0.5).fract() - w;
            let r = Rect::from_min_max(
                Pos2::new(x.max(rect.left()), rect.top()),
                Pos2::new((x + w).min(rect.right()), rect.bottom()),
            );
            ui.painter().rect_filled(r, 3.0, theme::ACCENT);
        }
    }
    ui.add_space(8.0);
    let mut counts = if snap.total > 0 && !snap.counting {
        format!("{} de {} archivos · {} amenazas", format_number(snap.seen), format_number(snap.total), snap.threats)
    } else if snap.counting && snap.total > 0 {
        format!("Preparando… {} archivos · {} amenazas", format_number(snap.total), snap.threats)
    } else {
        format!("{} archivos · {} amenazas", format_number(snap.seen), snap.threats)
    };
    if snap.skipped > 0 {
        counts.push_str(&format!(" · {} omitidos", format_number(snap.skipped)));
    }
    ui.label(RichText::new(counts).size(12.5).color(if snap.threats > 0 { theme::RED } else { theme::MUTED }));
    if !snap.current.is_empty() && snap.finished.is_none() {
        let cur: String = {
            let n = snap.current.chars().count();
            if n > 46 { format!("…{}", snap.current.chars().skip(n - 45).collect::<String>()) } else { snap.current.clone() }
        };
        ui.label(RichText::new(cur).size(12.0).color(theme::DIM));
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        if snap.finished.is_none() && link_btn(ui, "Cancelar") {
            cancel = true;
        }
        ui.add_space(14.0);
        if link_btn(ui, if in_app { "Ver en Inicio" } else { "Abrir Valkorguard" }) {
            open = true;
        }
    });
    (hide, open, cancel)
}

struct SelfTest {
    start: Instant,
    mark: Instant,
    last_frame: Instant,
    step: u32,
    cancel_req: Option<Instant>,
    max_gap_ms: u128,
    last_report: u64,
}

impl SelfTest {
    fn new() -> Self {
        let now = Instant::now();
        Self { start: now, mark: now, last_frame: now, step: 0, cancel_req: None, max_gap_ms: 0, last_report: u64::MAX }
    }
}

/// Devuelve al sistema la memoria que no se está usando (con la ventana oculta en la bandeja).
fn trim_memory() {
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32EmptyWorkingSet(h: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        K32EmptyWorkingSet(GetCurrentProcess());
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanChoice {
    Quick,
    Deep,
    Folder,
}

/// Fila de opción tipo radio: círculo, título y descripción alineados a la izquierda.
fn scan_option_row(ui: &mut Ui, selected: bool, title: &str, desc: &str) -> bool {
    let width = ui.available_width();
    let inner = ui.allocate_ui_with_layout(Vec2::new(width, 0.0), egui::Layout::left_to_right(egui::Align::Min), |ui| {
        ui.set_min_width(width);
        ui.add_space(4.0);
        let (r, _) = ui.allocate_exact_size(Vec2::new(24.0, 40.0), Sense::hover());
        let c = Pos2::new(r.center().x, r.top() + 22.0);
        ui.painter().circle_stroke(c, 8.0, Stroke::new(1.5, if selected { theme::ACCENT } else { theme::MUTED }));
        if selected {
            ui.painter().circle_filled(c, 4.0, theme::ACCENT);
        }
        ui.add_space(8.0);
        ui.vertical(|ui| {
            ui.add_space(12.0);
            ui.label(RichText::new(title).size(15.0).color(theme::TEXT).strong());
            ui.add_space(2.0);
            ui.add(egui::Label::new(RichText::new(desc).size(13.0).color(theme::MUTED)).wrap());
            ui.add_space(12.0);
        });
    });
    let resp = ui.interact(inner.response.rect, ui.id().with(("scan-opt", title)), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp.clicked()
}

/// Botón sin ícono: primario (acento) o secundario (sobrio).
fn plain_btn_tip(ui: &mut Ui, text: &str, primary: bool, enabled: bool, tip: &str) -> bool {
    let (clicked, resp) = plain_btn_r(ui, text, primary, enabled);
    resp.on_hover_text(tip);
    clicked
}

fn plain_btn(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> bool {
    plain_btn_r(ui, text, primary, enabled).0
}

fn short_ago(rfc: &str) -> String {
    let Ok(d) = chrono::DateTime::parse_from_rfc3339(rfc) else { return rfc.to_string() };
    let secs = (Local::now() - d.with_timezone(&Local)).num_seconds().max(0);
    if secs < 90 {
        "hace un momento".into()
    } else if secs < 3600 {
        format!("hace {} min", secs / 60)
    } else if secs < 48 * 3600 {
        format!("hace {} h", secs / 3600)
    } else {
        format!("hace {} d", secs / 86400)
    }
}

fn plain_btn_r(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> (bool, egui::Response) {
    let fg = if !enabled { theme::DIM } else if primary { Color32::WHITE } else { theme::TEXT };
    let galley = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(14.0), fg);
    let size = Vec2::new(galley.size().x + 40.0, 40.0);
    let (rect, resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    let hov = enabled && resp.hovered();
    let fill = match (primary && enabled, hov) {
        (true, false) => theme::ACCENT,
        (true, true) => theme::ACCENT_HOVER,
        (false, false) => theme::BTN,
        (false, true) => theme::BTN_HOVER,
    };
    ui.painter().rect_filled(rect, CornerRadius::same(6), fill);
    if !(primary && enabled) {
        ui.painter().rect_stroke(rect, CornerRadius::same(6), Stroke::new(1.0, theme::BTN_BORDER), egui::StrokeKind::Inside);
    }
    ui.painter().galley(rect.center() - galley.size() * 0.5, galley, fg);
    if hov {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    (enabled && resp.clicked(), resp)
}

/// Interruptor grande para el modo juego.
fn big_switch(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let size = Vec2::new(58.0, 32.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let t = ui.ctx().animate_bool(resp.id, *on);
    let bg = if *on { theme::ACCENT } else { theme::BTN };
    let stroke = if *on { theme::ACCENT } else { theme::BTN_BORDER };
    ui.painter().rect(rect, CornerRadius::same(16), bg, Stroke::new(1.0, stroke), egui::StrokeKind::Inside);
    let x = egui::lerp((rect.left() + 16.0)..=(rect.right() - 16.0), t);
    ui.painter().circle_filled(Pos2::new(x, rect.center().y), 11.0, if *on { theme::ACCENT_INK } else { theme::MUTED });
    resp
}

const FIELD_H: f32 = 36.0;

fn section_title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(17.0).color(theme::TEXT).strong());
    ui.add_space(10.0);
}

fn card_heading(ui: &mut Ui, icon: &str, text: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(RichText::new(icon).size(16.0).color(theme::ACCENT_HOVER));
        ui.label(RichText::new(text).size(15.0).color(theme::TEXT).strong());
    });
}

fn helper_text(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).size(12.5).color(theme::MUTED)).wrap());
}

/// Botón de formulario de 36 px de alto (misma altura que los campos de texto).
fn form_btn(ui: &mut Ui, icon: &str, text: &str, primary: bool, enabled: bool, width: f32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, FIELD_H), Sense::click());
    let hovered = resp.hovered() && enabled;
    if resp.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let fill = if !enabled {
        theme::BTN_DISABLED
    } else if primary {
        if hovered { theme::ACCENT_HOVER } else { theme::ACCENT }
    } else if hovered {
        theme::BTN_HOVER
    } else {
        theme::BTN
    };
    let stroke = if primary || !enabled { Stroke::NONE } else { Stroke::new(1.0, if hovered { theme::ACCENT } else { theme::BTN_BORDER }) };
    let fg = if !enabled { theme::TEXT_DISABLED } else if primary { theme::ACCENT_INK } else { theme::TEXT };
    ui.painter().rect(rect, CornerRadius::same(6), fill, stroke, egui::StrokeKind::Inside);
    let label = if icon.is_empty() { text.to_string() } else { format!("{icon}  {text}") };
    let g = ui.painter().layout_no_wrap(label, FontId::proportional(13.5), fg);
    ui.painter().galley(rect.center() - g.size() * 0.5, g, fg);
    enabled && resp.clicked()
}

/// Botón cuadrado solo con icono (36 px).
fn icon_btn(ui: &mut Ui, icon: &str, tip: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter().rect_filled(rect, CornerRadius::same(6), theme::BTN_HOVER);
    }
    let col = if resp.hovered() { theme::TEXT } else { theme::MUTED };
    ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, icon, FontId::proportional(17.0), col);
    resp.on_hover_text(tip).clicked()
}

/// Fila «etiqueta — deslizador a lo ancho — valor a la derecha».
fn slider_row(ui: &mut Ui, label: &str, value: &mut u32, range: std::ops::RangeInclusive<u32>, changed: &mut bool, fmt: impl Fn(u32) -> String) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        let lw = 120.0_f32.min(ui.available_width() * 0.3);
        ui.allocate_ui_with_layout(Vec2::new(lw, 22.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.label(RichText::new(label).size(13.0).color(theme::TEXT));
        });
        let vw = 36.0;
        let sw = (ui.available_width() - vw - 24.0).max(80.0);
        ui.spacing_mut().slider_width = sw;
        if ui.add(egui::Slider::new(value, range).show_value(false)).changed() {
            *changed = true;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(fmt(*value)).size(13.5).color(theme::TEXT).strong());
        });
    });
}
