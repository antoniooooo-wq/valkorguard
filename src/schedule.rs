//! Análisis programado: crea o actualiza una tarea del Programador de tareas de Windows
//! (sin permisos de administrador) que abre `Valkorguard.exe --scheduled-scan quick|deep`.
use crate::settings::{Freq, Schedule};
use chrono::{Datelike, Duration, Local, NaiveTime, TimeZone};
use std::process::Command;

pub const TASK_NAME: &str = "Valkorguard análisis programado";
/// Tarea antigua (creada con permisos de administrador por el instalador 1.1).
pub const LEGACY_TASK: &str = "Valkorguard escaneo diario";

const DAY_TAGS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
pub const DAY_NAMES: [&str; 7] = ["Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo"];
pub const DAY_SHORT: [&str; 7] = ["L", "M", "X", "J", "V", "S", "D"];

fn allowed(s: &Schedule, weekday0: usize) -> bool {
    match s.freq {
        Freq::Daily => true,
        Freq::Days => s.days[weekday0],
        Freq::Weekly => s.weekday as usize == weekday0,
    }
}

/// Próxima ejecución según los ajustes (None si está apagado o sin días).
pub fn next_run(s: &Schedule) -> Option<chrono::DateTime<Local>> {
    if !s.enabled {
        return None;
    }
    let now = Local::now();
    let t = NaiveTime::from_hms_opt(s.hour as u32 % 24, s.minute as u32 % 60, 0)?;
    for off in 0..=7 {
        let d = now.date_naive() + Duration::days(off);
        let wd = d.weekday().num_days_from_monday() as usize;
        if !allowed(s, wd) {
            continue;
        }
        if let Some(dt) = Local.from_local_datetime(&d.and_time(t)).earliest() {
            if dt > now {
                return Some(dt);
            }
        }
    }
    None
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn task_xml(s: &Schedule, exe: &str) -> String {
    let start = format!(
        "{}T{:02}:{:02}:00",
        Local::now().date_naive().format("%Y-%m-%d"),
        s.hour % 24,
        s.minute % 60
    );
    let sched = match s.freq {
        Freq::Daily => "<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>".to_string(),
        Freq::Days | Freq::Weekly => {
            let mut days = String::new();
            for i in 0..7 {
                if allowed(s, i) {
                    days.push_str(&format!("<{}/>", DAY_TAGS[i]));
                }
            }
            if days.is_empty() {
                days.push_str("<Monday/>");
            }
            format!("<ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek>{days}</DaysOfWeek></ScheduleByWeek>")
        }
    };
    let enabled = s.enabled && (s.freq != Freq::Days || s.days.iter().any(|d| *d));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Análisis programado de Valkorguard</Description></RegistrationInfo>
  <Triggers><CalendarTrigger><StartBoundary>{start}</StartBoundary><Enabled>true</Enabled>{sched}</CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>{catch}</StartWhenAvailable>
    <Enabled>{enabled}</Enabled>
    <ExecutionTimeLimit>PT12H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>--scheduled-scan {kind}</Arguments></Exec></Actions>
</Task>
"#,
        catch = s.catch_up,
        exe = esc(exe),
        kind = if s.deep { "deep" } else { "quick" },
    )
}

fn schtasks(args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("schtasks.exe");
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(crate::clam::CREATE_NO_WINDOW);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(text.trim().to_string())
    }
}

/// Crea o reemplaza la tarea. Devuelve un mensaje para el usuario.
pub fn apply(s: &Schedule) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| crate::clam::EXE_PATH.to_string());
    let xml = task_xml(s, &exe);
    let path = std::env::temp_dir().join("valkorguard-task.xml");
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    let p = path.display().to_string();
    let r = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &p, "/F"]);
    let _ = std::fs::remove_file(&path);
    r.map(|_| ()).map_err(|e| format!("No se pudo guardar el análisis programado: {e}"))
}

pub fn legacy_task_exists() -> bool {
    schtasks(&["/Query", "/TN", LEGACY_TASK]).is_ok()
}

/// Hora de la próxima ejecución según Windows (texto tal cual lo informa schtasks).
pub fn windows_next_run() -> Option<String> {
    let out = schtasks(&["/Query", "/TN", TASK_NAME, "/FO", "CSV", "/NH"]).ok()?;
    let line = out.lines().find(|l| !l.trim().is_empty())?;
    let cols: Vec<&str> = line.split("\",\"").collect();
    cols.get(1).map(|s| s.trim_matches('"').to_string())
}
