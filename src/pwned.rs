//! Contraseñas y correos filtrados.
//!
//! - Contraseñas: API gratuita de «Pwned Passwords» (Have I Been Pwned) por rangos (k-anonimato). Solo se envían los
//!   5 primeros caracteres de la huella SHA-1; la contraseña nunca sale del equipo, ni se guarda, ni se registra.
//! - Correos: XposedOrNot (servicio abierto y gratuito, sin clave). Have I Been Pwned queda como segunda opción si
//!   el usuario pone su clave en Ajustes.
use crate::clam::CREATE_NO_WINDOW;
use std::process::{Command, Stdio};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Clone, Debug)]
pub struct Breach {
    pub name: String,
    pub date: String,
    pub data: String,
    pub records: u64,
}

fn curl() -> Command {
    let mut c = Command::new("curl.exe");
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

/// Devuelve (código HTTP, cuerpo).
fn get(url: &str, headers: &[(&str, &str)]) -> Result<(u16, String), String> {
    let mut c = curl();
    c.args(["-sS", "--connect-timeout", "6", "--max-time", "25", "-A", "Valkorguard", "-w", "\n%{http_code}"]);
    for (k, v) in headers {
        c.arg("-H").arg(format!("{k}: {v}"));
    }
    c.arg(url);
    let out = c.output().map_err(|_| "No se pudo usar la conexión a Internet.".to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or(("", "0"));
    let code: u16 = code.trim().parse().unwrap_or(0);
    if code == 0 {
        return Err("Sin conexión con el servicio. Revisa tu Internet e inténtalo de nuevo.".to_string());
    }
    Ok((code, body.to_string()))
}

// --- SHA-1 (solo para el k-anonimato de Pwned Passwords) --------------------------------------------------

fn sha1_hex(data: &[u8]) -> String {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    h.iter().map(|x| format!("{x:08X}")).collect()
}

/// ¿Cuántas veces apareció esta contraseña en filtraciones conocidas? (0 = no aparece)
pub fn password_count(password: &str) -> Result<u64, String> {
    let hash = sha1_hex(password.as_bytes());
    let (prefix, suffix) = hash.split_at(5);
    let (code, body) = get(&format!("https://api.pwnedpasswords.com/range/{prefix}"), &[("Add-Padding", "true")])?;
    if code != 200 {
        return Err(format!("El servicio respondió con un error ({code}). Inténtalo más tarde."));
    }
    for line in body.lines() {
        if let Some((s, n)) = line.trim().split_once(':') {
            if s.eq_ignore_ascii_case(suffix) {
                return Ok(n.trim().parse::<u64>().unwrap_or(0));
            }
        }
    }
    Ok(0)
}

fn urlenc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn valid_email(e: &str) -> bool {
    let e = e.trim();
    e.len() >= 5 && e.len() <= 254 && e.matches('@').count() == 1 && e.split('@').nth(1).map(|d| d.contains('.')).unwrap_or(false) && !e.contains(' ')
}

/// Correo en XposedOrNot (abierto, sin clave). Lista vacía = no aparece.
pub fn email_xon(email: &str) -> Result<Vec<Breach>, String> {
    let email = email.trim();
    if !valid_email(email) {
        return Err("Escribe un correo válido.".to_string());
    }
    let (code, body) = get(&format!("https://api.xposedornot.com/v1/breach-analytics?email={}", urlenc(email)), &[])?;
    if code == 404 {
        return Ok(Vec::new());
    }
    if code == 429 {
        return Err("Demasiadas consultas seguidas. Espera un minuto.".to_string());
    }
    if code != 200 {
        return Err(format!("El servicio respondió con un error ({code}). Inténtalo más tarde."));
    }
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|_| "Respuesta inesperada del servicio.".to_string())?;
    let mut out = Vec::new();
    if let Some(arr) = v.get("ExposedBreaches").and_then(|e| e.get("breaches_details")).and_then(|b| b.as_array()) {
        for b in arr {
            let name = b.get("breach").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if name.is_empty() {
                continue;
            }
            out.push(Breach {
                name,
                date: b.get("xposed_date").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                data: b.get("xposed_data").and_then(|x| x.as_str()).unwrap_or("").trim_matches(';').replace(';', ", "),
                records: b.get("xposed_records").and_then(|x| x.as_u64()).unwrap_or(0),
            });
        }
    }
    out.sort_by(|a, b| b.date.cmp(&a.date).then(a.name.cmp(&b.name)));
    Ok(out)
}

/// Correo en Have I Been Pwned (opcional, exige la clave de pago del usuario).
pub fn email_hibp(email: &str, key: &str) -> Result<Vec<Breach>, String> {
    let email = email.trim();
    if !valid_email(email) {
        return Err("Escribe un correo válido.".to_string());
    }
    let (code, body) = get(
        &format!("https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false", urlenc(email)),
        &[("hibp-api-key", key.trim())],
    )?;
    match code {
        404 => return Ok(Vec::new()),
        401 => return Err("La clave de Have I Been Pwned no es válida.".to_string()),
        429 => return Err("Demasiadas consultas seguidas. Espera un minuto.".to_string()),
        200 => {}
        c => return Err(format!("El servicio respondió con un error ({c}).")),
    }
    let v: serde_json::Value = serde_json::from_str(&body).map_err(|_| "Respuesta inesperada del servicio.".to_string())?;
    let mut out = Vec::new();
    for b in v.as_array().cloned().unwrap_or_default() {
        let data = b
            .get("DataClasses")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        out.push(Breach {
            name: b.get("Name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            date: b.get("BreachDate").and_then(|x| x.as_str()).unwrap_or("").chars().take(4).collect(),
            data,
            records: b.get("PwnCount").and_then(|x| x.as_u64()).unwrap_or(0),
        });
    }
    out.sort_by(|a, b| b.date.cmp(&a.date).then(a.name.cmp(&b.name)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha1_known() {
        assert_eq!(sha1_hex(b"password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(sha1_hex(b""), "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709");
    }
}
