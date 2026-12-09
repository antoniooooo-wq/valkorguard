# Third-party licenses — Valkorguard v1.0 beta

Valkorguard does **not** link, embed, or copy ClamAV / libclamav (GPLv2) source or crates such as clamav-rs. It only launches `clamscan.exe`, `freshclam.exe`, and optionally `clamd.exe` / `clamdscan.exe` as separate processes, or talks to clamd over a local TCP socket. The ClamAV engine must be installed independently. See https://www.clamav.net and the ClamAV GPLv2 license if you redistribute ClamAV itself.

Rust crates used by Valkorguard are permissively licensed (MIT and/or Apache-2.0), including:

- eframe / egui / emath / eprez — MIT OR Apache-2.0
- rfd — MIT
- serde, serde_json — MIT OR Apache-2.0
- chrono — MIT OR Apache-2.0
- tray-icon, muda — MIT OR Apache-2.0
- winrt-notification — MIT
- uuid — MIT OR Apache-2.0
- winreg — MIT
- winres (build) — MIT
- notify (file watcher, if enabled) — MIT OR Apache-2.0

Full texts are available from each crate's repository or crates.io. This file is a notice, not a complete reproduction of every license file.

## Additional detection layers (v1.2.7)

- **yara-x** (YARA engine in Rust, VirusTotal) — BSD-3-Clause. Linked as a crate. https://github.com/VirusTotal/yara-x
- **sha2** — MIT OR Apache-2.0.
- **Yara-Rules/rules** — GPL-2.0. Rule files are downloaded at run time (not bundled), filtered and compiled locally. https://github.com/Yara-Rules/rules
- **ReversingLabs YARA rules** — MIT, Copyright (c) 2020 ReversingLabs. Downloaded at run time, not bundled. https://github.com/reversinglabs/reversinglabs-yara-rules
- **MalwareBazaar** (abuse.ch) — hash data under CC0. Queried with the user's own free Auth-Key; the daily export is cached locally. https://bazaar.abuse.ch

## Datos y servicios de terceros (v1.2.8 beta)

- **Fabricantes de direcciones MAC** (`assets/oui.txt`): lista pública de asignaciones de la IEEE Registration Authority, en el formato recortado que publica el proyecto Wireshark (`manuf`, https://www.wireshark.org). Se incluye solo el prefijo y el nombre del fabricante.
- **XposedOrNot** (https://xposedornot.com): servicio abierto y gratuito de filtraciones de datos, usado para comprobar correos. Solo se envía el correo que el usuario escribe.
- **Have I Been Pwned – Pwned Passwords** (https://haveibeenpwned.com/API/v3#PwnedPasswords): consulta por rangos (k-anonimato); solo se envían 5 caracteres de la huella SHA-1. La comprobación de correos con Have I Been Pwned es opcional y exige una clave propia del usuario.
- **EFF Long Wordlist** (https://www.eff.org/dice): lista de 7776 palabras para frases de contraseña, CC BY 3.0 US, © Electronic Frontier Foundation. Incluida en `assets/eff_words.txt`.
- **DB-IP IP to Country Lite y DB-IP ASN Lite** (https://db-ip.com): CC BY 4.0. Se descargan desde db-ip.com y se actualizan cada mes; no se incluyen en el instalador. IP Geolocation by DB-IP.
- **Feodo Tracker** (abuse.ch), **Spamhaus DROP** (The Spamhaus Project) y **lista de nodos de salida de Tor** (The Tor Project): listas abiertas de IP, descargadas en tiempo de ejecución.
