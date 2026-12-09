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
