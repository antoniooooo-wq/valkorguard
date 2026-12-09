//! Teclado: caracteres con AltGr (@ # [ ] { } \ | ~ € …).
//!
//! En Windows, AltGr llega como Ctrl+Alt y egui descarta el texto cuando Ctrl está pulsado, así que en los campos de
//! texto no se podía escribir «@» con teclados como el latinoamericano o el español. Un gancho de mensajes recoge los
//! WM_CHAR de esas combinaciones y `raw_input_hook` los entrega a egui como texto. Ctrl+C, Ctrl+V, Ctrl+A, etc. no
//! se tocan: no producen caracteres imprimibles.
use std::sync::{Mutex, OnceLock};

static CTX: OnceLock<eframe::egui::Context> = OnceLock::new();

/// Para pedir un cuadro nuevo en cuanto llega un carácter.
pub fn set_ctx(ctx: eframe::egui::Context) {
    let _ = CTX.set(ctx);
}

static QUEUE: Mutex<Vec<char>> = Mutex::new(Vec::new());

/// Caracteres recogidos desde la última vez.
pub fn drain() -> Vec<char> {
    match QUEUE.lock() {
        Ok(mut q) => std::mem::take(&mut *q),
        Err(_) => Vec::new(),
    }
}

#[cfg(windows)]
pub fn install() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }
    extern "system" {
        fn SetWindowsHookExW(id: i32, f: unsafe extern "system" fn(i32, usize, isize) -> isize, module: isize, thread: u32) -> isize;
        fn CallNextHookEx(hook: isize, code: i32, wparam: usize, lparam: isize) -> isize;
        fn GetCurrentThreadId() -> u32;
        fn GetKeyState(vk: i32) -> i16;
    }
    unsafe extern "system" fn proc_(code: i32, wparam: usize, lparam: isize) -> isize {
        // PM_REMOVE = 1: el mensaje se está sacando de la cola.
        if code >= 0 && wparam == 1 && lparam != 0 {
            let m = &*(lparam as *const Msg);
            if m.message == 0x0102 {
                // WM_CHAR
                let ctrl = GetKeyState(0x11) < 0; // VK_CONTROL
                let alt = GetKeyState(0x12) < 0; // VK_MENU
                let altgr = GetKeyState(0xA5) < 0; // VK_RMENU
                if (ctrl && alt) || altgr {
                    if let Some(c) = char::from_u32(m.wparam as u32) {
                        if !c.is_control() {
                            if let Ok(mut q) = QUEUE.lock() {
                                if q.len() < 64 {
                                    q.push(c);
                                }
                            }
                            if let Some(ctx) = CTX.get() {
                                ctx.request_repaint();
                            }
                        }
                    }
                }
            }
        }
        CallNextHookEx(0, code, wparam, lparam)
    }
    unsafe {
        // WH_GETMESSAGE = 3, solo para el hilo de la interfaz.
        SetWindowsHookExW(3, proc_, 0, GetCurrentThreadId());
    }
}

#[cfg(not(windows))]
pub fn install() {}
