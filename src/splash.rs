//! Pantalla de bienvenida ligera (Win32, sin eframe) al abrir desde el escritorio o el menú Inicio.
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicIsize, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

static HWND: AtomicIsize = AtomicIsize::new(0);
static ALPHA: AtomicI32 = AtomicI32::new(0);
static FADING_OUT: AtomicBool = AtomicBool::new(false);
static STARTED: OnceLock<Instant> = OnceLock::new();
static LOGO_BGRA: OnceLock<Vec<u8>> = OnceLock::new();

/// Tiempo mínimo que se ve la pantalla de bienvenida.
pub const MIN_MS: u64 = 5000;
/// Tope si la carga se alarga.
pub const MAX_MS: u64 = 10000;

const WM_TIMER: u32 = 0x0113;
const WS_EX_LAYERED: u32 = 0x0008_0000;
const LWA_ALPHA: u32 = 2;
const TIMER_ID: usize = 1;

/// Milisegundos desde que se mostró.
pub fn elapsed_ms() -> u64 {
    STARTED.get().map(|t| t.elapsed().as_millis() as u64).unwrap_or(u64::MAX)
}

const WM_PAINT: u32 = 0x000F;
const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_NCCALCSIZE: u32 = 0x0083;
const WS_POPUP: u32 = 0x8000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
const WS_EX_TOPMOST: u32 = 0x0000_0008;
const SW_SHOW: i32 = 5;
const DT_CENTER: u32 = 0x0000_0001;
const DT_SINGLELINE: u32 = 0x0000_0020;
const DT_NOPREFIX: u32 = 0x0000_0800;
const TRANSPARENT: i32 = 1;
const SRCCOPY: u32 = 0x00CC_0020;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const LOGPIXELSX: i32 = 88;
const COLOR_WINDOW: i32 = 5;

#[repr(C)]
struct WndClassW {
    style: u32,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    h_br_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

#[repr(C)]
struct Point { x: i32, y: i32 }

#[repr(C)]
struct Rect { left: i32, top: i32, right: i32, bottom: i32 }

#[repr(C)]
struct PaintStruct {
    hdc: isize,
    erase: i32,
    rc: Rect,
    restore: i32,
    inc_update: i32,
    rgb: [u8; 32],
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_pels: i32,
    y_pels: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    hdr: BitmapInfoHeader,
    colors: [u32; 1],
}

#[repr(C)]
struct Msg {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: Point,
}

#[link(name = "user32")]
#[link(name = "gdi32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
    fn RegisterClassW(c: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex: u32, class: *const u16, name: *const u16, style: u32,
        x: i32, y: i32, w: i32, h: i32,
        parent: isize, menu: isize, inst: isize, param: *mut core::ffi::c_void,
    ) -> isize;
    fn ShowWindow(h: isize, cmd: i32) -> i32;
    fn UpdateWindow(h: isize) -> i32;
    fn DestroyWindow(h: isize) -> i32;
    fn PostMessageW(h: isize, msg: u32, w: usize, l: isize) -> i32;
    fn GetMessageW(m: *mut Msg, h: isize, min: u32, max: u32) -> i32;
    fn TranslateMessage(m: *const Msg) -> i32;
    fn DispatchMessageW(m: *const Msg) -> isize;
    fn DefWindowProcW(h: isize, msg: u32, w: usize, l: isize) -> isize;
    fn BeginPaint(h: isize, ps: *mut PaintStruct) -> isize;
    fn EndPaint(h: isize, ps: *const PaintStruct) -> i32;
    fn FillRect(hdc: isize, r: *const Rect, brush: isize) -> i32;
    fn CreateSolidBrush(color: u32) -> isize;
    fn DeleteObject(o: isize) -> i32;
    fn CreateFontW(
        h: i32, w: i32, esc: i32, or: i32, weight: i32, italic: u32, ul: u32, so: u32,
        charset: u32, prec: u32, clip: u32, quality: u32, pitch: u32, name: *const u16,
    ) -> isize;
    fn SelectObject(hdc: isize, obj: isize) -> isize;
    fn SetBkMode(hdc: isize, mode: i32) -> i32;
    fn SetTextColor(hdc: isize, color: u32) -> u32;
    fn DrawTextW(hdc: isize, s: *const u16, n: i32, r: *mut Rect, fmt: u32) -> i32;
    fn StretchDIBits(
        hdc: isize, dx: i32, dy: i32, dw: i32, dh: i32,
        sx: i32, sy: i32, sw: i32, sh: i32,
        bits: *const u8, info: *const BitmapInfo, usage: u32, rop: u32,
    ) -> i32;
    fn GetSystemMetrics(i: i32) -> i32;
    fn GetDC(h: isize) -> isize;
    fn ReleaseDC(h: isize, dc: isize) -> i32;
    fn GetDeviceCaps(hdc: isize, i: i32) -> i32;
    fn GetClientRect(h: isize, r: *mut Rect) -> i32;
    fn FrameRect(hdc: isize, r: *const Rect, brush: isize) -> i32;
    fn PostQuitMessage(code: i32);
    fn SetLayeredWindowAttributes(h: isize, key: u32, alpha: u8, flags: u32) -> i32;
    fn SetTimer(h: isize, id: usize, ms: u32, f: *const core::ffi::c_void) -> usize;
    fn KillTimer(h: isize, id: usize) -> i32;
    fn InvalidateRect(h: isize, r: *const Rect, erase: i32) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

unsafe extern "system" fn wnd_proc(h: isize, msg: u32, w: usize, l: isize) -> isize {
    match msg {
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            paint(h);
            0
        }
        WM_DESTROY => {
            HWND.store(0, Ordering::SeqCst);
            PostQuitMessage(0);
            0
        }
        WM_TIMER => {
            if FADING_OUT.load(Ordering::SeqCst) {
                let a = ALPHA.load(Ordering::SeqCst) - 28;
                if a <= 0 {
                    KillTimer(h, TIMER_ID);
                    DestroyWindow(h);
                    return 0;
                }
                ALPHA.store(a, Ordering::SeqCst);
                SetLayeredWindowAttributes(h, 0, a as u8, LWA_ALPHA);
            } else {
                let a = ALPHA.load(Ordering::SeqCst);
                if a < 255 {
                    let a = (a + 36).min(255);
                    ALPHA.store(a, Ordering::SeqCst);
                    SetLayeredWindowAttributes(h, 0, a as u8, LWA_ALPHA);
                }
                if elapsed_ms() >= MIN_MS && ALPHA.load(Ordering::SeqCst) >= 255 {
                    KillTimer(h, TIMER_ID); // ya no hay nada que animar
                    return 0;
                }
                // Línea de carga: solo se repinta su franja.
                let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
                GetClientRect(h, &mut rc);
                let bar = bar_rect(&rc);
                InvalidateRect(h, &bar, 0);
            }
            0
        }
        WM_CLOSE => {
            // Cierre con desvanecido corto.
            if FADING_OUT.swap(true, Ordering::SeqCst) {
                DestroyWindow(h);
            } else {
                SetTimer(h, TIMER_ID, 15, std::ptr::null());
            }
            0
        }
        WM_NCCALCSIZE => 0,
        _ => DefWindowProcW(h, msg, w, l),
    }
}

fn dpi_px() -> impl Fn(i32) -> i32 {
    let dpi = unsafe {
        let screen = GetDC(0);
        let v = if screen != 0 { GetDeviceCaps(screen, LOGPIXELSX) } else { 96 };
        if screen != 0 {
            ReleaseDC(0, screen);
        }
        if v <= 0 { 96 } else { v }
    };
    move |n: i32| (n * dpi + 48) / 96
}

/// Franja de la línea de carga (parte baja y centrada de la ventana).
fn bar_rect(rc: &Rect) -> Rect {
    let px = dpi_px();
    let w = rc.right - rc.left;
    let y = rc.bottom - px(34);
    Rect { left: rc.left + w * 3 / 10, top: y, right: rc.right - w * 3 / 10, bottom: y + px(2) }
}

fn paint(h: isize) {
    unsafe {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(h, &mut ps);
        if hdc == 0 {
            return;
        }
        let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(h, &mut rc);
        let bg = CreateSolidBrush(rgb(0x10, 0x13, 0x18));
        let border = CreateSolidBrush(rgb(0x24, 0x29, 0x31));
        FillRect(hdc, &rc, bg);
        FrameRect(hdc, &rc, border);

        let w = (rc.right - rc.left).max(1);
        let dpi = {
            let screen = GetDC(0);
            let v = if screen != 0 { GetDeviceCaps(screen, LOGPIXELSX) } else { 96 };
            if screen != 0 { ReleaseDC(0, screen); }
            if v <= 0 { 96 } else { v }
        };
        let px = |n: i32| (n * dpi + 48) / 96;
        let logo = px(88);
        let logo_x = rc.left + (w - logo) / 2;
        let mut y = rc.top + px(36);
        blit_logo(hdc, logo_x, y, logo);
        y += logo + px(16);

        SetBkMode(hdc, TRANSPARENT);
        let title_font = CreateFontW(
            px(24), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0,
            wide("Segoe UI").as_ptr(),
        );
        let small_font = CreateFontW(
            px(12), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0,
            wide("Segoe UI").as_ptr(),
        );
        let old = SelectObject(hdc, title_font);
        SetTextColor(hdc, rgb(0xE6, 0xE8, 0xEB));
        let mut r = Rect { left: rc.left, top: y, right: rc.right, bottom: y + px(28) };
        let title = wide("Valkorguard");
        DrawTextW(hdc, title.as_ptr(), -1, &mut r, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
        y += px(28);
        SelectObject(hdc, small_font);
        SetTextColor(hdc, rgb(0x96, 0x9C, 0xA6));
        r = Rect { left: rc.left, top: y, right: rc.right, bottom: y + px(18) };
        let ver = wide(crate::version::DISPLAY);
        DrawTextW(hdc, ver.as_ptr(), -1, &mut r, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
        y += px(20);
        SetTextColor(hdc, rgb(0x66, 0x6C, 0x76));
        r = Rect { left: rc.left, top: y, right: rc.right, bottom: y + px(18) };
        let load = wide("Cargando…");
        DrawTextW(hdc, load.as_ptr(), -1, &mut r, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);

        // Línea de carga fina: avanza con el tiempo mínimo de la bienvenida.
        let bar = bar_rect(&rc);
        let track = CreateSolidBrush(rgb(0x1E, 0x23, 0x2A));
        FillRect(hdc, &bar, track);
        let frac = (elapsed_ms().min(MIN_MS) as f32 / MIN_MS as f32).clamp(0.0, 1.0);
        let fill = Rect {
            left: bar.left,
            top: bar.top,
            right: bar.left + (((bar.right - bar.left) as f32) * frac) as i32,
            bottom: bar.bottom,
        };
        let accent = CreateSolidBrush(rgb(0x4C, 0x9A, 0xFF));
        FillRect(hdc, &fill, accent);
        if track != 0 { DeleteObject(track); }
        if accent != 0 { DeleteObject(accent); }

        SelectObject(hdc, old);
        if title_font != 0 { DeleteObject(title_font); }
        if small_font != 0 { DeleteObject(small_font); }
        if bg != 0 { DeleteObject(bg); }
        if border != 0 { DeleteObject(border); }
        EndPaint(h, &ps);
    }
}

fn blit_logo(hdc: isize, x: i32, y: i32, size: i32) {
    let w = crate::ICON_W as i32;
    let h = crate::ICON_H as i32;
    let src = crate::ICON_RGBA;
    if src.len() < (w * h * 4) as usize {
        return;
    }
    // GDI bottom-up BGRA (se calcula una sola vez).
    let bgra = LOGO_BGRA.get_or_init(|| {
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for row in 0..h {
            let dst_row = h - 1 - row;
            for col in 0..w {
                let si = ((row * w + col) * 4) as usize;
                let di = ((dst_row * w + col) * 4) as usize;
                bgra[di] = src[si + 2];
                bgra[di + 1] = src[si + 1];
                bgra[di + 2] = src[si];
                bgra[di + 3] = src[si + 3];
            }
        }
        bgra
    });
    let info = BitmapInfo {
        hdr: BitmapInfoHeader {
            size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            width: w,
            height: h,
            planes: 1,
            bit_count: 32,
            compression: BI_RGB,
            size_image: 0,
            x_pels: 0,
            y_pels: 0,
            clr_used: 0,
            clr_important: 0,
        },
        colors: [0],
    };
    unsafe {
        StretchDIBits(
            hdc, x, y, size, size, 0, 0, w, h,
            bgra.as_ptr(), &info, DIB_RGB_COLORS, SRCCOPY,
        );
    }
}

/// Muestra la ventana de bienvenida en un hilo propio. No hace nada si ya está visible.
pub fn show() {
    if HWND.load(Ordering::SeqCst) != 0 {
        return;
    }
    let _ = STARTED.set(Instant::now());
    ALPHA.store(0, Ordering::SeqCst);
    FADING_OUT.store(false, Ordering::SeqCst);
    // Respaldo: si por lo que sea la ventana principal no tomó el relevo, la bienvenida se cierra sola y se abre la app.
    let _ = thread::Builder::new().name("vg-splash-guard".into()).spawn(|| {
        thread::sleep(std::time::Duration::from_millis(MAX_MS + 1500));
        if HWND.load(Ordering::SeqCst) != 0 {
            crate::applog("bienvenida: tiempo máximo agotado; se cierra y se abre la ventana principal");
            close();
            crate::tray::native_center_main_window();
            crate::tray::native_show_valkorguard_windows();
        }
    });
    let _ = thread::Builder::new().name("vg-splash".into()).spawn(|| unsafe {
        let inst = GetModuleHandleW(std::ptr::null());
        let class = wide("ValkorguardSplash");
        let wc = WndClassW {
            style: 0,
            lpfn_wnd_proc: Some(wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: inst,
            h_icon: 0,
            h_cursor: 0,
            h_br_background: (COLOR_WINDOW + 1) as isize,
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class.as_ptr(),
        };
        let _ = RegisterClassW(&wc);
        let screen = GetDC(0);
        let dpi = if screen != 0 { GetDeviceCaps(screen, LOGPIXELSX) } else { 96 };
        if screen != 0 { ReleaseDC(0, screen); }
        let dpi = if dpi <= 0 { 96 } else { dpi };
        let ww = 400 * dpi / 96;
        let wh = 260 * dpi / 96;
        let sx = GetSystemMetrics(SM_CXSCREEN);
        let sy = GetSystemMetrics(SM_CYSCREEN);
        let x = ((sx - ww) / 2).max(0);
        let y = ((sy - wh) / 2).max(0);
        let title = wide("Valkorguard");
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            x, y, ww, wh,
            0, 0, inst, std::ptr::null_mut(),
        );
        if hwnd == 0 {
            return;
        }
        HWND.store(hwnd, Ordering::SeqCst);
        SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetTimer(hwnd, TIMER_ID, 30, std::ptr::null());
        let mut msg: Msg = std::mem::zeroed();
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        HWND.store(0, Ordering::SeqCst);
    });
    // Da un instante a que se pinte antes de seguir cargando eframe.
    thread::sleep(Duration::from_millis(30));
}

pub fn close() {
    let h = HWND.swap(0, Ordering::SeqCst);
    if h != 0 {
        unsafe { PostMessageW(h, WM_CLOSE, 0, 0); }
    }
}

pub fn is_open() -> bool {
    HWND.load(Ordering::SeqCst) != 0
}
