use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke, Style, Visuals,
};

pub const BG: Color32 = Color32::from_rgb(0x10, 0x13, 0x18);
pub const BG_SOFT: Color32 = Color32::from_rgb(0x15, 0x19, 0x20);
pub const CARD: Color32 = Color32::from_rgb(0x16, 0x1A, 0x21);
pub const CARD_BORDER: Color32 = Color32::from_rgb(0x24, 0x29, 0x31);
pub const ACCENT: Color32 = Color32::from_rgb(0x3E, 0x82, 0xD6);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0x55, 0x93, 0xE0);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x1C, 0x26, 0x35);
pub const ACCENT_INK: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const BTN: Color32 = Color32::from_rgb(0x1E, 0x23, 0x2B);
pub const BTN_HOVER: Color32 = Color32::from_rgb(0x27, 0x2D, 0x37);
pub const BTN_BORDER: Color32 = Color32::from_rgb(0x2E, 0x34, 0x3E);
pub const GREEN: Color32 = Color32::from_rgb(0x5F, 0xB8, 0x8A);
pub const GREEN_DIM: Color32 = Color32::from_rgb(0x12, 0x3A, 0x2C);
pub const RED: Color32 = Color32::from_rgb(0xE0, 0x6C, 0x6C);
pub const RED_DIM: Color32 = Color32::from_rgb(0x3A, 0x16, 0x22);
pub const AMBER: Color32 = Color32::from_rgb(0xD9, 0xA4, 0x4A);
pub const AMBER_DIM: Color32 = Color32::from_rgb(0x3A, 0x2E, 0x12);
pub const TEXT: Color32 = Color32::from_rgb(0xE6, 0xE8, 0xEB);
pub const MUTED: Color32 = Color32::from_rgb(0x96, 0x9C, 0xA6);
pub const DIM: Color32 = Color32::from_rgb(0x66, 0x6C, 0x76);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x0C, 0x0E, 0x12);
pub const SIDEBAR_HOVER: Color32 = Color32::from_rgb(0x17, 0x1A, 0x20);
pub const SIDEBAR_LINE: Color32 = Color32::from_rgb(0x1E, 0x22, 0x29);
pub const BTN_DISABLED: Color32 = Color32::from_rgb(0x1A, 0x1E, 0x24);
pub const BTN_DISABLED_BORDER: Color32 = Color32::from_rgb(0x2A, 0x2F, 0x37);
pub const TEXT_DISABLED: Color32 = Color32::from_rgb(0x8A, 0x99, 0xB0);

pub fn card() -> eframe::egui::Frame {
    eframe::egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, CARD_BORDER))
        .corner_radius(eframe::egui::CornerRadius::same(8))
        .inner_margin(eframe::egui::Margin::same(16))
}

pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);

    let mut visuals = Visuals::dark();
    visuals.dark_mode = true;
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.extreme_bg_color = BG_SOFT;
    visuals.faint_bg_color = CARD;
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.warn_fg_color = AMBER;
    visuals.error_fg_color = RED;
    visuals.window_stroke = Stroke::new(1.0, CARD_BORDER);
    visuals.window_shadow = Shadow {
        offset: [0, 8],
        blur: 24,
        spread: 0,
        color: Color32::from_black_alpha(90),
    };
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x3E, 0x82, 0xD6, 60);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.bg_fill = BTN;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BTN_BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.hovered.bg_fill = BTN_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, ACCENT_INK);
    visuals.widgets.open.bg_fill = BTN_HOVER;
    // Mano en todo lo clicable (botones, casillas, encabezados plegables, enlaces).
    visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);
    ctx.set_visuals(visuals);

    let mut style = Style::clone(ctx.style().as_ref());
    // Los textos no se seleccionan: así no aparece el cursor de texto sobre etiquetas.
    style.interaction.selectable_labels = false;
    style.spacing.item_spacing = egui::vec2(12.0, 10.0);
    style.spacing.button_padding = egui::vec2(16.0, 10.0);
    style.spacing.window_margin = egui::Margin::same(16);
    let mut scroll = egui::style::ScrollStyle::floating();
    scroll.bar_width = 8.0;
    scroll.floating_width = 3.0;
    scroll.bar_inner_margin = 4.0;
    scroll.bar_outer_margin = 2.0;
    scroll.dormant_handle_opacity = 0.0;
    scroll.active_handle_opacity = 0.6;
    scroll.interact_handle_opacity = 0.9;
    style.spacing.scroll = scroll;
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::new(24.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::new(15.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::new(15.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        FontId::new(12.5, FontFamily::Proportional),
    );
    ctx.set_style(style);
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe".to_owned(), FontData::from_owned(bytes).into());
        if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
            fam.insert(0, "segoe".to_owned());
        }
    }
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\seguisb.ttf") {
        fonts
            .font_data
            .insert("segoe_sb".to_owned(), FontData::from_owned(bytes).into());
    }
    ctx.set_fonts(fonts);
}

pub fn paint_shield(painter: &egui::Painter, rect: egui::Rect, fill: Color32, check: Color32) {
    use egui::{pos2, Shape};

    let cx = rect.center().x;
    let top = rect.top() + rect.height() * 0.05;
    let bot = rect.bottom() - rect.height() * 0.02;
    let left = rect.left() + rect.width() * 0.14;
    let right = rect.right() - rect.width() * 0.14;
    let h = bot - top;
    let pts = vec![
        pos2(cx, top),
        pos2(right, top + h * 0.16),
        pos2(right, top + h * 0.46),
        pos2(cx + rect.width() * 0.05, top + h * 0.76),
        pos2(cx, bot),
        pos2(cx - rect.width() * 0.05, top + h * 0.76),
        pos2(left, top + h * 0.46),
        pos2(left, top + h * 0.16),
    ];
    painter.add(Shape::convex_polygon(pts, fill, Stroke::NONE));

    let sw = (rect.width() * 0.11).clamp(2.2, 6.0);
    let p1 = pos2(
        cx - rect.width() * 0.16,
        rect.center().y + rect.height() * 0.04,
    );
    let p2 = pos2(
        cx - rect.width() * 0.03,
        rect.center().y + rect.height() * 0.16,
    );
    let p3 = pos2(
        cx + rect.width() * 0.18,
        rect.center().y - rect.height() * 0.14,
    );
    painter.line_segment([p1, p2], Stroke::new(sw, check));
    painter.line_segment([p2, p3], Stroke::new(sw, check));
    let r = sw * 0.5;
    for p in [p1, p2, p3] {
        painter.circle_filled(p, r, check);
    }
}
