//! Theme colors for the GPUI UI (dark + light).

#[derive(Clone, Copy)]
pub struct Theme {
    pub bg: gpui::Hsla,
    pub bg_panel: gpui::Hsla,
    pub bg_elevated: gpui::Hsla,
    pub text: gpui::Hsla,
    pub text_dim: gpui::Hsla,
    pub accent: gpui::Hsla,
    pub border: gpui::Hsla,
    pub row_alt: gpui::Hsla,
    pub tls: gpui::Hsla,
    pub http2: gpui::Hsla,
    pub dns: gpui::Hsla,
    pub json: gpui::Hsla,
    pub info: gpui::Hsla,
    pub error: gpui::Hsla,
    pub selection: gpui::Hsla,
    pub hover: gpui::Hsla,
}

fn h(hue: f32, sat: f32, light: f32, alpha: f32) -> gpui::Hsla {
    gpui::hsla(hue / 360.0, sat, light, alpha)
}

impl Theme {
    pub fn dark() -> Self {
        Theme {
            bg: h(220.0, 0.35, 0.09, 1.0),
            bg_panel: h(220.0, 0.32, 0.12, 1.0),
            bg_elevated: h(220.0, 0.30, 0.16, 1.0),
            text: h(0.0, 0.0, 0.92, 1.0),
            text_dim: h(220.0, 0.05, 0.62, 1.0),
            accent: h(200.0, 0.75, 0.60, 1.0),
            border: h(220.0, 0.25, 0.28, 1.0),
            row_alt: h(220.0, 0.28, 0.14, 1.0),
            tls: h(280.0, 0.60, 0.68, 1.0),
            http2: h(28.0, 0.80, 0.65, 1.0),
            dns: h(120.0, 0.55, 0.60, 1.0),
            json: h(180.0, 0.55, 0.60, 1.0),
            info: h(210.0, 0.60, 0.70, 1.0),
            error: h(0.0, 0.75, 0.62, 1.0),
            selection: h(200.0, 0.70, 0.30, 1.0),
            hover: h(220.0, 0.30, 0.20, 1.0),
        }
    }

    pub fn light() -> Self {
        Theme {
            bg: h(220.0, 0.25, 0.97, 1.0),
            bg_panel: h(0.0, 0.0, 1.0, 1.0),
            bg_elevated: h(220.0, 0.20, 0.93, 1.0),
            text: h(220.0, 0.30, 0.15, 1.0),
            text_dim: h(220.0, 0.10, 0.42, 1.0),
            accent: h(205.0, 0.80, 0.42, 1.0),
            border: h(220.0, 0.20, 0.82, 1.0),
            row_alt: h(220.0, 0.25, 0.945, 1.0),
            tls: h(280.0, 0.65, 0.42, 1.0),
            http2: h(28.0, 0.85, 0.36, 1.0),
            dns: h(120.0, 0.60, 0.30, 1.0),
            json: h(180.0, 0.70, 0.28, 1.0),
            info: h(210.0, 0.70, 0.35, 1.0),
            error: h(0.0, 0.80, 0.45, 1.0),
            selection: h(205.0, 0.80, 0.55, 0.35),
            hover: h(220.0, 0.25, 0.90, 1.0),
        }
    }
}
