//! GPUI UI: controls, packet list, protocol tree, hex viewer, logs.

use gpui::{
    div, prelude::*, px, size, uniform_list, App, Bounds, Context, CursorStyle, FocusHandle,
    Focusable, KeyDownEvent, MouseButton, Render, SharedString, UniformListScrollHandle, Window,
    WindowBounds, WindowOptions, Hsla,
};
use std::collections::HashSet;

use crate::client;
use crate::model::{self, field_layer, Direction, Field, QueryRequest, Session};
use crate::theme::Theme;

// ---------------------------------------------------------------- Global theme

pub struct UiGlobal {
    pub dark: bool,
}

impl UiGlobal {
    pub fn theme(&self) -> Theme {
        if self.dark { Theme::dark() } else { Theme::light() }
    }
}

impl gpui::Global for UiGlobal {}

// ---------------------------------------------------------------- TextField

pub struct TextField {
    pub text: String,
    placeholder: String,
    focus: FocusHandle,
}

impl TextField {
    pub fn new(cx: &mut Context<Self>) -> Self {
        TextField {
            text: String::new(),
            placeholder: String::new(),
            focus: cx.focus_handle(),
        }
    }

    pub fn placeholder(mut self, p: &str) -> Self {
        self.placeholder = p.to_string();
        self
    }

    pub fn with_text(mut self, t: &str) -> Self {
        self.text = t.to_string();
        self
    }

    pub fn set_text(&mut self, t: &str) {
        self.text = t.to_string();
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<UiGlobal>().theme();
        let focused = self.focus.is_focused(window);
        let placeholder = SharedString::from(self.placeholder.clone());

        div()
            .track_focus(&self.focus)
            .cursor(CursorStyle::IBeam)
            .flex()
            .items_center()
            .min_w_0()
            .h(px(28.0))
            .px(px(8.0))
            .rounded(px(6.0))
            .border_1()
            .border_color(if focused { theme.accent } else { theme.border })
            .bg(theme.bg_elevated)
            .text_sm()
            .text_color(theme.text)
            .on_mouse_down(MouseButton::Left, {
                let focus = self.focus.clone();
                move |_, window, cx| focus.focus(window, cx)
            })
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _window, _cx| {
                let ks = &event.keystroke;
                match ks.key.as_str() {
                    "backspace" => {
                        this.text.pop();
                    }
                    _ => {
                        if let Some(ch) = ks.key_char.clone() {
                            if ch.chars().count() == 1 {
                                this.text.push_str(&ch);
                            }
                        } else if ks.key.len() == 1 {
                            this.text.push_str(ks.key.as_str());
                        } else if ks.key == "space" {
                            this.text.push(' ');
                        }
                    }
                }
            }))
            .when(self.text.is_empty(), |d| {
                d.child(div().text_color(theme.text_dim).child(placeholder))
            })
            .when(!self.text.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .items_center()
                        .min_w_0()
                        .child(SharedString::from(self.text.clone()))
                        .when(focused, |d| {
                            d.child(
                                div()
                                    .ml(px(1.0))
                                    .w(px(1.5))
                                    .h(px(14.0))
                                    .bg(theme.accent),
                            )
                        }),
                )
            })
    }
}

// ---------------------------------------------------------------- Field helpers

fn layer_color(layer: &str, t: &Theme) -> Hsla {
    match layer {
        field_layer::TLS => t.tls,
        field_layer::HTTP2 => t.http2,
        field_layer::DNS => t.dns,
        field_layer::JSON => t.json,
        field_layer::ERROR => t.error,
        _ => t.info,
    }
}

fn deepest_at<'a>(fields: &'a [Field], off: usize) -> Option<&'a Field> {
    for f in fields {
        if off >= f.start && off < f.start + f.len {
            if let Some(d) = deepest_at(&f.children, off) {
                return Some(d);
            }
            return Some(f);
        }
    }
    None
}

fn path_to<'a>(fields: &'a [Field], off: usize, out: &mut Vec<String>) {
    for f in fields {
        if off >= f.start && off < f.start + f.len {
            out.push(f.id.clone());
            path_to(&f.children, off, out);
            return;
        }
    }
}

fn flatten<'a>(fields: &'a [Field], depth: usize, expanded: &HashSet<String>, out: &mut Vec<(usize, &'a Field)>) {
    for f in fields {
        out.push((depth, f));
        if !f.children.is_empty() && expanded.contains(&f.id) {
            flatten(&f.children, depth + 1, expanded, out);
        }
    }
}

fn chunk16(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes.chunks(16).map(|c| c.to_vec()).collect()
}

// ---------------------------------------------------------------- Debugger view

pub struct Debugger {
    presets: Vec<model::Preset>,
    mode: String,
    endpoint: gpui::Entity<TextField>,
    name: gpui::Entity<TextField>,
    qtype: gpui::Entity<TextField>,
    rd: bool,
    cd: bool,
    do_bit: bool,
    edns: bool,
    insecure: bool,
    running: bool,
    session: Option<Session>,
    selected_packet: Option<usize>,
    selected_field: Option<String>,
    expanded: HashSet<String>,
    preset_menu_open: bool,
    mode_menu_open: bool,
}

impl Debugger {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let endpoint = cx.new(|cx| {
            TextField::new(cx)
                .placeholder("https://dns.example.com/dns-query")
                .with_text("https://dns.google/dns-query")
        });
        let name = cx.new(|cx| TextField::new(cx).placeholder("example.com").with_text("example.com"));
        let qtype = cx.new(|cx| TextField::new(cx).placeholder("A").with_text("A"));
        Debugger {
            presets: model::builtin_presets(),
            mode: "doh-rfc8484".into(),
            endpoint,
            name,
            qtype,
            rd: true,
            cd: false,
            do_bit: false,
            edns: true,
            insecure: false,
            running: false,
            session: None,
            selected_packet: None,
            selected_field: None,
            expanded: HashSet::new(),
            preset_menu_open: false,
            mode_menu_open: false,
        }
    }

    fn mode_label(mode: &str) -> &'static str {
        match mode {
            "doh-rfc8484" => "DoH · RFC 8484",
            "doh-google" => "DoH · Google JSON",
            "dot" => "DoT · RFC 7858",
            _ => "DoH · RFC 8484",
        }
    }

    fn apply_preset(&mut self, p: &model::Preset, cx: &mut Context<Self>) {
        self.mode = p.mode.clone();
        self.endpoint.update(cx, |tf, _| tf.set_text(&p.endpoint));
        self.preset_menu_open = false;
        self.mode_menu_open = false;
        cx.notify();
    }

    fn request_from_state(&self, cx: &Context<Self>) -> QueryRequest {
        QueryRequest {
            mode: self.mode.clone(),
            endpoint: self.endpoint.read(cx).text.trim().to_string(),
            name: self.name.read(cx).text.trim().to_string(),
            qtype: self.qtype.read(cx).text.trim().to_string(),
            method: "POST".into(),
            rd: self.rd,
            cd: self.cd,
            do_bit: self.do_bit,
            edns: self.edns,
            edns_subnet: String::new(),
            insecure_skip_verify: self.insecure,
            timeout_ms: 10_000,
        }
    }

    fn run(&mut self, cx: &mut Context<Self>) {
        if self.running {
            return;
        }
        let req = self.request_from_state(cx);
        self.running = true;
        self.session = None;
        self.selected_packet = None;
        self.selected_field = None;
        self.expanded.clear();
        cx.notify();

        let task = cx.background_executor().spawn(async move { client::run_query(&req) });
        cx.spawn(async move |this, cx| {
            let session = task.await;
            let _ = this.update(cx, |d, cx| {
                d.running = false;
                d.apply_session(session);
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_session(&mut self, session: Session) {
        let selected = session
            .packets
            .iter()
            .rev()
            .find(|p| p.protocol != "TLS")
            .or_else(|| session.packets.last())
            .map(|p| p.id);
        self.session = Some(session);
        self.selected_packet = selected;
        if let Some(session) = &self.session {
            if let Some(packet) = session.packets.iter().find(|p| Some(p.id) == self.selected_packet) {
                for f in &packet.fields {
                    self.expanded.insert(f.id.clone());
                    for c in f.children.iter().take(3) {
                        self.expanded.insert(c.id.clone());
                    }
                }
            }
        }
    }

    fn select_packet(&mut self, id: usize) -> bool {
        if self.selected_packet != Some(id) {
            self.selected_packet = Some(id);
            self.selected_field = None;
            self.expanded.clear();
            if let Some(session) = &self.session {
                if let Some(packet) = session.packets.iter().find(|p| p.id == id) {
                    for f in &packet.fields {
                        self.expanded.insert(f.id.clone());
                    }
                }
            }
            true
        } else {
            false
        }
    }
}

impl Render for Debugger {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<UiGlobal>().theme();
        let session = self.session.clone();
        let running = self.running;
        let mode = self.mode.clone();
        let rd = self.rd;
        let cd = self.cd;
        let do_bit = self.do_bit;
        let edns = self.edns;
        let insecure = self.insecure;
        let selected_packet = self.selected_packet;
        let expanded = self.expanded.clone();

        let endpoint_field = self.endpoint.clone();
        let name_field = self.name.clone();
        let qtype_field = self.qtype.clone();

        let packets_entity = cx.entity();
        let logs_entity = cx.entity();
        let tree_entity = cx.entity();
        let hex_entity = cx.entity();

        let packet_count = session.as_ref().map(|s| s.packets.len()).unwrap_or(0);
        let log_count = session.as_ref().map(|s| s.logs.len()).unwrap_or(0);

        let tree_count = session
            .as_ref()
            .and_then(|s| s.packets.iter().find(|p| Some(p.id) == selected_packet))
            .map(|p| {
                let mut flat: Vec<(usize, &Field)> = Vec::new();
                flatten(&p.fields, 0, &expanded, &mut flat);
                flat.len()
            })
            .unwrap_or(0);

        let selected = session
            .as_ref()
            .and_then(|s| s.packets.iter().find(|p| Some(p.id) == selected_packet))
            .cloned();
        let hex_count = selected
            .as_ref()
            .map(|p| p.bytes.chunks(16).len())
            .unwrap_or(0);

        let summary = session.as_ref().map(|s| s.summary.clone()).unwrap_or_default();
        let total_ms = session.as_ref().map(|s| s.total_ms).unwrap_or(0.0);

        // Header -----------------------------------------------------------------
        let this_entity = cx.entity();
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .px(px(12.0))
            .py(px(8.0))
            .border_b_1()
            .border_color(theme.border)
            .bg(theme.bg_panel)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_base()
                            .font_weight(gpui::FontWeight::BOLD)
                            .child("DoH / DoT Debugger"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(5.0))
                            .bg(theme.bg_elevated)
                            .text_color(theme.text_dim)
                            .child("Rust + GPUI"),
                    ),
            )
            .child(
                div()
                    .id("theme-toggle")
                    .flex()
                    .items_center()
                    .px(px(8.0))
                    .h(px(26.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.bg_elevated)
                    .text_xs()
                    .hover(|s| s.bg(theme.hover))
                    .on_click({
                        let this = this_entity.clone();
                        move |_, _window, cx| {
                            this.update(cx, |_, cx| {
                                cx.update_global(|g: &mut UiGlobal, _| g.dark = !g.dark);
                                cx.notify();
                            });
                        }
                    })
                    .child(if cx.global::<UiGlobal>().dark { "Light" } else { "Dark" }),
            );

        // Controls ---------------------------------------------------------------
        let controls = div()
            .flex()
            .items_center()
            .flex_wrap()
            .gap(px(6.0))
            .px(px(12.0))
            .py(px(8.0))
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .id("mode-btn")
                    .flex()
                    .items_center()
                    .px(px(8.0))
                    .h(px(28.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.bg_elevated)
                    .text_xs()
                    .hover(|s| s.bg(theme.hover))
                    .on_click({
                        let this = this_entity.clone();
                        move |_, _w, cx| {
                            this.update(cx, |d, cx| {
                                d.mode_menu_open = !d.mode_menu_open;
                                d.preset_menu_open = false;
                                cx.notify();
                            });
                        }
                    })
                    .child(format!("{} ▾", Self::mode_label(&mode))),
            )
            .child(
                div()
                    .id("preset-btn")
                    .flex()
                    .items_center()
                    .px(px(8.0))
                    .h(px(28.0))
                    .rounded(px(6.0))
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.bg_elevated)
                    .text_xs()
                    .hover(|s| s.bg(theme.hover))
                    .on_click({
                        let this = this_entity.clone();
                        move |_, _w, cx| {
                            this.update(cx, |d, cx| {
                                d.preset_menu_open = !d.preset_menu_open;
                                d.mode_menu_open = false;
                                cx.notify();
                            });
                        }
                    })
                    .child("Presets ▾"),
            )
            .child(div().w(px(360.0)).min_w(px(220.0)).flex_1().child(endpoint_field))
            .child(div().w(px(180.0)).child(name_field))
            .child(div().w(px(70.0)).child(qtype_field))
            .child(toggle("flag-rd", "RD", rd, &theme, {
                let this = this_entity.clone();
                move |_, _w, cx| {
                    this.update(cx, |d, cx| { d.rd = !d.rd; cx.notify(); });
                }
            }))
            .child(toggle("flag-cd", "CD", cd, &theme, {
                let this = this_entity.clone();
                move |_, _w, cx| {
                    this.update(cx, |d, cx| { d.cd = !d.cd; cx.notify(); });
                }
            }))
            .child(toggle("flag-do", "DO", do_bit, &theme, {
                let this = this_entity.clone();
                move |_, _w, cx| {
                    this.update(cx, |d, cx| { d.do_bit = !d.do_bit; cx.notify(); });
                }
            }))
            .child(toggle("flag-edns", "EDNS", edns, &theme, {
                let this = this_entity.clone();
                move |_, _w, cx| {
                    this.update(cx, |d, cx| { d.edns = !d.edns; cx.notify(); });
                }
            }))
            .child(toggle("flag-insecure", "Skip TLS verify", insecure, &theme, {
                let this = this_entity.clone();
                move |_, _w, cx| {
                    this.update(cx, |d, cx| { d.insecure = !d.insecure; cx.notify(); });
                }
            }))
            .child(
                div()
                    .id("run-btn")
                    .flex()
                    .items_center()
                    .px(px(12.0))
                    .h(px(28.0))
                    .rounded(px(6.0))
                    .bg(if running { theme.bg_elevated } else { theme.accent })
                    .text_color(if running { theme.text_dim } else { gpui::white() })
                    .hover(|s| s.bg(theme.hover))
                    .on_click({
                        let this = this_entity.clone();
                        move |_, _w, cx| {
                            this.update(cx, |d, cx| d.run(cx));
                        }
                    })
                    .child(if running { "Capturing…" } else { "Send Query" }),
            );

        // Summary strip ----------------------------------------------------------
        let mut root = div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.bg)
            .text_color(theme.text)
            .font_family("Helvetica Neue")
            .text_sm();

        root = root.child(header).child(controls);

        if !summary.is_empty() {
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px(px(12.0))
                    .py(px(5.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .text_xs()
                    .text_color(theme.text_dim)
                    .child(div().min_w_0().truncate().child(SharedString::from(summary)))
                    .child(div().text_color(theme.accent).child(format!("{:.1} ms", total_ms))),
            );
        }

        // Workspace --------------------------------------------------------------
        let packets_handle = UniformListScrollHandle::default();
        let workspace = div()
            .flex()
            .flex_1()
            .min_h_0()
            .child(
                div()
                    .w(px(420.0))
                    .min_w(px(320.0))
                    .flex()
                    .flex_col()
                    .border_r_1()
                    .border_color(theme.border)
                    .min_h_0()
                    .child(pane_header("Packets", &theme))
                    .child(
                        uniform_list("packets", packet_count, {
                            let entity = packets_entity.clone();
                            move |range, _w, cx| {
                                let this = entity.read(cx);
                                let mut rows = Vec::new();
                                if let Some(session) = &this.session {
                                    for i in range {
                                        if let Some(p) = session.packets.get(i) {
                                            rows.push(render_packet_row(p, Some(p.id) == this.selected_packet, &entity, &theme));
                                        }
                                    }
                                }
                                rows
                            }
                        })
                        .track_scroll(&packets_handle)
                        .flex_1()
                        .min_h_0(),
                    )
                    .child(pane_header("Capture Log", &theme))
                    .child(
                        uniform_list("logs", log_count, {
                            let entity = logs_entity.clone();
                            move |range, _w, cx| {
                                let this = entity.read(cx);
                                let mut rows = Vec::new();
                                if let Some(session) = &this.session {
                                    for i in range {
                                        if let Some(e) = session.logs.get(i) {
                                            rows.push(render_log_row(e, &theme));
                                        }
                                    }
                                }
                                rows
                            }
                        })
                        .h(px(200.0)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .min_h_0()
                    .child(pane_header("Protocol Tree", &theme))
                    .child(
                        uniform_list("tree", tree_count, {
                            let entity = tree_entity.clone();
                            move |range, _w, cx| {
                                let this = entity.read(cx);
                                let mut rows = Vec::new();
                                let Some(packet) = this.session.as_ref()
                                    .and_then(|s| s.packets.iter().find(|p| Some(p.id) == this.selected_packet))
                                else { return rows };
                                let mut flat: Vec<(usize, &Field)> = Vec::new();
                                flatten(&packet.fields, 0, &this.expanded, &mut flat);
                                for i in range {
                                    if let Some((depth, f)) = flat.get(i) {
                                        rows.push(render_tree_row(f, *depth, Some(f.id.clone()) == this.selected_field, &entity, &theme));
                                    }
                                }
                                rows
                            }
                        })
                        .flex_1()
                        .min_h_0(),
                    )
                    .child(pane_header("Hex Dump", &theme))
                    .child(
                        uniform_list("hex", hex_count, {
                            let entity = hex_entity.clone();
                            move |range, _w, cx| {
                                let this = entity.read(cx);
                                let mut rows = Vec::new();
                                let Some(packet) = this.session.as_ref()
                                    .and_then(|s| s.packets.iter().find(|p| Some(p.id) == this.selected_packet))
                                else { return rows };
                                for i in range {
                                    let start = i * 16;
                                    rows.push(render_hex_row(packet, start, &this.selected_field, &entity, &theme));
                                }
                                rows
                            }
                        })
                        .h(px(260.0)),
                    ),
            );
        root = root.child(workspace);

        // Menus ------------------------------------------------------------------
        let (mode_open, preset_open, presets, this_entity2) = (self.mode_menu_open, self.preset_menu_open, self.presets.clone(), cx.entity());
        if mode_open || preset_open {
            let close = {
                let this = this_entity2.clone();
                move |_event: &gpui::MouseDownEvent, _window: &mut Window, cx: &mut App| {
                    this.update(cx, |d, cx| {
                        d.mode_menu_open = false;
                        d.preset_menu_open = false;
                        cx.notify();
                    });
                }
            };
            let mut overlay = div()
                .absolute()
                .top_0()
                .left_0()
                .w_full()
                .h_full()
                .on_mouse_down(MouseButton::Left, close);
            let mut menu = div()
                .absolute()
                .left(px(12.0))
                .top(px(72.0))
                .w(px(380.0))
                .rounded(px(8.0))
                .border_1()
                .border_color(theme.border)
                .bg(theme.bg_elevated)
                .p(px(4.0))
                .flex()
                .flex_col();
            if mode_open {
                for m in [("doh-rfc8484", "DoH · RFC 8484"), ("doh-google", "DoH · Google JSON"), ("dot", "DoT · RFC 7858")] {
                    let this = this_entity2.clone();
                    let mode_id = format!("mode-{}", m.0);
                    menu = menu.child(
                        div()
                            .id(SharedString::from(mode_id))
                            .flex()
                            .items_center()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(4.0))
                            .text_xs()
                            .hover(|s| s.bg(theme.hover))
                            .on_click({
                                let this = this.clone();
                                move |_, _w, cx| {
                                    this.update(cx, |d, cx| {
                                        d.mode = m.0.to_string();
                                        d.mode_menu_open = false;
                                        cx.notify();
                                    })
                                    ;
                                }
                            })
                            .child(m.1),
                    );
                }
            } else {
                for p in presets {
                    let this = this_entity2.clone();
                    let label = format!("{} — {}", p.name, p.endpoint);
                    menu = menu.child(
                        div()
                            .id(SharedString::from(format!("preset-{}", p.id)))
                            .flex()
                            .flex_col()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(4.0))
                            .hover(|s| s.bg(theme.hover))
                            .on_click({
                                let preset = p.clone();
                                move |_, _w, cx| {
                                    this.update(cx, |d, cx| d.apply_preset(&preset, cx));
                                }
                            })
                            .child(div().text_xs().child(SharedString::from(p.name.clone())))
                            .child(div().text_xs().text_color(theme.text_dim).font_family("Menlo").child(SharedString::from(label))),
                    );
                }
            }
            overlay = overlay.child(menu);
            root = root.child(overlay);
        }

        root
    }
}

// ---------------------------------------------------------------- Row renderers

fn render_packet_row(p: &model::Packet, selected: bool, entity: &gpui::Entity<Debugger>, theme: &Theme) -> gpui::AnyElement {
    let pid = p.id;
    let summary = p.summary.clone();
    let protocol = p.protocol.clone();
    let direction = p.direction;
    let entity = entity.clone();
    div()
        .id(SharedString::from(format!("packet-{}", pid)))
        .flex()
        .items_center()
        .gap(px(6.0))
        .px(px(8.0))
        .h(px(24.0))
        .rounded(px(4.0))
        .bg(if selected { theme.selection } else { gpui::transparent_black() })
        .hover(|s| s.bg(theme.hover))
        .on_click(move |_, _w, cx| {
            entity.update(cx, |d, cx| {
                if d.select_packet(pid) {
                    cx.notify();
                }
            })
            ;
        })
        .child(
            div()
                .text_xs()
                .px(px(4.0))
                .rounded(px(3.0))
                .bg(theme.bg_elevated)
                .text_color(match direction {
                    Direction::Tx => theme.http2,
                    Direction::Rx => theme.dns,
                })
                .child(match direction {
                    Direction::Tx => "TX",
                    Direction::Rx => "RX",
                }),
        )
        .child(
            div()
                .text_xs()
                .px(px(4.0))
                .rounded(px(3.0))
                .bg(theme.bg_elevated)
                .text_color(theme.accent)
                .child(SharedString::from(protocol)),
        )
        .child(div().text_xs().text_color(theme.text_dim).child(format!("{} B", p.len)))
        .child(div().text_xs().min_w_0().truncate().child(SharedString::from(summary)))
        .into_any_element()
}

fn render_log_row(e: &model::LogEntry, theme: &Theme) -> gpui::AnyElement {
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .px(px(8.0))
        .h(px(22.0))
        .font_family("Menlo")
        .text_xs()
        .child(div().text_color(theme.text_dim).child(SharedString::from(e.time.clone())))
        .child(div().w(px(52.0)).text_color(theme.accent).child(SharedString::from(e.stage.clone())))
        .child(
            div()
                .text_color(if e.level == "error" { theme.error } else { theme.text })
                .min_w_0()
                .truncate()
                .child(SharedString::from(e.message.clone())),
        )
        .into_any_element()
}

fn render_tree_row(f: &Field, depth: usize, selected: bool, entity: &gpui::Entity<Debugger>, theme: &Theme) -> gpui::AnyElement {
    let id = f.id.clone();
    let label = f.label.clone();
    let value = f.value.clone();
    let layer = f.layer.clone();
    let has_children = !f.children.is_empty();
    let indent = px(10.0 * depth as f32);
    let entity = entity.clone();
    div()
        .id(SharedString::from(id.clone()))
        .flex()
        .items_center()
        .gap(px(5.0))
        .pl(indent)
        .px(px(8.0))
        .h(px(22.0))
        .rounded(px(3.0))
        .bg(if selected { theme.selection } else { gpui::transparent_black() })
        .hover(|s| s.bg(theme.hover))
        .on_click(move |_, _w, cx| {
            entity.update(cx, |d, cx| {
                if has_children {
                    if d.expanded.contains(&id) {
                        d.expanded.remove(&id);
                    } else {
                        d.expanded.insert(id.clone());
                    }
                }
                d.selected_field = Some(id.clone());
                cx.notify();
            })
            ;
        })
        .child(div().w(px(8.0)).h(px(8.0)).rounded(px(2.0)).bg(layer_color(&layer, theme)))
        .child(
            div()
                .text_xs()
                .font_family("Menlo")
                .text_color(layer_color(&layer, theme))
                .child(SharedString::from(if has_children { "▾ " } else { "  " }.to_string() + &label)),
        )
        .child(
            div()
                .text_xs()
                .font_family("Menlo")
                .text_color(theme.text_dim)
                .min_w_0()
                .truncate()
                .child(SharedString::from(value)),
        )
        .into_any_element()
}

fn render_hex_row(packet: &model::Packet, row_start: usize, selected_field: &Option<String>, entity: &gpui::Entity<Debugger>, theme: &Theme) -> gpui::AnyElement {
    let bytes = &packet.bytes;
    let mut cells = div().flex().gap(px(1.0));
    for i in 0..16 {
        let off = row_start + i;
        if off < bytes.len() {
            let deepest = deepest_at(&packet.fields, off).cloned();
            let color = deepest
                .as_ref()
                .map(|f| layer_color(&f.layer, theme))
                .unwrap_or(theme.text_dim);
            let is_selected = deepest
                .as_ref()
                .zip(selected_field.as_ref())
                .map(|(f, sel)| &f.id == sel)
                .unwrap_or(false);
            let entity = entity.clone();
            let label = format!("{:02X}", bytes[off]);
            cells = cells.child(
                div()
                    .id(SharedString::from(format!("hex-{}-{}", row_start, i)))
                    .w(px(22.0))
                    .h(px(16.0))
                    .text_xs()
                    .font_family("Menlo")
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_color(color)
                    .bg(if is_selected { theme.selection } else { gpui::transparent_black() })
                    .hover(|s| s.bg(theme.hover))
                    .on_click(move |_, _w, cx| {
                        entity.update(cx, |d, cx| {
                            if let Some(packet) = d.session.as_ref()
                                .and_then(|s| s.packets.iter().find(|p| Some(p.id) == d.selected_packet))
                            {
                                let mut path: Vec<String> = Vec::new();
                                path_to(&packet.fields, off, &mut path);
                                d.selected_field = path.last().cloned();
                                for id in &path {
                                    d.expanded.insert(id.clone());
                                }
                                cx.notify();
                            }
                        });
                    })
                    .child(SharedString::from(label)),
            );
        } else {
            cells = cells.child(
                div().w(px(22.0)).h(px(16.0)).text_xs().font_family("Menlo").child("  "),
            );
        }
    }
    let mut ascii = String::new();
    for i in 0..16 {
        let off = row_start + i;
        if off < bytes.len() {
            let b = bytes[off];
            ascii.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
        } else {
            ascii.push(' ');
        }
    }
    div()
        .flex()
        .items_center()
        .gap(px(6.0))
        .px(px(8.0))
        .h(px(16.0))
        .child(
            div()
                .w(px(56.0))
                .text_xs()
                .font_family("Menlo")
                .text_color(theme.text_dim)
                .child(SharedString::from(format!("{:08x}", row_start))),
        )
        .child(cells)
        .child(
            div()
                .text_xs()
                .font_family("Menlo")
                .text_color(theme.text_dim)
                .child(SharedString::from(ascii)),
        )
        .into_any_element()
}

// ---------------------------------------------------------------- Small widgets

fn pane_header(title: &str, theme: &Theme) -> gpui::AnyElement {
    div()
        .flex()
        .items_center()
        .px(px(8.0))
        .py(px(3.0))
        .bg(theme.bg_panel)
        .border_b_1()
        .border_color(theme.border)
        .text_xs()
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(theme.text_dim)
        .child(title.to_string())
        .into_any_element()
}

fn toggle(id: &'static str, label: &str, on: bool, theme: &Theme, on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static) -> gpui::AnyElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .px(px(8.0))
        .h(px(28.0))
        .rounded(px(6.0))
        .border_1()
        .border_color(if on { theme.accent } else { theme.border })
        .bg(if on { theme.selection } else { theme.bg_elevated })
        .text_xs()
        .text_color(if on { theme.accent } else { theme.text_dim })
        .hover(|s| s.bg(theme.hover))
        .on_click(on_click)
        .child(label.to_string())
        .into_any_element()
}

// ---------------------------------------------------------------- Entry point

pub fn launch() {
    gpui_platform::application().run(|cx: &mut App| {
        cx.set_global(UiGlobal { dark: true });
        let bounds = Bounds::centered(None, size(px(1440.), px(900.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |_, cx| cx.new(|cx| Debugger::new(cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
