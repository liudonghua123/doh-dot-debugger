//! Rust + GPUI rebuild of the DoH/DoT debugger.

mod client;
mod dns;
mod http2;
mod json;
mod model;
mod tap;
mod theme;
mod tls;
mod ui;
#[cfg(test)]
mod tests;

fn main() {
    ui::launch();
}
