# doh-dot-debugger-gpui (Rust + GPUI)

Rust + GPUI rebuild of the DoH/DoT debugger — the same Wireshark-style
debugging experience as the Go/Wails app in this repository, rewritten as a
native Rust desktop app using [GPUI](https://github.com/zed-industries/zed)
(the UI framework behind Zed).

> This lives on the `gpui` branch; the Go + Wails version remains on `main`.

## Features

- **RFC 8484 DoH** — manual HTTP/2 client over rustls (`POST` with
  `application/dns-message` and `GET` with `?dns=<base64url>`).
- **Google DoH JSON** — `GET /resolve?name=&type=` with an offset-aware JSON
  dissection tree.
- **RFC 7858 DoT** — TLS on port 853 with 2-byte length framing.
- **Real byte capture** — ciphertext (TCP) and plaintext (TLS-decrypted) taps;
  TLS records/handshakes (ClientHello / SNI / ALPN / supported_versions),
  HTTP/2 frames + HPACK headers, and DNS messages are dissected from the
  actual bytes that crossed the wire, each field carrying exact byte spans.
- **Wireshark-style UI** — packet list, collapsible protocol tree, and a
  layer-colored hex dump (TLS purple, HTTP/2 orange, DNS green, JSON cyan)
  that highlights and cross-selects fields down to individual bytes.
- **Capture log** — stage-by-stage pipeline log (DNS → TCP → TLS → HTTP/2 →
  dissect) rendered live with the session.
- **Presets** — Google, Scholar (`https://doh.scholar.work/dns-query`),
  Cloudflare, AdGuard, Quad9 (DoH + DoT).
- Dark/light theme, per-byte hex inspection, mono + proportional typography.

## Build

```bash
cd rust
cargo build --release
# binary: target/release/doh-dot-debugger-gpui
```

Requirements: Rust 1.90+; macOS 11+ with Xcode CLT (uses Metal + CoreText
natively). Linux requires GTK/WebKit-free stack — GPUI uses winit directly
(`x11`/`wayland` features), so no WebView runtime is needed. Linux system
packages: `pkg-config libfontconfig1-dev libfreetype6-dev libxkbcommon-dev
libxkbcommon-x11-dev libwayland-dev`.

## Download

Prebuilt binaries are published by GitHub Actions (`release-rust.yml`) for
tags like `rust-1.0.1`: see
[Releases](https://github.com/liudonghua123/doh-dot-debugger/releases) for
`doh-dot-debugger-gpui-*-darwin-universal.zip`, `-windows-amd64.zip` and
`-linux-amd64.tar.gz`. Release a new version with:

```bash
git tag rust-1.0.1 && git push origin rust-1.0.1
```

## Test

```bash
cargo test
```

Covers DNS encode/parse roundtrips (incl. compression pointers, EDNS/ECS),
TLS record/handshake dissection, HTTP/2 frame + HPACK decode, JSON spans, and
an end-to-end DoT integration test against a local rustls server.

There is also an opt-in live test against the bundled Go demo resolver:

```bash
# from the repository root
go run ./cmd/demo-resolver &      # serves https://127.0.0.1:8443/dns-query
cd rust && DOH_DEMO=1 cargo test doh_rfc8484_against_demo_server
```

It runs a full real-world exchange — TCP + TLS 1.3 (ALPN h2) + HTTP/2
(preface, SETTINGS, HPACK HEADERS, DATA) — and verifies the DNS answer.
`DOH_VERBOSE=1` on the demo resolver enables raw-connection tracing, and
`DOH_DEBUG=1` on the test dumps packet dissection for debugging.

## Layout

```
src/
  main.rs        module wiring + tests
  model.rs       Packet / Field / Segment / Session data model
  dns.rs         DNS wire build + offset-aware parse (RFC 1035, EDNS0/ECS)
  tls.rs         TLS record + handshake dissection
  http2.rs       HTTP/2 frame dissection + HPACK decode
  json.rs        Google JSON dissection with byte offsets
  tap.rs         ciphertext/plaintext byte recorders
  client/
    h2.rs        manual HTTP/2 DoH client over rustls (RFC 8484 + JSON)
    dot.rs       RFC 7858 DoT client
    run.rs       pipeline orchestration, timings, stage logs, packet assembly
  ui.rs          GPUI views: controls, packet list, tree, hex dump, menus
  theme.rs       dark/light palettes
  tests.rs       unit + local integration tests
```

MIT licensed, same as the rest of the repository.
