# DoH / DoT Debugger

A cross-platform desktop GUI for inspecting encrypted DNS traffic, built with **Go + Wails v2 + React/TypeScript**. It captures every byte of a live query and renders a Wireshark-style protocol hierarchy and byte-colored hex dump.

![Layer-by-layer packet view](docs/screenshot.png)

## Features

- **Three query modes**
  - **DoH RFC 8484** — `POST` (`application/dns-message`) and `GET` (`?dns=<base64url>`), driven over a real HTTP/2 connection with ALPN `h2`.
  - **Google DoH JSON API** — `GET /resolve?name=...&type=...`, with an offset-accurate JSON tree plus a reconstructed DNS wire message for comparison.
  - **DoT RFC 7858** — DNS-over-TLS on TCP/853 with 2-byte length-prefixed messages.
- **Real byte-level capture** — wraps the underlying TCP connection and the TLS connection with tap recorders, so TLS handshake records, HTTP/2 frames, HPACK header blocks, and DNS/JSON payloads are all dissected from actual bytes (not reconstructed from high-level APIs).
- **Wireshark-style visualization**
  - Packet list with direction, protocol, length, timestamp, and summary, plus live filtering.
  - Collapsible protocol tree with exact byte spans, synchronized bidirectionally with the hex view.
  - Hex dump tinted per protocol layer (TLS purple, HTTP/2 amber, DNS green, JSON cyan, TCP blue) with a divider marking the boundary between on-the-wire TLS records and TLS-decrypted plaintext.
  - Layer legend, expand/collapse all, copy hex, JSON export, light/dark theme, EN/中文 i18n.
- **Live capture log & loading stages** — clicking *Send Query* shows a live stage pipeline (DNS encode → TCP → TLS → HTTP/2 or DoT → dissect → done), elapsed timer, and streaming log lines; the full timestamped log remains available in the **Capture Log** tab and in exported JSON.
- **Editable presets** — add, edit, delete, or reset resolver presets from *Manage presets* (persisted at `os.UserConfigDir()/doh-dot-debugger/presets.json`, override with `PRESETS_FILE`). Built-ins include Google, Cloudflare, AdGuard, Quad9 and `https://doh.scholar.work/dns-query`.
- **DNS flags & EDNS0** — RD / CD / DO / EDNS0, EDNS Client Subnet (CIDR), configurable timeout, optional TLS certificate verification bypass for self-signed test resolvers.
- **Timing breakdown** — TCP connect, TLS handshake, request, and response durations.
- **Auto / manual update checks** — queries the GitHub Releases API on startup (at most once every 24 hours, cached in the OS user config directory) and on demand via the toolbar. Shows a banner with the latest version, release notes, and a platform-matched download; auto-check can be toggled in the version dialog.

## Architecture

```
main.go / app.go                 Wails application + Go bindings (RunQuery, GetPresets, Version, CheckUpdate, ...)
internal/model/model.go          Packet, Layer, Field, Segment, Session data model
internal/model/update.go         UpdateConfig, ReleaseAsset, UpdateInfo models
internal/update/update.go        GitHub Releases API client, semver compare, asset picking, persisted cache
internal/parse/
  dns.go                         DNS wire encoder + offset-aware parser (RFC 1035, EDNS0, common RR types, compression pointers)
  tls.go                         TLS record / handshake / ClientHello / ServerHello / SNI / ALPN / extensions
  http2.go                       HTTP/2 frame parser + HPACK header decoding
  json.go                        Offset-aware JSON tree builder
  compose.go                     Merges wire + decrypted plaintext into a single frame with layer spans
internal/client/
  presets.go                     Built-in presets + persisted user overrides/custom presets
  log.go                         Context-based stage logger streamed to the UI
  tap.go                         net.Conn / TLS plaintext byte recorders
  h2.go                          Manual HTTP/2 RFC 8484 client (x/net/http2 Framer + hpack)
  dot.go                         RFC 7858 DoT client
  session.go                     Query orchestration, presets, Google JSON → DNS reconstruction
cmd/demo-resolver/               Local self-signed DoH + DoT server for offline testing
frontend/src/                    React + TypeScript UI (packet list, protocol tree, hex viewer)
```

Each parsed `Field` carries `start` and `length` offsets into its packet, and each `Layer` describes a contiguous byte range. The frontend derives a per-byte layer map from these ranges, so clicking a tree node highlights the exact bytes, and clicking a hex byte expands and selects the deepest matching field.

## Development

Requirements: Go 1.26+, Node.js 20+, [Wails CLI v2](https://wails.io/docs/gettingstarted/installation) (`go install github.com/wailsapp/wails/v2/cmd/wails@latest`).

```bash
# Live development (hot reload)
wails dev

# Production build (macOS .app / Windows exe / Linux binary)
wails build

# Run unit + local protocol integration tests
go test -v ./...
```

### Offline demo resolver

Public resolvers may be unreachable in restricted networks. Start the bundled local self-signed resolver:

```bash
go run ./cmd/demo-resolver
# DoH: https://127.0.0.1:8443/dns-query  and  https://127.0.0.1:8443/resolve
# DoT: 127.0.0.1:8853
```

Enter the endpoint in the UI, enable **Skip TLS cert verification** under *DNS flags & options*, and send a query. To test against public resolvers instead, run `LIVE_DNS=1 go test -v ./internal/client`.

## Releases & CI

[`.github/workflows/release.yml`](.github/workflows/release.yml) publishes signed-tag releases automatically:

```bash
git tag 1.0.0
git push origin 1.0.0
```

The workflow runs `npm ci && npm run build` and `go test -v ./...`, then builds and attaches to the GitHub Release:

| Platform | Artifact |
|---|---|
| macOS (universal) | `doh-dot-debugger-<version>-darwin-universal.zip` (contains `.app`) |
| Windows x64 | `doh-dot-debugger-<version>-windows-amd64.zip` (portable `.exe`) |
| Linux x64 | `doh-dot-debugger-<version>-linux-amd64.tar.gz` |
| All | `SHA256SUMS.txt` |

It can also be triggered manually from **Actions → Release → Run workflow**, optionally supplying an existing tag to republish. Versions and the update repository are injected at build time with `-ldflags "-X main.Version=<version> -X main.RepoSlug=<owner/repo>"`.

> macOS note: unsigned apps downloaded from GitHub may need `xattr -cr doh-dot-debugger.app` before first launch.

### Update checks

The app checks `https://api.github.com/repos/liudonghua123/doh-dot-debugger/releases/latest` on startup when auto-check is enabled (default on), throttled to 24 hours and cached at `os.UserConfigDir()/doh-dot-debugger/update.json`. The refresh button in the title bar forces a fresh check; the version chip opens the update dialog with the auto-check toggle, release notes, and download links. Forks can override `RepoSlug` via `-ldflags` (or `UPDATE_API_URL` / `UPDATE_STATE_FILE` for custom endpoints and testing).

## Contributing

Issues and pull requests are welcome. Please run `go test ./...` and `npm run build` in `frontend/` before submitting.

## License

MIT — see [LICENSE](LICENSE).

---

## 中文说明

跨平台的 DoH / DoT 图形化调试工具，基于 **Go + Wails v2 + React/TypeScript** 开发，可逐层可视化加密 DNS 数据包。

- **三种模式**：DoH RFC 8484（POST / GET，真实 HTTP/2）、Google DoH JSON API（同时重建 DNS wire 报文便于对比）、DoT RFC 7858（853 端口，2 字节长度前缀）。
- **真实抓包解析**：在 TCP 连接与 TLS 连接两层挂载字节记录器，对 TLS 握手记录、HTTP/2 帧、HPACK 头部、DNS/JSON 载荷逐字节解析，而非从高层 API 伪造。
- **类 Wireshark 视图**：数据包列表与过滤、可折叠协议树、按协议层着色的十六进制视图（TLS 紫 / HTTP/2 橙 / DNS 绿 / JSON 青），树与 Hex 双向联动高亮，并标出「线上 TLS 密文」与「TLS 解密明文」的分界。
- **辅助能力**：RD/CD/DO/EDNS0、EDNS 客户端子网、自定义超时、自签名证书跳过校验、耗时分解、JSON 导出、浅/深色主题、中英双语切换。
- **实时日志与阶段加载**：点击「发送查询」展示 DNS 编码 → TCP → TLS → HTTP/2 / DoT → 解析 → 完成的分阶段进度、耗时计时与实时日志行；完整日志可在「抓包日志」标签页查看并随 JSON 一起导出。
- **预设管理**：支持新增、编辑、删除、恢复默认预设，持久化到用户配置目录；内置包含 `https://doh.scholar.work/dns-query`。

- **自动 / 手动检查更新**：启动时向 GitHub Releases API 检查新版本（默认开启，24 小时节流并缓存在用户配置目录），顶栏刷新按钮可强制检查；发现新版本时显示更新横幅、更新日志与匹配当前系统的下载链接。

发布：推送 `*.*.*` 版本标签（如 `git tag 1.0.0 && git push origin 1.0.0`）后，`.github/workflows/release.yml` 会先构建前端并运行全部 Go 测试，再生成 macOS universal `.app` zip、Windows x64 便携版 zip、Linux x64 tar.gz 与 `SHA256SUMS.txt`，并发布到 GitHub Release；也可在 Actions → Release 页面手动触发。版本号与更新仓库通过 `-ldflags "-X main.Version=... -X main.RepoSlug=..."` 注入。

开发：`wails dev` 启动热重载，`wails build` 构建跨平台安装包；`go test ./...` 运行解析与本地协议集成测试（需先构建前端以满足 `go:embed`）。离线测试可运行 `go run ./cmd/demo-resolver`，并在界面勾选「跳过 TLS 证书校验」。
