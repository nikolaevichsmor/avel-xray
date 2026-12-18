# Changelog

All notable changes to `avel-xray` are documented in this file.

## [1.0.1] - 2026-12-18

### Fixed
- **Tray icon persistence in Admin/TUN mode (Windows):** Allow `TaskbarCreated` through UIPI (`ChangeWindowMessageFilterEx`), recover dropped tray icons when `Shell_NotifyIconW(NIM_MODIFY)` fails, and re-verify the tray icon after sleep resume, window restore, and startup (closing the logon race before `explorer.exe` is ready).
- **Re-entrant `WM_CLOSE` window destruction:** Never forward re-entrant `WM_CLOSE` to `DefWindowProcW` while `AppContext` is borrowed; re-post `WM_CLOSE`, `WM_SHOW_EXISTING`, and `TaskbarCreated` safely, and always exit the message loop cleanly on `WM_DESTROY` with fallback disconnect cleanup.
- **Single-instance focus over elevated process:** Treat `CreateMutexW` `ERROR_ACCESS_DENIED` as an existing elevated instance so launching a non-elevated shortcut brings the running window to front instead of starting a duplicate.
- **Server ping under WFP Kill-Switch:** Automatically run `TCP Ping` through temporary `avel-core.exe` (`Real Ping` bound to the physical interface) while Kill-Switch is active instead of timing out on WFP-blocked direct sockets; add `77.88.8.8` DNS fallbacks and raise the Real Ping receive timeout to 4000 ms.

## [1.0.0] - 2026-12-12

### Security
- **Ed25519 release signing:** Auto-updater now verifies `SHA256SUMS.txt.sig` against the embedded Ed25519 public key (`avel-release.pub`) before trusting checksums or downloading updates.
- **Update domain pinning & TOCTOU protection:** Release metadata and download URLs are pinned to trusted GitHub HTTPS hosts (including final redirect checks). The Windows self-update helper re-verifies SHA-256 of the zip and extracted `avel.exe`, `core/avel-core.exe`, and `core/wintun.dll` immediately before replacing files, with automatic backup and rollback on copy failure.
- **Fail-closed WFP Kill-Switch (Windows):** `avel.exe` now owns a dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) when Kill-Switch is enabled in TUN mode. If `avel-core.exe` crashes or exits unexpectedly, non-LAN IPv4/IPv6 and DNS traffic remain blocked with 0 ms leak gap across automatic reconnect attempts and stay locked until manual unlock/disconnect or process exit.
- **Verified GeoIP/GeoSite updates:** Both Windows and Linux now verify downloaded `geoip-lite.dat` and `geosite.dat` against official upstream `.sha256sum` files from `XTLS/Xray-rules-dat` before replacing existing files.
- **Allow LAN SSRF protection:** Block `127.0.0.0/8` and `::1/128` on `socks-in` and `http-in` when `Allow LAN` is enabled.
- **Linux TUN IPv6 leak closure:** Capture IPv6 traffic into `avel0` (`fd21::1/126`, `::/1`, `8000::/1`) when IPv6 is enabled in the Linux kernel.
- **Read-only install folder & private config permissions:** Windows automatically stores `state.json`, `routing_custom.txt`, and `runtime_config.json` in `%LOCALAPPDATA%\avel-xray` when installed in a protected folder like `C:\Program Files\avel-xray` (keeping portable mode when writable). Linux writes `state.json` and `runtime_config.json` with `0600` permissions. Stale `runtime_config.json` files are cleaned on startup.
- **HWID over HTTPS only:** Never transmit `x-hwid` / device headers over plain `http://` subscription URLs.
- **GitHub Build Provenance Attestations:** Release workflow now attaches verifiable SLSA provenance attestations for both Windows and Linux archives.

### Fixed
- **Win32 `wnd_proc` re-entrancy safety:** Replaced raw `&mut AppContext` dereferencing with `RefCell<AppContext>` + immutable paint handles + deferred modal queue, eliminating re-entrant aliasing UB during dialogs, context menus, and `DestroyWindow`.
- **Stale index on Edit / Rename:** Server Edit and Rename now re-locate the edited server by full `NodeIdentityKey` after modal closure instead of reusing a pre-modal list index.
- **RU GeoDNS in Custom routing:** Scoped local RU GeoDNS (`77.88.8.8`) is now enabled when `Custom (Default=Proxy)` contains enabled direct RU domain rules (such as the `+ RU Direct` preset).
- **Autostart path validation:** `AvelAutostart` and `HKCU\Run` checks now verify the registered executable path matches the running `avel.exe` and log a warning when pointing to a different directory.
- **Share URI export & protocol parity:** `to_share_uri()` now preserves all VLESS, Trojan, Hysteria2, WireGuard, VMess, and HTTPS proxy parameters after editing; fixed default Shadowsocks cipher mismatch (`aes-256-gcm`), VMess `protocol_tag()` TLS display, and `NodeIdentityKey` fields across GUI and TUI.
- **URI parser validation:** Reject empty hosts, port `0`, and empty Hysteria2 passwords; map VMess gRPC `type=multi` to `mode=multi`.
- **Consistent QUIC blocking & bootstrap DNS:** Apply `block_quic` (`UDP/443`) to `socks-in` as well as `tun-in`; add `1.1.1.1` as fallback bootstrap DNS after `8.8.4.4`.
- **Low RAM stability with Geo databases:** Raise `LowRam` `GOMEMLIMIT` from `48MiB` to `96MiB` when GeoIP/GeoSite rules are active to avoid GC thrashing and OOM exits.

### Changed
- **Idle tray CPU reduction (Windows):** Skip hidden control updates and redundant `Shell_NotifyIconW` calls when minimized to tray; refresh traffic stats immediately when opening the window.
- **Documentation & release notes:** Rewrote `README.md` with a full protocol/transport matrix (highlighting `XHTTP / SplitHTTP`, `REALITY`, post-quantum `ML-KEM-768+X25519`, `Hysteria2`, `WireGuard`) and verification instructions; updated `THIRD_PARTY_LICENSES.txt` for all Windows and Linux dependencies.

## [0.3.0] - 2026-11-24

### Added
- Native Linux x64 interactive 3-tab Terminal UI (Ratatui) and scriptable CLI (`list`, `sub`, `import`, `ping`, `connect`, `geo update`).
- Linux TUN (`avel0`) with `systemd-resolved` auto-DNS detection, physical interface binding (`SO_BINDTODEVICE`) for TCP Ping, and batched Real Ping.
- Unified GitHub Actions release pipeline building and packaging Windows x64 and Linux x64 archives with SHA-256 checksums.

### Fixed
- Bounded TCP Ping DNS/socket waits, blocked fake 1 ms unbound fallback when TUN is active, added Real Ping batch watchdog and cancellation.
- Automatically strip URLs, wildcards, and `www.` prefixes in domain routing rules.

## [0.2.1] - 2026-11-20

### Added
- Multi-protocol support: VMess, Trojan, Shadowsocks (incl. SS-2022), Hysteria2 (`salamander`), WireGuard, SOCKS5, HTTP/HTTPS.
- Multi-subscription management, clipboard import, server edit/rename/Copy URI, Real Ping, DPI controls (TLS Fragment, UDP Noise, Mux), GeoIP/GeoSite updater, and self-updater.

## [0.2.0] - 2026-11-20

### Added
- Tabbed Win32 GUI with Custom Routing Rules (per-process, domain, IP, multi-server routing) and Settings tab.

## [0.1.1] - 2026-11-19

### Fixed
- TUN route locking, post-PnP default route guard, and pre-VPN TCP connection reset.

## [0.1.0] - 2026-11-19

### Added
- Initial portable Windows x64 native Win32 GUI client for Xray-core (`VLESS` + `Wintun` TUN / System Proxy).
