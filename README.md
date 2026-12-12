<h1>
  <img src="assets/logo.svg" alt="avel-xray" width="64" height="64" align="absmiddle">&nbsp;&nbsp;avel-xray
</h1>

<p>
  <a href="https://github.com/nikolaevichsmor/avel-xray/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/nikolaevichsmor/avel-xray/release.yml?label=build" alt="build"></a>
  <a href="https://github.com/nikolaevichsmor/avel-xray/releases/latest"><img src="https://img.shields.io/github/v/release/nikolaevichsmor/avel-xray?label=version" alt="version"></a>
  <a href="https://github.com/nikolaevichsmor/avel-xray/releases/latest"><img src="https://img.shields.io/github/release-date/nikolaevichsmor/avel-xray?label=release%20date" alt="release date"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/nikolaevichsmor/avel-xray" alt="license"></a>
  <a href="https://github.com/XTLS/Xray-core"><img src="https://img.shields.io/badge/core-Xray%20v26.11.9-2563EB" alt="core"></a>
  <a href="https://www.wintun.net/"><img src="https://img.shields.io/badge/TUN-Wintun-0EA5E9" alt="TUN"></a>
</p>

Native Rust VPN client for [Xray-core](https://github.com/XTLS/Xray-core): Win32 GUI on Windows x64 and interactive Terminal UI (TUI) + CLI on Linux x64.

`avel.exe` is under **1 MB**, uses **~4–8 MB of RAM** and **0 MB of GPU VRAM** for the UI (so it never wakes a laptop discrete GPU), and runs no 24/7 `SYSTEM` background service. `avel-core` only runs while connected, inside a Windows Job Object (or `SIGTERM`-managed child process on Linux). In `Global` and process-only routing modes, `geoip.dat` and `geosite.dat` are not loaded into RAM.

<p align="center">
  <img src="assets/gui-connection.png" alt="avel-xray Windows GUI — Connection tab" width="49%">&nbsp;<img src="assets/gui-routing.png" alt="avel-xray Windows GUI — Routing tab" width="49%">
</p>

## Supported Protocols & Transports

| Protocol | URI Schemes | Transports & Security | Notes |
| :--- | :--- | :--- | :--- |
| **VLESS** | `vless://` | `TCP / Raw` (incl. HTTP header), **`XHTTP / SplitHTTP`** (`path`, `host`, `mode`, full `extra` JSON), `WebSocket`, `gRPC` (`gun` / `multi`), `HTTPUpgrade`; `REALITY`, `TLS`, `none` | `xtls-rprx-vision`, `xtls-rprx-vision-udp443`, post-quantum **VLESS Encryption (`ML-KEM-768+X25519`)** |
| **VMess** | `vmess://` | `TCP / Raw` (incl. HTTP header), `XHTTP / SplitHTTP`, `WebSocket`, `gRPC` (`gun` / `multi`), `HTTPUpgrade`; `TLS`, `none` | v2rayN base64 JSON, `auto` / AEAD ciphers |
| **Trojan** | `trojan://` | `TCP / Raw`, `XHTTP / SplitHTTP`, `WebSocket`, `gRPC`, `HTTPUpgrade`; `TLS`, `REALITY` | uTLS fingerprint (`fp`), `alpn`, `sni` |
| **Shadowsocks** | `ss://` | TCP + UDP | SIP002 & legacy base64 URIs, AEAD & **Shadowsocks-2022** (`2022-blake3-*`); SIP003 plugins are not supported by Xray-core |
| **Hysteria2** | `hy2://`, `hysteria2://` | Native Xray 26.x Hysteria v2 (QUIC/TLS) | **`salamander`** UDP obfuscation (`obfs=salamander`), `sni`, `alpn` |
| **WireGuard** | `wireguard://`, `wg://` | Userspace WireGuard (`noKernelTun`) | `publickey`, `presharedkey`, `address`, 3-byte `reserved` (WARP), custom `mtu` |
| **SOCKS5** | `socks5://`, `socks://` | Direct outbound | Optional `user:pass` authentication |
| **HTTP / HTTPS** | `http://`, `https://` | Plain HTTP or TLS (`https://`) | Optional `user:pass` authentication |

> [!NOTE]
> Xray-core 26.x removed `allowInsecure` from TLS settings; strict TLS certificate verification is always enforced.

## Networking, DPI Bypass & Routing

- **System Proxy & TUN modes:** System Proxy (`SOCKS5` + `HTTP`) works without administrator/root rights. TUN mode uses signed **Wintun** on Windows (automatic one-click UAC relaunch; elevated Task Scheduler logon autostart with no UAC prompt) and netlink TUN on Linux (auto-detects `systemd-resolved` DNS and captures IPv6 via `::/1` + `8000::/1` when IPv6 is enabled in the kernel).
- **Fail-closed Kill-Switch & leak protection (Windows):** In TUN mode, Xray's WFP filters (`dns`, `misconfigtun`) block non-TUN DNS (`53`/`853`, `windnsclient`) and IPv6 leaks, stale pre-VPN external TCP sockets are reset on connect, and a post-PnP guard locks `Metric=0` and `0.0.0.0/0` on `avel0`. When **Kill-Switch** is checked, `avel.exe` additionally holds its own dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) permitting only loopback, `avel-core.exe`, the active `avel0` interface, and non-DNS LAN subnets. If `avel-core.exe` crashes or exits unexpectedly, non-LAN traffic stays blocked with 0 ms leak gap while `avel.exe` retries up to 3 times; if reconnect fails, the lock stays engaged until you click **Unlock / Reset**, uncheck Kill-Switch, or exit `avel.exe` (kernel cleans up the dynamic session automatically on process exit/reboot).
- **DPI bypass (Xray-core 26.x):** Toggleable **TCP TLS Fragment** (`finalmask` `tlshello` on TCP/WS/gRPC/XHTTP/HTTPUpgrade TLS & REALITY), **UDP Noise** (`finalmask` on Hysteria2 and WireGuard, stackable with Salamander), and **Mux (XUDP)** (automatically skipped on incompatible Vision/XHTTP/QUIC/WG outbounds).
- **Split & multi-server routing:** Three presets (`Global`, `Direct LAN + RU`, `Custom Rules` with default `Proxy` or `Direct`). Match by `.exe` process (with running-app picker and file browser), domain (`domain:`, `full:`, `regexp:`, `keyword:`, `geosite:` with automatic URL/`*.`/`www.` cleanup), or IP/CIDR/`geoip:`. Route each rule to `Active Server`, `Direct`, `Block`, or **a second VPN server simultaneously** (`node:<server>`). Includes one-click `+ RU Direct` (with local RU GeoDNS `77.88.8.8`) and `+ Block Ads` presets.
- **DNS & Sniffing:** Configurable Remote DNS (DoH `https://`, DoT `tls://`, DoQ `quic://`, `tcp://`, or IP) routed through the VPN with automatic fallback, redundant local bootstrap DNS (`8.8.4.4` + `1.1.1.1`), QUIC (`UDP/443`) blocking on both TUN and SOCKS5, and configurable Sniffing (`http`, `tls`, `quic`) + `destOverride` / `routeOnly`.
- **Subscriptions & diagnostics:** Multi-subscription management (Base64 and plain-text), non-destructive merge keeping manual nodes and ping results, `profile-title`, `subscription-userinfo`, `profile-update-interval` auto-refresh, proxy fallback when connected, optional `x-hwid` headers (off by default, HTTPS-only), clipboard import (`Ctrl+V`), edit/rename/Copy URI, direct physical-interface **TCP Ping**, and batched end-to-end **Real Ping** (`HTTPS /generate_204`).

## Download

### Windows x64 (GUI)

1. Download `avel-xray-<version>-windows-x64.zip` from [Releases](https://github.com/nikolaevichsmor/avel-xray/releases).
2. Extract to a folder and run `avel.exe`.
   - Portable by default: `state.json` and `routing_custom.txt` are stored next to `avel.exe` when the folder is writable.
   - **Recommended when using elevated Autostart:** extract to a non-user-writable directory such as `C:\Program Files\avel-xray` so standard processes cannot modify elevated binaries. When the install folder is read-only, `avel.exe` automatically stores `state.json`, `routing_custom.txt`, and `runtime_config.json` in `%LOCALAPPDATA%\avel-xray`.
3. Paste a subscription URL or proxy link (`vless://`, `vmess://`, `trojan://`, `ss://`, `hy2://`, `wireguard://`, `socks5://`, `http://`), click **Update** or **Add** (or press `Ctrl+V` in the server list), select a server, and click **Connect**.

Or install via [Scoop](https://scoop.sh/):

```powershell
scoop bucket add avel-xray https://github.com/nikolaevichsmor/avel-xray
scoop install avel-xray/avel-xray
```

### Linux x64 (TUI & CLI)

1. Download `avel-xray-<version>-linux-x64.tar.gz` from [Releases](https://github.com/nikolaevichsmor/avel-xray/releases) and extract it:

```bash
tar -xzf avel-xray-<version>-linux-x64.tar.gz
cd avel-xray
./avel          # interactive 3-tab Terminal UI (use `sudo ./avel` for TUN mode)
```

2. Scriptable CLI commands:

```bash
./avel sub add <url>
./avel sub update
./avel list
./avel import <uri-or-file>
./avel ping --real
./avel connect --proxy
sudo ./avel connect --tun --routing ru
./avel geo update
```

## Security & Release Verification

Every GitHub Release is compiled by GitHub Actions from this repository with SHA-256-pinned official `Xray-core` and `Wintun` binaries, signed with **Ed25519** (`SHA256SUMS.txt.sig` / `SHA256SUMS-linux.txt.sig`), and accompanied by **GitHub Artifact Build Provenance Attestations**.

### Built-in update verification (Windows)

Before installing an update, `avel.exe`:
1. Pins release metadata and asset downloads strictly to `api.github.com`, `github.com`, and `*.githubusercontent.com` over HTTPS (blocking redirects to untrusted hosts or HTTP).
2. Verifies the Ed25519 signature of `SHA256SUMS.txt` (`SHA256SUMS.txt.sig`) against the embedded public key ([avel-release.pub](avel-release.pub)).
3. Verifies SHA-256 of the downloaded archive, then re-verifies SHA-256 of the archive and extracted `avel.exe`, `core/avel-core.exe`, and `core/wintun.dll` immediately before replacing files, with automatic backup and rollback on copy error.
4. GeoIP/GeoSite updates (`geoip.dat`, `geosite.dat`) are verified against upstream `.sha256sum` files from `XTLS/Xray-rules-dat` on both Windows and Linux before replacing existing files.

### Manual verification

Release signing public key ([avel-release.pub](avel-release.pub)):

```text
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA4G/n5J+sNihLsPudTmoqqsEvFFR/66idgrBtyCsDSPk=
-----END PUBLIC KEY-----
```

1. **Verify the Ed25519 signature of `SHA256SUMS.txt`** (using OpenSSL 3.x / Git Bash / Linux):

```bash
openssl pkeyutl -verify -pubin -inkey avel-release.pub -rawin \
  -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

2. **Verify archive SHA-256 checksum:**

```bash
# Linux / Git Bash
sha256sum -c SHA256SUMS-linux.txt --ignore-missing
```

```powershell
# Windows PowerShell
Get-FileHash .\avel-xray-v1.0.0-windows-x64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

3. **Verify GitHub Actions build provenance** (optional, requires [GitHub CLI](https://cli.github.com/)):

```bash
gh attestation verify avel-xray-v1.0.0-windows-x64.zip --repo nikolaevichsmor/avel-xray
gh attestation verify avel-xray-v1.0.0-linux-x64.tar.gz --repo nikolaevichsmor/avel-xray
```

### Operational security notes

- **Allow LAN:** Binds local `SOCKS5` and `HTTP` inbounds to `0.0.0.0` without authentication. Only enable on trusted local networks. Access to host loopback (`127.0.0.0/8`, `::1/128`) from LAN proxy inbounds is blocked automatically.
- **DLL & config hygiene:** Windows DLL search order is locked to `System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), `state.json` and `runtime_config.json` are written with mode `0600` on Linux, and temporary runtime configs are deleted on disconnect and cleaned up on startup.

## Build from source

Requirements: Rust toolchain (`rustup`).

1. Place runtime files into `core/`:
   - Windows: `avel-core.exe` (official `xray.exe` from [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases)) and `wintun.dll` (amd64 build from [wintun.net](https://www.wintun.net/))
   - Linux: `avel-core` (official `xray` binary from [XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases), `chmod +x`)
   - Both: `geoip.dat` and `geosite.dat` (from Xray-core release or [XTLS/Xray-rules-dat](https://github.com/XTLS/Xray-rules-dat))
2. Run tests and build:

```bash
cargo test --locked
cargo build --release --locked
```

Copy `target/release/avel.exe` (Windows) or `target/release/avel` (Linux) next to the `core/` folder.

## License

Licensed under [GNU GPL-3.0](LICENSE). Bundled components and crate licenses are listed in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
