# OpenPrinterDriver — Prior Art, Tech Stack & Pre-Design Security Threat Model

> **Historical snapshot:** Phase 1 pre-implementation research report. Early draft port numbers (e.g., `16311`/`16312`) and Web-UI-first drafts were later finalized in [`README.md`](../../README.md) and [`docs/SECURITY.md`](../SECURITY.md) as `:16310` loopback IPP, default Native UI over OS-ACL local IPC, and opt-in `:16311` Web UI.

> **Scope:** Prior art & open-source landscape, Windows 11 native capabilities (Ponytail Rung 4), tech stack decision matrix (Go 1.27 vs Rust 1.98 vs C#/.NET 10 NativeAOT vs Hybrid), and CSO-grade pre-design security threat model.  
> **Design Constraints:** `/ponytail` (simplest working architecture, stdlib/native first, minimal dependencies, zero bloat), `/cso` (defense-in-depth, zero unsigned drivers, zero silent LAN trust), Windows 11 primary (optional cross-platform).  
> **Available Local Toolchains:** Go 1.27.0, Rust/Cargo 1.98.1, .NET 10.0.403 (C#), Node 22.20.0, Python 3.12.9, CMake, Visual Studio 2022/18, Windows Kits 10.0.26100.0.

---

## Executive Summary

1. **Recommended Stack — Go 1.27 (`CGO_ENABLED=0`), Single Static Executable (~10–14 MB core):**
   - Best fit under both **Ponytail** (~4–6 direct dependencies vs 150–300 transitive crates in Rust) and **CSO** (stdlib `http.CrossOriginProtection` for CSRF, XXE-immune stdlib `encoding/xml`, `crypto/tls` TOFU pinning, memory-safe networking, zero CGo, built-in race detector).
   - Leverages **`OpenPrinting/goipp`** (BSD-2-Clause, pure Go RFC 8010/8011 codec, zero dependencies, battle-tested in OpenPrinting's `ipp-usb`), `net/http`, `embed.FS`, `image/*`, and `golang.org/x/sys/windows`.
   - **Critical Ponytail Rung 4 Insight (No External Ghostscript/Poppler Needed):** When Windows 11 prints from *any* application through Windows' inbox signed **`Microsoft IPP Class Driver`** to our local loopback IPP server advertising `image/pwg-raster`, **Windows itself performs all document/font/PDF/GDI/Direct2D rendering into `image/pwg-raster` bitmaps before bytes ever reach our daemon.** Our engine then runs 100% pure-stdlib pixel transforms (N-up, BT.709 grayscale, 1-bit Floyd-Steinberg dithering, manual duplex reordering) and encodes PWG Raster / URF / PCLm / PCL.
   - **Direct PDF Uploads (Web UI / CLI) to Raster-Only Printers:** Pass `application/pdf` natively when the target printer supports it; when headless PDF-to-raster is required for raster-only printers, embed **`klippa-app/go-pdfium` via Wazero WebAssembly** (pure Go, zero CGo, zero host filesystem mount, memory-sandboxed against PDFium C++ parser CVEs, works identically in Session 0 Windows Services and cross-platform — optional build tag if keeping base binary ~10 MB).
   - **Runner-up:** **Rust 1.98** (strongest if pure-native <12 MB binary with in-process memory-safe PDF rendering via `hayro` + first-party `windows` crate is prioritized over minimal dependency tree and CJK/encrypted-PDF maturity).
2. **Windows Native Leverage (What to Use vs Avoid):**
   - **USE:** `Microsoft IPP Class Driver` (inbox signed, WPP-compatible, renders apps to PWG Raster), Windows `DnsServiceBrowse` / `DnsStartMulticastQuery` (`dnsapi.dll`) as a firewall-safe discovery layer alongside pure-Go mDNS/WS-Discovery/SNMP, Windows DPAPI (`CryptProtectData`), explicit Windows DACLs (`SetNamedSecurityInfo`), Win32 `Shell_NotifyIconW`.
   - **AVOID in Session 0 Service:** `Windows.Data.Pdf.PdfDocument` and `IXpsRasterizer` rely on WinRT/Direct3D/Direct2D and fail or crash under Session 0 isolation unless forced to WARP or moved to a User Session 1+ helper. Do **not** advertise `application/oxps` on our local IPP server so Windows never sends us OXPS.
3. **Non-Negotiable CSO Security Architecture:**
   - **Dual-Port Loopback Isolation (`127.0.0.1` only):** Separate the **IPP Loopback Port** (spoken to by Windows `spoolsv.exe`; rejects any request bearing browser `Origin`/`Sec-Fetch-Site` headers or non-`application/ipp` Content-Type, plus strict `Host` allowlist) from the **Web UI / REST API Port** (strict `Host` allowlist + Go 1.25+ `http.CrossOriginProtection` + zero CORS + 256-bit Bearer/HttpOnly-Strict session token + strict SSRF egress filter).
   - **Encrypted-at-Rest Ephemeral Spool:** Per-job AES-256-GCM DEK (cryptographic erasure defeats SSD wear-leveling) inside a protected-DACL directory using explicit SIDs (avoiding the Windows `OW` SDDL pitfall), with strict memory/disk/pixel-bomb quotas.
   - **Zero Blind LAN Trust:** Zero auto-adding of discovered printers, zero shell-outs/PPDs (eliminating the `CVE-2024-47176` CUPS RCE class), bounded IPP/mDNS/XML/SNMP parsers, and **RFC 8010 / RFC 7435 IPPS TOFU SPKI pinning** with hard-fail on cert mismatch and zero silent IPPS→IPP downgrade.
   - **Least-Privilege Safe Install:** Runs as `NT AUTHORITY\LocalService` + per-service virtual SID (never `LocalSystem`), zero unsigned drivers, idempotent install/uninstall, strictly tagged queues/ports that **never touch pre-existing user printers**.

---

## 1. Prior Art & Open-Source Landscape (Search Before Building)

### 1.1 Printing Frameworks, Daemons & Bridges

| Project | Language & License | Architecture & Relevance | Windows Reality & Why Not Adopt Wholesale |
| :--- | :--- | :--- | :--- |
| **CUPS** (OpenPrinting) | C (Apache-2.0 w/ LLVM exception) | Industry-standard POSIX IPP print spooler + filter pipeline (`cups-filters`). | POSIX-only (`launchd`/`systemd`, Unix sockets, PPD legacy); massive attack surface (see §3.2 `CVE-2024-47176` chain). |
| **PAPPL** (OpenPrinting / M. Sweet) | C (Apache-2.0 w/ LLVM exception) | Modern "Printer Application" framework replacing legacy drivers; exposes IPP Everywhere + PWG Raster + embedded web UI. | Added MSVC Windows 10+ build support in v1.1, but C memory-safety exposure, MSVC/C dependency chain (`libcups`, `libjpeg`, `libpng`, `openssl`), and POSIX-first daemon assumptions violate Ponytail minimalism. **Great protocol reference**, poor Windows single-binary base. |
| **`ipp-usb`** (OpenPrinting / A. Pevzner) | Go (BSD-2-Clause) | HTTP/IPP reverse proxy turning IPP-over-USB printers into local HTTP endpoints; queries printer capabilities via `goipp`. | **Gold-standard architectural prior art** for a Go IPP loopback daemon. Linux-bound via `libusb`/`Avahi`/`udev`/`systemd` (Windows has inbox IPP-over-USB), but its **Go + `OpenPrinting/goipp` + `net/http`** architecture translates directly to OpenPrinterDriver. |
| **PaperCut Mobility Print / `ipp-server` / `print-bridge`** | Mixed (Proprietary / JS / Python) | Proves the **Local IPP Loopback / Driverless Proxy** pattern: expose standards-compliant IPP to Windows inbox `Microsoft IPP Class Driver` so zero vendor drivers are ever installed. | Mobility Print is proprietary; JS/Python `ipp-server` implementations require heavy runtimes (Node/Python) and lack production Windows spool/resilience guarantees. |
| **WinPrint** (Inbox vs `tig/winprint`) | Inbox Win32 DLL / C# TUI (`tig/winprint`) | Windows' inbox `WinPrint` print processor handles RAW/EMF spooling inside `spoolsv.exe`. `tig/winprint` is an unrelated code/Markdown formatting print utility. | Neither solves network printer IP drift or driverless IPP resilience. |
| **Mopria / Windows Modern Print Platform** | Windows Inbox | Windows 10/11 ships **`Microsoft IPP Class Driver`** (Mopria-certified) + **Windows Protected Print Mode (WPP)**, phasing out third-party V3/V4 drivers. | Native Windows IPP/WSD fails on DHCP IP changes, WSD stale-Ready hangs, manual duplex, N-up quirks, and legacy non-IPP printers. **Our opportunity:** sit cleanly behind `Microsoft IPP Class Driver` via loopback IPP so we inherit Microsoft's signed driver and WPP compatibility while replacing flaky WSD/vendor transport with our resilient engine. |

### 1.2 IPP Protocol Libraries (Verified)

| Library | Ecosystem | License | Maintenance (2025–2026) | Client & Server Support | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`github.com/OpenPrinting/goipp`** | Go (pure Go, 0 deps) | BSD-2-Clause | **Active** (OpenPrinting org; `v1.2.0` Apr 2025 + ongoing commits) | Full RFC 8010/8011 encoder/decoder (`DecodeBytes`/`EncodeBytes`) over stdlib `net/http`. Powers `ipp-usb`. | **Best-in-class.** Minimal, zero dependencies, institutional backing, works identically for IPP client + loopback IPP server. |
| `github.com/phin1x/go-ipp` | Go (pure Go, 0 deps) | MIT | Quiet / stable community | Higher-level IPP 2.0/CUPS **client** wrapper (`PrintFile`, etc.). Weak for server side. | Skip — `goipp` covers both server and client with higher standards rigor. |
| **`ipp`** (crates.io) | Rust (pure Rust) | MIT / Apache-2.0 | **Active** | Full RFC 8010/8011 client (`reqwest`/`ureq`, `rustls`/`native-tls`) + `IppRequestResponse` structs usable for servers (no built-in server router; companion crates **`ippper`** and **`ipp-printer-app`** wrap server boilerplate over `axum`). | **Strong Rust choice**, though server side has less institutional hardening than `OpenPrinting/goipp`. |
| `SharpIpp` | C# (.NET) | MIT | **Stale** (last updated ~2022) | IPP 1.1 client/server. | Avoid — superseded by `SharpIppNext`. |
| **`SharpIppNext`** (v5.x) | C# (.NET 8–10) | MIT | **Active** (Daniel Klecha) | Zero-reflection, Roslyn source-gen, **NativeAOT-compatible**, IPP 1.0–2.2 client + server (`ISharpIppClient` / `ISharpIppServer`), >70 ops. | **Best C# option** if choosing .NET 10 NativeAOT. |

### 1.3 PDF / Raster Rendering Libraries (Zero External Ghostscript/Poppler Constraint)

| Engine / Library | Ecosystem | License | Session 0 Safe? | Rendering Quality & Key Caveats | Binary Overhead |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Windows Inbox `Microsoft IPP Class Driver`** | OS-Native (Windows 11) | Inbox OS | **Yes** (`spoolsv.exe`) | **Ponytail Rung 4 MVP:** Renders *any* Windows app (Word, Chrome, Edge, Acrobat, Photos) directly to **`image/pwg-raster`** (PWG 5102.4) before it hits our local IPP server. Zero PDF rasterizer needed for OS print jobs! | **0 MB** |
| **`pdfcpu`** | Go (pure Go) | Apache-2.0 | Yes | **Does NOT rasterize PDFs to images!** Structure-only (merge/split/extract/inspect). Cannot convert PDF → PWG Raster. | N/A |
| **`klippa-app/go-pdfium` (Wazero WASM)** | Go (pure Go, `CGO_ENABLED=0`) | Apache-2.0 / BSD (PDFium) | **Yes** (pure CPU Wasm) | Chrome-grade PDFium rendering (CJK, encrypted PDFs, complex vector graphics). **Security bonus:** runs C++ PDFium inside a zero-filesystem Wazero Wasm sandbox. **Caveats:** 32-bit Wasm 4 GB ceiling; Wasm linear memory isn't returned to OS until pool worker is recycled (must recycle workers after large docs). | **+15–25 MB** (embedded `.wasm`) |
| `go-fitz` / **MuPDF** | Go/C (CGo) | **AGPL-3.0** | Yes | Fast and accurate, but **AGPL license is viral/incompatible** with permissive MIT/Apache distribution and requires CGo toolchain on Windows. | +15–20 MB (CGo) |
| **`hayro`** (`LaurenzV/hayro`) | Rust (pure Rust, `#![forbid(unsafe_code)]`) | MIT / Apache-2.0 | **Yes** (CPU-only via `kurbo`/`vello_cpu`) | Modular (`hayro-syntax`, `hayro-interpret`, `hayro`, JPEG2000/JBIG2/CCITT), tested against 1,500+ PDFBox/pdf.js files. **Known v0.x gaps:** no password-protected PDFs, gaps on isolated/knockout transparency groups, and **non-embedded CJK fonts** can render blank/missing glyphs. | **+2–5 MB** (with base fonts/CMaps) |
| **`pdfium-render`** | Rust (C++ FFI) | MIT / Apache-2.0 | Yes | Full Chrome PDFium fidelity, 64-bit native speed. **Caveats:** Requires shipping/extracting external `pdfium.dll` (~6–8 MB) per arch, and runs C++ PDF parser **unsandboxed in-process** unless isolated in a restricted child process. | +6–8 MB external DLL |
| **`Windows.Data.Pdf.PdfDocument`** | WinRT (Windows 10/11 OS) | Inbox OS | **NO (Hazard!)** | Works in **unpackaged Win32 User-Session (Session 1+)** apps in C# (CsWinRT) & Rust (`windows` crate). **Fails/crashes in Session 0 Windows Services** (COM/user-hive activation + Direct3D `D3D11: Removing Device` crashes without explicit WARP + desktop context). Impractical from Go (no WinRT projection). | **0 MB** (Windows-only) |
| **Poppler** / **Ghostscript** / **`print-pdf`** | C++ / C / Node | GPL / AGPL | Yes | External binaries/DLLs + GPL/AGPL licensing — violates zero-install and permissive constraints. **Rejected.** | High / external |

### 1.4 mDNS / DNS-SD, WS-Discovery & SNMP Libraries (Windows Verified)

| Protocol | Go 1.27 | Rust 1.98 | C# / .NET 10 NativeAOT | Windows-Specific Gotchas |
| :--- | :--- | :--- | :--- | :--- |
| **mDNS / DNS-SD** | **`brutella/dnssd`** (MIT, active, pure Go RFC 6762/6763). **Avoid** `grandcat/zeroconf` (stagnant ~2021, multi-homed/IPv6 bugs) and `libp2p/zeroconf` (defers upstream). | **`mdns-sd`** (MIT/Apache-2.0, active, pure Rust RFC 6762/6763). | `Makaretu.Dns.Multicast.New` / `Zeroconf` — **reflection/NativeAOT trimming warnings (`IL2026`/`IL3050`)**; NativeAOT often requires custom UDP 5353 parser. | 1) **Port 5353 conflict** with Windows `DNS Client` (`svchost`) & Chrome/Bonjour (requires `SO_REUSEADDR` and careful binding). 2) **Windows Firewall** silently drops inbound UDP 5353 on **Public** profiles or unsigned `.exe`s. 3) **Multi-homed VPN/WSL/Hyper-V** black-holes default `0.0.0.0` multicast — MUST enumerate active physical `net.Interface`s explicitly. 4) Multicast loopback off by default (breaks same-host tests unless explicitly enabled). |
| **Windows Native mDNS** | Syscall to `dnsapi.dll` (`DnsServiceBrowse`, `DnsStartMulticastQuery`) via `golang.org/x/sys/windows`. | First-class via `windows::Win32::Networking::WinDns`. | P/Invoke `dnsapi.dll`. | **Big Pro:** Routes through OS `DNS Client` (bypasses app Firewall prompts & UDP 5353 bind conflicts!). **Big Cons:** Misses departure/TTL-0 removal events (must layer app-level TTL expiry!), 255-byte TXT chunk limits, UTF-8 vs UTF-16 `DNS_RECORD` casting pitfalls. **Strategy:** Use as a **supplementary discovery signal** alongside pure-Go multicast/WS-Discovery! |
| **WS-Discovery (UDP 3702)** | Stdlib `net.ListenUDP` + stdlib `encoding/xml` (~150 LOC, **XXE-safe by default**). | `std::net::UdpSocket` + `quick-xml` (~180 LOC, XXE-safe). | `System.Net.Sockets.UdpClient` + `XmlReader` (`DtdProcessing.Prohibit`). | Same multi-homed interface binding rule (`239.255.255.250:3702` per active LAN adapter). |
| **SNMP v1/v2c** | **`gosnmp/gosnmp`** (BSD-3-Clause, active, pure Go) — or ~150 LOC stdlib read-only ASN.1 BER GET client (Ponytail!). | **`snmp2`** (zero-dep active pure Rust fork of `snmp`). | `Lextm.SharpSnmpLib` (active; check NativeAOT trimming). | Read-only UDP 161 unicast `GET` only; works cleanly through outbound stateful firewall without inbound rule! |

### 1.5 Windows 11 Native Capabilities Audit (Ponytail Rung 4)

| Windows 11 Native Component | Ponytail Rung 4 Verdict | Exact Role in OpenPrinterDriver |
| :--- | :--- | :--- |
| **`Microsoft IPP Class Driver`** (Inbox, Microsoft-signed) | **USE (Core Foundation)** | Eliminates custom V3/V4 kernel/user drivers, WHQL signing, and WPP breakage. Automatically translates *every* Windows application print job to `image/pwg-raster` (or `application/pdf` / `application/PCLm`) over loopback HTTP/IPP. |
| **Windows Native mDNS (`dnsapi.dll`: `DnsServiceBrowse` / `DnsStartMulticastQuery`)** | **USE (Secondary/Fallback Signal)** | Zero-firewall-friction LAN discovery on locked-down Windows 11 profiles. Pair with custom liveness/TTL timers (since Windows drops goodbye/TTL-0 events) and pure-Go multicast + WS-Discovery + SNMP. |
| **Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)** | **USE (Key Wrapping)** | Wraps persisted per-job spool encryption keys (if cross-reboot durable recovery is enabled) and TOFU trust-store integrity secrets without hardcoding or managing master passwords. |
| **Windows Security / DACL (`SetNamedSecurityInfo`, `ConvertStringSecurityDescriptorToSecurityDescriptor`)** | **USE (Mandatory CSO Control)** | Enforces strict service/user-only NTFS ACLs on spool and state directories (explicit SIDs, protected DACL `D:P`). |
| **Windows SCM (`StartServiceCtrlDispatcher`) + Win32 `Shell_NotifyIconW`** | **USE (Split Service + Tray)** | Standard Session 0 background service (`LocalService`) paired with Session 1+ system tray launcher (same single `.exe`, invoked with `service` vs `tray` subcommand). |
| **`Windows.Data.Pdf.PdfDocument` & `PdfCreateRenderer`** | **AVOID in Core Service** | Unsafe/fragile in Session 0 due to Direct3D/WinRT activation & `D3D11: Removing Device` crashes unless isolated in User Session 1+ with explicit WARP fallback. Unnecessary for OS print jobs (handled by `Microsoft IPP Class Driver`). |
| **Windows XPS Document API (`IXpsRasterizer`)** | **AVOID (YAGNI)** | Same Session 0 Direct2D/WARP hazard. Simply omit `application/oxps` from our IPP server's `document-format-supported` so Windows never sends us OXPS. |
| **Windows Imaging Component (WIC)** | **AVOID (YAGNI)** | Unnecessary COM surface; Go stdlib `image/png` + `image/jpeg` covers image decoding portably and memory-safely. |

---

## 2. Tech Stack Decision Matrix

### 2.1 Side-by-Side Evaluation

| Criterion | **Go 1.27 (`CGO_ENABLED=0`)** | **Rust 1.98** | **C# / .NET 10 NativeAOT** | **Hybrid (Go Core + C#/Rust Helper)** |
| :--- | :--- | :--- | :--- | :--- |
| **Single Static Executable / Zero Runtime** | **Excellent.** One `.exe`, zero DLLs, zero `.NET`/VC++ redistributable, cross-compiles cleanly. | **Excellent.** One `.exe` (unless bundling external `pdfium.dll`). | **Good.** `<PublishAot>true</PublishAot>` produces single `.exe`, but AOT trimming breaks reflection-based NuGet libs silently. | **Poor (Violates Ponytail).** Two toolchains, IPC versioning, two binaries or embedded child extraction. |
| **Binary Size (Release)** | **~10–14 MB** core (pure stdlib + `goipp` + `dnssd` + `gosnmp`). **~28–35 MB** if embedding `go-pdfium` Wazero `.wasm`. | **~6–10 MB** core; **~10–14 MB** with pure-Rust `hayro` embedded. | **~18–28 MB** (NativeAOT runtime + Kestrel + `SharpIppNext` + CsWinRT). | ~25–40 MB combined. |
| **PDF / XPS / PWG-Raster Rendering (No Ghostscript/Poppler)** | **PWG-Raster/URF/PCLm/PCL:** 100% pure stdlib (~300 LOC). **Windows apps:** handled natively by `Microsoft IPP Class Driver` → PWG Raster. **Direct PDF upload to raster-only printer:** `go-pdfium` (Wazero WASM — Chrome fidelity + Wasm sandbox!). | **PWG-Raster/URF/PCLm/PCL:** pure Rust. **Direct PDF:** `hayro` (pure Rust, `#![forbid(unsafe_code)]`, Session-0 safe, **but** no password-PDFs & CJK/transparency v0.x gaps) OR `pdfium-render` (needs external `pdfium.dll`, unsandboxed C++). | **Direct PDF:** `Windows.Data.Pdf` via CsWinRT (0 MB, great CJK/encrypted PDFs), **but Session 0 hazard** forces user-session helper! Windows-only lock-in. | Solves PDF via native Windows helper, at the cost of IPC + dual build complexity. |
| **IPP Wire Protocol (Client + Server)** | **`OpenPrinting/goipp`** — BSD-2-Clause, 0 deps, OpenPrinting-maintained, proven in `ipp-usb`, clean client + server. | **`ipp`** crate (+ `ippper` / `ipp-printer-app`) — good RFC 8010/8011, weaker official server docs/adoption than `goipp`. | **`SharpIppNext` v5** — excellent NativeAOT-ready strongly-typed IPP 1.0–2.2 client + server. | Good (Go core). |
| **mDNS / WS-Discovery / SNMP on Windows** | `brutella/dnssd` + `dnsapi.dll` fallback + stdlib XML/UDP + `gosnmp` (or stdlib ASN.1). Clean explicit interface binding. | `mdns-sd` + `windows::Win32::Networking::WinDns` + `quick-xml` + `snmp2`. Very strong. | Weakest link: `Makaretu`/`Zeroconf` have NativeAOT trimming issues; likely requires hand-rolled mDNS or P/Invoke `dnsapi.dll`. | Same as Go. |
| **Windows Service + Tray + Embedded Web UI** | `golang.org/x/sys/windows/svc` + pure-Go `Shell_NotifyIconW` (`gogpu/systray` or ~120 LOC syscall) + `net/http` + `embed.FS` (one binary: `service` / `tray` / `run` subcommands!). | `windows-service` + `tray-icon` (Tauri) + `axum` + `include_bytes!` (one binary: `service` / `tray` / `run`). Note: Session 0 split required in all languages! | `Microsoft.Extensions.Hosting.WindowsServices` + Win32 tray + Kestrel. | Over-engineered. |
| **In-Process Mock Printer Simulator & Testing** | **Best-in-class.** `net/http/httptest` + goroutines + `go test -race ./...`. Full mock IPP/IPPS/RAW-9100/WS-Discovery/SNMP suite in ~200 LOC, sub-second reruns. | Very good (`tokio::test`, `axum`), more async lifetime/trait ceremony for stateful fault-injection mocks. | Very good (`WebApplicationFactory` / `TestServer`), slower AOT verification loop. | Harder E2E testing across IPC boundary. |
| **Compile Speed & Dependency Count (Ponytail)** | **1–3s clean / <0.5s incremental.** **~5 direct deps** (~15 total). | **45–90s clean / 3–8s incremental.** **~150–300 transitive crates** (`tokio`+`axum`+`rustls`+`hayro`+`windows`). | **3–6s JIT / 20–45s NativeAOT publish.** Medium NuGet graph. | Slowest & most complex CI. |
| **Security Posture (CSO)** | Memory-safe networking; stdlib `http.CrossOriginProtection` (Go 1.25+); XXE-immune stdlib `encoding/xml`; Wasm-sandboxed PDFium; tiny auditable dep graph. | Strongest compile-time memory/data-race safety; `#![forbid(unsafe_code)]` PDF (`hayro`); `rustls` memory-safe TLS; larger supply-chain crate surface. | Memory-safe managed runtime; first-class `DirectorySecurity` & DPAPI; AOT reflection pitfalls. | Larger attack surface across IPC boundary. |

### 2.2 Verdict & Decision Rules

- **PRIMARY RECOMMENDATION: Go 1.27 (`CGO_ENABLED=0`)**
  - **Why it wins:** Directly hits Ponytail Rungs 3 & 4. Everything critical—HTTP/1.1+2 server/client, Fetch Metadata CSRF (`http.CrossOriginProtection`), XXE-immune XML (`encoding/xml`), TLS with custom TOFU pinning (`crypto/tls`), embedded Web UI (`embed`), image manipulation (`image/*`), and in-process mock testing (`httptest`)—lives in the **standard library**. Combined with **`OpenPrinting/goipp`** (zero deps, BSD-2-Clause, institutional OpenPrinting lineage), the entire core daemon compiles in **~2 seconds** into a **~10–14 MB single static `.exe`** with a tiny, audit-friendly supply chain.
  - **Clean PDF Strategy (Zero Bloat Default, Full Fidelity When Needed):**
    1. **Windows OS Print Path (95%+ of jobs):** Local IPP server advertises `image/pwg-raster` → Windows inbox `Microsoft IPP Class Driver` renders everything natively → zero PDF engine needed!
    2. **Direct Web UI / CLI PDF Drop:** Pass `application/pdf` directly to PDF-capable printers; for raster-only printers (e.g., HP Smart Tank / Canon PIXMA / Epson EcoTank when dropping a raw `.pdf`), use **`klippa-app/go-pdfium` (Wazero WASM)** behind an isolated zero-FS Wasm pool (recycled after large jobs) — giving Chrome-grade CJK/encrypted-PDF fidelity *and* Wasm memory sandboxing without CGo or external installers. *(Can ship enabled by default in ~30 MB single `.exe` or gated behind a build tag `-tags pdfium` during core MVP.)*
  - **Single-Binary Session 0 / Session 1 Architecture:** Ship **one executable** (`openprinter.exe`) with clean subcommands:
    - `openprinter.exe service` — runs in Session 0 under `NT AUTHORITY\LocalService` (no GUI, no WinRT/Direct3D dependencies).
    - `openprinter.exe tray` — runs in User Session 1+ (`HKCU\...\Run`), draws `Shell_NotifyIconW` tray icon, opens embedded Web UI in the user's default browser with a one-time auth handoff.
    - `openprinter.exe run` — developer / portable user-session single-process mode (service + tray together, no Windows Service required for quick testing).
- **When to reconsider Rust 1.98 instead:** Only if a hard product requirement demands **both** `<14 MB` total binary size **and** built-in headless PDF rasterization without Wasm overhead, *and* the project accepts `hayro`'s current v0.x limitations on encrypted PDFs and non-embedded CJK fonts.
- **When to reconsider C# / .NET 10 NativeAOT instead:** Only if the project is strictly Windows-only forever, drops Session 0 service support in favor of a pure User-Session desktop app (so `Windows.Data.Pdf` can run directly), and wants a native WinUI/WPF desktop UI instead of an embedded Web UI.

---

## 3. Pre-Design Security Threat Model (CSO Rigor)

### 3.1 Assets, Trust Boundaries & Threat Actors

```mermaid
flowchart LR
    subgraph UNTRUSTED_WEB["Untrusted: Browser Tabs (evil.com)"]
        TAB["Malicious JS / CSRF / DNS Rebinding"]
    end

    subgraph LOCAL_HOST["Local Machine (Windows 11)"]
        SPOOLSV["Windows Print Spooler<br/>(spoolsv.exe / IPP Class Driver)"]
        TRAY["User Tray + Browser UI<br/>(Session 1+, Medium IL)"]
        subgraph DAEMON["OpenPrinterDriver Daemon (Session 0, LocalService)"]
            IPP_SRV["IPP Loopback Server<br/>127.0.0.1:16311<br/>(Strict Host + No Browser Headers)"]
            WEB_SRV["Web UI / REST API<br/>127.0.0.1:16312<br/>(Host + Fetch Metadata + Token)"]
            PIPELINE["Bounded Spool & Raster Engine<br/>(AES-256-GCM DEK + Wasm Sandbox)"]
            DISCOVERY["Discovery & Egress Client<br/>(mDNS/WSD/SNMP + IPPS TOFU)"]
        end
        DISK[("Encrypted Spool Dir<br/>Protected DACL (Explicit SIDs)")]
    end

    subgraph UNTRUSTED_LAN["Untrusted: Home / Hotel / Shared LAN"]
        ROGUE["Rogue mDNS / WSD / IPP Server<br/>or LAN MitM Attacker"]
        PRINTER["Consumer Network Printer<br/>(IPPS / IPP / RAW 9100)"]
    end

    TAB -. "BLOCKED: Host/Origin/Token" .-> WEB_SRV
    TAB -. "BLOCKED: Origin/Sec-Fetch-Site/CT" .-> IPP_SRV
    SPOOLSV -- "HTTP/IPP (application/ipp)" --> IPP_SRV
    TRAY -- "Authenticated HTTP (Bearer/Cookie)" --> WEB_SRV
    IPP_SRV --> PIPELINE
    WEB_SRV --> PIPELINE
    PIPELINE <--> DISK
    PIPELINE --> DISCOVERY
    DISCOVERY <-- "Bounded Parse + TOFU Pin" --> PRINTER
    ROGUE -. "BLOCKED: No Auto-Add / Pin Mismatch" .-> DISCOVERY
```

**High-Value Assets:**
1. **Printed Document Contents** (PII, tax returns, medical/financial records, credentials).
2. **Host Integrity & Privilege Boundary** (preventing RCE, local privilege escalation, or arbitrary LAN/cloud SSRF).
3. **Physical Printer Availability & Consumables** (preventing remote/drive-by ink/paper exhaustion or forged printouts).
4. **User's Existing Windows Print Configuration** (existing printers, ports, drivers, Secure Boot/WPP posture).

**Threat Actors:**
- **T1 — Remote Web Attacker (Drive-by Browser Tab):** Exploits DNS rebinding, CSRF, CORS misconfiguration, or SSRF against `127.0.0.1` ports to read job history, print spam/phishing sheets, or pivot/scan the user's RFC1918 LAN.
- **T2 — Malicious / Compromised LAN Peer (Coffee-Shop / Hotel / IoT Device):** Spoofs mDNS, WS-Discovery, SNMP, or IPP responses to inject rogue printers, trigger parser RCE/DoS, redirect printouts via MitM (IPPS downgrade or rogue cert), or inject XSS into the Web UI.
- **T3 — Malicious Document Author:** Sends a crafted PDF / PWG-Raster decompression bomb or parser exploit to exhaust RAM/disk or achieve RCE inside the rasterizer.
- **T4 — Co-Resident Unprivileged Local User (Shared PC):** Attempts to read another user's spooled documents from disk or escalate privileges through our Windows Service.

### 3.2 Real-World CVE Precedents Governing This Design

| Precedent | Root Cause | OpenPrinterDriver Structural Immunity |
| :--- | :--- | :--- |
| **CUPS RCE Chain (`CVE-2024-47176`, `-47076`, `-47175`, `-47177`)** | `cups-browsed` bound `INADDR_ANY:631/UDP`, blindly queried untrusted IPP URLs, wrote unsanitized IPP attributes into PPD files, executed `FoomaticRIPCommandLine` via shell. | 1) **Never bind `0.0.0.0` for IPP/UI** (`127.0.0.1` only). 2) **Never auto-add discovered printers.** 3) **Zero PPD files, zero shell command execution.** 4) Strict IPP attribute schema & length bounds. |
| **PrintNightmare (`CVE-2021-34527`)** | `spoolsv.exe` running as `SYSTEM` loaded untrusted vendor driver DLLs. | 1) **Zero custom drivers** (uses only inbox signed `Microsoft IPP Class Driver`). 2) Our daemon runs as least-privileged **`LocalService`** (never `LocalSystem`), never loads third-party DLLs. |
| **Localhost DNS Rebinding (e.g., CUPS `CVE-2018-4180` / Dev-Server CVEs)** | Local daemon trusted `127.0.0.1` TCP source without validating HTTP `Host` or browser Fetch Metadata. | Strict `Host` allowlist + port separation + Go `http.CrossOriginProtection` + rejecting browser headers on IPP port + 256-bit Bearer/Session auth on UI port. |

---

### 3.3 Mandatory Security Controls by Domain (Pre-Implementation Gate)

#### Domain 1: Local IPP Server & Local Web UI (`127.0.0.1`)

| Threat | Mandatory Control (Gate Requirement) | Exact Implementation Rule |
| :--- | :--- | :--- |
| **Network Exposure** | **Loopback-only TCP bind** | Bind strictly to `127.0.0.1:<port>` (never `0.0.0.0`, never `::`). Choose deterministic high non-privileged ports (e.g., IPP `127.0.0.1:16311`, UI/API `127.0.0.1:16312`; never squat on privileged port `631`). |
| **Privilege Confusion (Spooler vs Browser)** | **Strict Dual-Port Isolation** | `spoolsv.exe` (`Microsoft IPP Class Driver`) cannot attach custom auth headers, so **isolate IPP onto its own dedicated loopback port** that ONLY serves IPP operations (`/ipp/print/<queue-id>`) and NEVER exposes admin APIs, discovery, or UI HTML. |
| **Browser Attacking IPP Port (Drive-by Printing)** | **Browser-Header & Content-Type Rejection on IPP Port** | On the IPP port: 1) Require `Method == POST`. 2) Require `Host` in strict allowlist (`127.0.0.1:<ipp>`, `localhost:<ipp>`, `[::1]:<ipp>`). 3) **Reject (`403`) ANY request containing `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, or `Referer` headers** (`spoolsv.exe` never sends them; every browser cross-site or DNS-rebound fetch/form does!). 4) Require exact `Content-Type: application/ipp` (not a CORS-safelisted MIME type). |
| **DNS Rebinding on Web UI/API** | **Strict `Host` Header Allowlist** | Middleware on **both** ports validates `r.Host` exact-match against `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` before any routing. Reject mismatches with `421 Misdirected Request` / `403`. |
| **CSRF & Cross-Origin Data Theft on Web UI/API** | **Fetch Metadata + Zero CORS + Auth Token** | 1) Wrap UI/API router in Go 1.25+ stdlib **`http.NewCrossOriginProtection()`** (`Sec-Fetch-Site: same-origin`/`none`, `Origin` validation). 2) **Never emit `Access-Control-Allow-Origin`**. 3) Generate a 256-bit `crypto/rand` token stored in ACL-protected state dir; require `Authorization: Bearer <token>` on `/api/*` (or one-time tray-launched `/auth/redeem?code=<short-lived-nonce>` that sets an `HttpOnly; SameSite=Strict; Path=/` session cookie and redirects to `/`). 4) Set `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. |
| **SSRF (LAN Scanning / Cloud Metadata Pivot)** | **Outbound Egress Allowlist + Zero Redirects** | 1) Manual printer add & LAN scan require authenticated `POST`. 2) Outbound IPP/TCP dialer **blocks** loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), link-local metadata (`169.254.169.254`), multicast TCP targets, and non-printing ports (allowlist: `80, 443, 631, 515, 9100–9103, 3910, 3911, 8080, 8443` unless explicit admin flag). 3) Set `http.Client.CheckRedirect` to **reject all 3xx redirects** (prevents a rogue printer from redirecting IPP requests to `http://127.0.0.1` or internal hosts). 4) Rate-limit active discovery (max 1 scan/10s, bounded `/24` max 254 IPs, concurrency ≤ 16, dial timeout ≤ 1.5s). |

#### Domain 2: Sensitive Document Lifecycle & DoS Protection

| Threat | Mandatory Control (Gate Requirement) | Exact Implementation Rule |
| :--- | :--- | :--- |
| **Cross-User Spool Snooping (Shared PC)** | **Protected Windows DACL (Explicit SIDs) / POSIX `0700`** | On Windows, apply protected DACL (`DACL_PROTECTED`, stripping inherited `Users`/`Authenticated Users`/`Everyone`) via `SetNamedSecurityInfoW`. **Explicitly avoid the `OW` (`OWNER RIGHTS`) SDDL pitfall** (which interacts dangerously with explicit SIDs and ownership changes). Use explicit SIDs only: <br>• **Service mode:** `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<Service-Virtual-SID>)` (where the service has `SERVICE_SID_TYPE_UNRESTRICTED`, isolating it even from other `LocalService` daemons).<br>• **User-session mode:** `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<Current-User-SID>)` (queried via `GetTokenInformation(TokenUser)`).<br>• **POSIX:** `0700` dir, `0600` files opened with `O_CREATE\|O_EXCL`. Reject directories carrying `FILE_ATTRIBUTE_REPARSE_POINT` (blocks junction/symlink attacks). |
| **Forensic / SSD Wear-Leveling / Shadow-Copy Exposure** | **Per-Job Encryption at Rest + Cryptographic Erasure** | Overwriting plaintext on NVMe/SSD does not erase wear-leveled NAND blocks. Therefore: encrypt every spooled document chunk on disk with **AES-256-GCM** using a unique random 256-bit **per-job DEK**. Keep DEK in RAM for active jobs (or wrap with Windows DPAPI `CryptProtectData` ONLY for queued retry jobs awaiting printer wake). On job completion, cancellation, or expiry: **zeroize DEK in memory (`clear(dek)`), delete wrapped DEK, unlink spool file.** Run startup garbage collection to purge any orphaned files exceeding TTL (default 24h). |
| **Log Leakage** | **Zero Content / Redacted Metadata Logging** | Never log document bytes, raster strips, or full document paths. Redact or truncate job titles in diagnostic logs; zero cloud telemetry or crash-dump uploads. |
| **Print Bombs & Decompression Bombs (RAM/Disk DoS)** | **Hard Quotas + Streaming Bounds** | Enforce hard limits at ingestion & decode boundaries:<br>• Per-job spool cap: **256 MB** (`io.LimitReader`).<br>• Total spool directory quota: **1 GB** (fail fast with IPP `server-error-busy` / HTTP `507`).<br>• Max concurrent active jobs: **16**; max pages/job: **1,000**.<br>• Raster / PWG-Raster PackBits & PDF rasterization caps: max DPI **1200**, max single-page dimensions **15,000 × 15,000 px**, max decompressed scanline buffer **32 MB**, **stream scanline-by-scanline** (never buffer all decoded pages in RAM simultaneously), per-page render timeout **30s**.<br>• If using `go-pdfium` (Wazero): zero host FS mounts (`wazero.NewFSConfig()`), cap guest memory (e.g., 512 MB), recycle Wasm worker after every large document (>50 MB) to reclaim linear memory. |

#### Domain 3: Untrusted LAN Printer Responses

| Vector | Mandatory Control (Gate Requirement) | Exact Implementation Rule |
| :--- | :--- | :--- |
| **Rogue Auto-Discovery Injection (`CVE-2024-47176` class)** | **Passive Discovery + Explicit User Pairing** | Discovered LAN printers are displayed as *candidates only*. Never auto-create Windows print queues, never auto-print test pages, and never auto-trust new IPs without UUID/cert/hardware fingerprint match. |
| **Malicious IPP Attributes** | **Strict Parser Bounds & Output Sanitization** | Cap IPP response reads at **1 MB** (`Get-Printer-Attributes` / `Get-Jobs`), max **1,024 attributes**, max `begCollection` nesting depth **4**, max string value **1,023 bytes** (RFC 8010). Strip control chars (`0x00–0x1F`, `0x7F`) and Unicode bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`). HTML-escape all strings in Web UI (`html/template` / DOM `textContent`); validate `adminurl`/`printer-more-info` strictly to `http://` or `https://` + same-LAN host before rendering as links. |
| **mDNS TXT Record Injection** | **Strict Field Validation** | Reject packets > 1,500 B (or non-standard oversized TXT); validate `rp` resource path (must not contain `..`, `\r`, `\n`, `@`, or URI scheme; normalize leading `/`); validate `UUID` against strict RFC 4122 regex; validate `pdl` MIME list against `[a-z0-9.+-]+/[a-z0-9.+-]+`; cap `ty` display name to 128 printable chars. |
| **WS-Discovery XML XXE & Billion Laughs** | **DTD-Disabled Parser + Source-IP Binding** | Cap UDP ProbeMatch at **64 KB**, HTTP metadata fetch at **256 KB**. Use Go stdlib `encoding/xml` (zero external entities, zero internal DTD expansion by default; never populate custom `Decoder.Entity`) + enforce max element depth **32**. **SSRF Guard:** Reject any `XAddrs` URL whose host does not match the UDP packet's source IP (or verified same-subnet unicast LAN IP). |
| **SNMP Spoofing / Infinite Walk** | **Read-Only Allowlist + Loop Guard** | Outbound `GET`/`GETNEXT` only (never `SET`, never listen on UDP 162). Strict OID allowlist (`1.3.6.1.2.1.25.3.*` Host Resources Printer, `1.3.6.1.2.1.43.*` Printer MIB). Cap PDU at 4 KB, max 32 varbinds, timeout 1.5s, enforce strictly increasing OID order on `GETNEXT` to prevent infinite-walk DoS. |
| **IPPS Self-Signed Certs & MitM Downgrade** | **RFC 8010 / RFC 7435 TOFU SPKI Pinning (Never Blind `InsecureSkipVerify`)** | 1) Enforce TLS >= 1.2 (require explicit per-printer user warning/override for legacy TLS 1.0/1.1).<br>2) Attempt standard OS CA verification first (supports enterprise PKI printers).<br>3) For self-signed consumer printers: compute **SHA-256 of SubjectPublicKeyInfo (SPKI)**.<br>4) **First Pairing (TOFU):** Show printer model, UUID, IP, and formatted SPKI SHA-256 fingerprint; persist pin bound to `printer-uuid`.<br>5) **Subsequent Connections (including DHCP IP rebind):** Verify inside `tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verifyPinnedSPKI}` (the canonical Go TOFU pattern — CA chain bypass is strictly paired with mandatory pin verification!).<br>6) **Mismatch Action:** **HARD STOP & PAUSE JOB** with clear user alert (*"Printer security certificate changed — possible spoofing or printer reset"*). Require explicit user re-trust.<br>7) **Anti-Downgrade:** A printer paired over `ipps://` **MUST NEVER** silently fall back to plaintext `ipp://` or RAW 9100 during IP/port rebinding without explicit user opt-in. |

#### Domain 4: Privilege & Safe-Install Boundary (Zero-Trouble Guarantee)

| Requirement | Mandatory Control (Gate Requirement) | Exact Implementation Rule |
| :--- | :--- | :--- |
| **Zero Unsigned Drivers / WPP Ready** | **Microsoft Inbox Driver Only** | Bind virtual queues exclusively to inbox signed **`Microsoft IPP Class Driver`**. Zero `.inf`/`.sys`/`.dll` kernel or V3/V4 driver installations; 100% compatible with Secure Boot, HVCI, and Windows Protected Print Mode. |
| **Least-Privilege Runtime** | **`LocalService` + Virtual SID (No `LocalSystem`)** | Service runs under `NT AUTHORITY\LocalService` with `SERVICE_SID_TYPE_UNRESTRICTED` and stripped privilege set (`SERVICE_REQUIRED_PRIVILEGES_INFO`). System Tray runs as standard logged-in user (Medium IL). Day-to-day printing requires **zero UAC prompts**. |
| **Zero Registry Corruption** | **Official Spooler APIs Only** | Never raw-edit `HKLM\SYSTEM\CurrentControlSet\Control\Print`. Create/remove queues and ports exclusively via documented Windows Print Spooler APIs / PowerShell `PrintManagement` cmdlets (`Add-PrinterPort`, `Add-Printer`, `Remove-Printer`, `Remove-PrinterPort`). |
| **Non-Destructive Guarantee** | **Strict Ownership Tagging** | Prefix all managed ports (`OPD_IPP_<short-id>`) and stamp managed queues with `Comment = "Managed by OpenPrinterDriver"`. **Hard Invariant:** Installer, runtime, and uninstaller **NEVER** modify, pause, rename, or delete any pre-existing Windows printer, port, or vendor driver unless the user explicitly runs an opt-in action. |
| **Idempotent Install & Clean Uninstall** | **Transactional Lifecycle** | Re-running `install` upgrades binary/service cleanly without duplicating queues, ports, or firewall rules. Running `uninstall` removes ONLY `OpenPrinterDriver`-owned queues, ports, Windows Service, Private-profile Firewall rule (if added), `HKCU\...\Run` tray entry, and cryptographically purges the spool directory. |
| **Supply Chain & Privacy** | **Zero Telemetry + Pinned Builds** | Zero outbound internet traffic (loopback + LAN only). Locked `go.sum`, minimal direct dependencies (~4–6), reproducible release builds (`-trimpath`), zero third-party runtime downloads at install time. |

---

## 4. Recommended Go 1.27 Minimal Dependency Manifest (Ponytail Blueprint)

| Layer | Package / API | License | Role |
| :--- | :--- | :--- | :--- |
| HTTP Server, Client, CSRF, TLS, XML, Image, Embed | **Go 1.27 Standard Library** (`net/http`, `http.CrossOriginProtection`, `crypto/tls`, `encoding/xml`, `image/*`, `compress/zlib`, `crypto/aes`, `crypto/cipher`, `embed`) | BSD-3-Clause | Loopback IPP server, Web UI/API, CSRF guard, IPPS TOFU TLS, XXE-safe WS-Discovery XML, PWG-Raster/URF/PCLm/PCL pixel pipeline, AES-256-GCM spool encryption, embedded UI. |
| IPP Wire Protocol (RFC 8010/8011) | **`github.com/OpenPrinting/goipp`** | BSD-2-Clause | Pure Go, zero-dependency IPP request/response codec (client + server). |
| Windows OS Integration | **`golang.org/x/sys/windows`** (+ `svc`) | BSD-3-Clause | Windows Service (`LocalService`), explicit DACL/SDDL, DPAPI `CryptProtectData`, `dnsapi.dll` native mDNS (`DnsServiceBrowse`), Win32 `Shell_NotifyIconW` tray (or `github.com/gogpu/systray` for cross-platform `CGO_ENABLED=0` tray). |
| mDNS / DNS-SD | **`github.com/brutella/dnssd`** | MIT | Active pure-Go mDNS/DNS-SD with explicit Windows interface filtering (paired with `dnsapi.dll` fallback). |
| SNMP (Optional / Small) | **`github.com/gosnmp/gosnmp`** *(or ~150 LOC stdlib read-only BER GET)* | BSD-3-Clause | Read-only Printer MIB serial/status/model fingerprinting. |
| Direct PDF → Raster *(Optional / Build-Tagged)* | **`github.com/klippa-app/go-pdfium`** (Wazero WASM) | Apache-2.0 / BSD | Only needed for direct Web UI/CLI `.pdf` drops targeting raster-only printers; zero-FS Wasm sandbox. |

---

## 5. Pre-Implementation Security & Architecture Verification Checklist

Before shipping v0.1, automated tests (`go test -race ./...`) MUST prove every gate below using an in-process mock printer harness:
1. **DNS Rebinding Test:** Request to IPP port or UI port with `Host: evil.com` → rejected (`403`/`421`).
2. **Browser-to-IPP Block Test:** `POST /ipp/print/...` with `Origin: http://evil.com` or `Sec-Fetch-Site: cross-site` or `Content-Type: text/plain` → rejected (`403`).
3. **CSRF & Unauthenticated API Test:** State-changing UI API `POST` without valid Bearer/Cookie or with `Sec-Fetch-Site: cross-site` → rejected (`403`/`401`).
4. **SSRF Egress Test:** Attempt to add printer at `http://127.0.0.1:16312`, `http://169.254.169.254`, or rogue printer returning `302 Location: http://127.0.0.1:...` → rejected.
5. **IPPS TOFU Pinning & Anti-Downgrade Test:** First connect pins SPKI SHA-256; DHCP IP change with *same* cert succeeds; changed cert on same or new IP hard-fails & pauses job; IPPS printer refuses silent fallback to plaintext HTTP.
6. **Print Bomb & PackBits/XML DoS Test:** Oversized (>256 MB) spool stream, crafted PWG-Raster claiming `50000×50000` px, and WS-Discovery Billion Laughs / XXE payload → bounded rejection with flat memory profile.
7. **Zero-Leftover Encrypted Spool Test:** Verify on-disk spool file does not contain plaintext document bytes during active job, and verify spool dir is empty after job completion/cancellation.
8. **Non-Destructive Windows Queue Test:** Verify pre-existing Windows printers are untouched across install → print → uninstall cycles.
