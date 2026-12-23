# OpenPrinterDriver: Multi-Platform Architecture & Implementation Plan

> [!NOTE]
> ## Implementation Status & Post-Autoplan Addendum (v0.1.0)
> The shipped v0.1.0 release implemented **14 Go packages** (`cmd/openprinterd` + 13 `internal/*` packages). Relative to the pre-build `/autoplan` baseline below, v0.1.0 added **Native UI First (`internal/nativeui`)** paired with **OS-ACL Local IPC (`internal/ipc`: Named Pipe DACL on Windows, `0700`/`0600` Unix domain socket with `SO_PEERCRED`/`LOCAL_PEERCRED` on macOS/Linux)**, moved the embedded Web UI (`127.0.0.1:16311`) to strictly opt-in (`--web-ui` / `--open-ui`), and closed all CSO audit findings (`CSO-01`..`06`, `DiD #1`..`#10`) on commit `39bd11f`. See [`../README.md`](../README.md) and [`SECURITY.md`](SECURITY.md) for current shipped behavior and CLI usage. The `/autoplan` Review Record below is preserved intact as historical context.

> **Document:** `docs/PLAN.md`  
> **Synthesizes:** [`01-windows-architecture.md`](research/01-windows-architecture.md), [`02-protocols-resilience.md`](research/02-protocols-resilience.md), [`03-stack-landscape-security.md`](research/03-stack-landscape-security.md)  
> **Disciplines:** `/ponytail` (simplest working architecture, stdlib/native first, zero bloat) + `/cso` (zero-flaw security rigor & fuzzing) + `/autoplan` (CEO -> Design -> DX -> Eng reviewed & locked)  
> **License Compliance:** Apache License 2.0 (100% BSD-2/3-Clause direct dependencies, **0 external transitive dependencies**, zero GPL/LGPL/AGPL)  
> **Target Stack:** **Go 1.27 (`CGO_ENABLED=0`)**, single static binary (`openprinterd` / `openprinterd.exe`, ~9-12 MB core), cross-compiling cleanly for **all 6 targets**: `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`.

---

## 1. Problem Statement, Non-Goals & Dream State Delta

### 1.1 The Problem
Consumer network printing on desktop OSes, and especially Windows 10/11, is structurally fragile:
- Windows binds consumer printers to `WSD-<uuid>` ports (`APMon.dll` + manual-start `fdPHost`/`FDResPub` WS-Discovery multicast) paired with multi-megabyte vendor V4 drivers (e.g., `HP Smart Tank 660-670 series PCL-3 (V4)`: 29 files, >14 MB, 4 separate Bidi stacks).
- When a home router rotates DHCP leases, drops multicast across 2.4/5 GHz bands, switches the Wi-Fi profile to Public, or the printer enters Wi-Fi deep sleep, WSD Bidi updates silently expire. **Windows continues displaying "Ready" while every print job hangs or silently vanishes.**
- On macOS and Linux, static IP CUPS queues break on DHCP changes, and mDNS-based queues fail whenever routers filter UDP 5353 or when cheap consumer inkjets choke on firmware PDF interpretation or chunked HTTP streams.
- On Windows, Microsoft ended new third-party V3/V4 Windows Update driver publishing on **Jan 15, 2026**, elevated inbox `Microsoft IPP Class Driver` via Windows Ready Print on **Jul 1, 2026**, and restricts V3/V4 to security-only on **Jul 1, 2027**; **Windows Protected Print Mode (WPP)** purges all V3/V4 drivers and blocks Standard TCP/IP ports outright.

### 1.2 Dream State Delta

| Dimension | Today (WSD / Vendor V4 / Static IP Queues) | OpenPrinterDriver Target State |
| :--- | :--- | :--- |
| **Status Honesty** | Cached "Ready" while unreachable, sleeping, or jammed | Live 6-state machine (`Ready`, `Printing`, `Sleeping`, `Attention`, `Relocating`, `Offline`) synced directly to OS IPP `printer-state`/`printer-state-reasons` |
| **DHCP IP / Port Changes** | Jobs silently drop or queue stays permanently Offline | Immutable loopback queue (`127.0.0.1:16310`) + 6-tier Identity Graph (`printer-uuid` -> serial -> MAC -> WSD UUID -> TLS SPKI -> soft key) auto-heals silently in seconds |
| **Print Features Across Printers** | Inconsistent dialogs; cheap inkjets drop N-up, mix C+M+Y dye for grayscale, or flip duplex upside down | Uniform Color / BT.709 Grayscale (pigment K) / 1-bit B&W dithering, N-up (1/2/4/6/9/16), Hardware Duplex (exact sheet-back transform + odd-page padding), Guided Manual Duplex |
| **Multi-Platform Native Integration** | Platform-specific vendor installers & bloatware | **Windows:** inbox signed `Microsoft IPP Class Driver` (`Add-Printer -IppURL`, WPP-safe). **macOS & Linux:** native driverless CUPS `lpadmin -m everywhere`. Zero unsigned drivers anywhere. |
| **Zero-Friction Install & Uninstall** | Multi-hundred-MB installers, broken uninstall leftovers | Single static binary (`CGO_ENABLED=0`), zero external runtimes. Portable zero-admin `openprinterd run --open-ui` (<60s Time-to-First-Print), plus idempotent `openprinterd install`/`uninstall` & thin `scripts/install.{ps1,sh}` that **never touch pre-existing printers** |
| **Security & Hardening** | Localhost CSRF/rebinding, unencrypted spool, `CVE-2024-47176` LAN trust | Dual-port `127.0.0.1` isolation, zero command injection, per-job AES-256-GCM encrypted spool, bounded parsers + 5 Go fuzz targets, RFC 8010/7435 IPPS TOFU pinning |

### 1.3 Non-Goals ("NOT in Scope" for v1)
1. **No custom Windows kernel, V3/V4 print driver, or custom Port Monitor DLL** (deprecated, requires $300-$500/yr EV cert + HSM + HLK, blocked by WPP).
2. **No proprietary host-based GDI / CAPT / SPL / PCL3GUI-only protocols** (pre-2013 ultra-budget devices without IPP/AirPrint/Mopria/PCL5e/PS). Detected truthfully and flagged rather than printing garbage pages.
3. **No scanning (eSCL/WSD-Scan) or faxing** (printing only; YAGNI).
4. **No cloud relay, internet printing, user accounts, telemetry, or auto-updater** (strictly loopback + local LAN).
5. **No modifying, renaming, or deleting pre-existing OS printers** (strictly additive, tagged, side-by-side queues with zero-residue uninstall).
6. **No external Ghostscript / Poppler / Chrome-headless / SQLite / Node.js runtime dependencies.**
7. **No bundled 20 MB WASM PDF renderer in the default static binary** (OS inbox IPP rasterizers render all PDFs via `Ctrl+P`/`Cmd+P`; optional `-tags pdfium` build hook retained for headless custom builds).

---

## 2. System Architecture

### 2.1 High-Level Component Diagram

```text
+----------------------------------------------------------------------------------+
|                   HOST OS: Windows 11 | macOS | Linux (127.0.0.1)                |
|                                                                                  |
|  Any Native App (Word/Chrome/Preview/LibreOffice)        User Browser / Tray     |
|                       | Ctrl+P / Cmd+P                         | HTTP (Auth)     |
|                       v                                        |                 |
|     +------------------------------------------+               |                 |
|     | OS Inbox Driverless IPP Print Stack      |               |                 |
|     |  - Windows: Microsoft IPP Class Driver   |               |                 |
|     |    (PWGRRenderFilter / PDFRenderFilter)  |               |                 |
|     |  - macOS/Linux: CUPS `-m everywhere`     |               |                 |
|     +--------------------+---------------------+               |                 |
|                          | IPP POST (application/ipp)          |                 |
|                          | http://127.0.0.1:16310/ipp/printers/<slug>            |
|  ========================|=====================================|================ |
|  |  openprinterd (Single Static Go 1.27 Binary, CGO_ENABLED=0)                 | |
|  |                                                                             | |
|  |  +--------------------------+        +-----------------------------------+  | |
|  |  | Loopback IPP Server      |        | Embedded Web UI & REST/SSE API    |  | |
|  |  | 127.0.0.1:16310          |        | 127.0.0.1:16311 (embed.FS)        |  | |
|  |  | (Opt TLS :16312 if WPP   |        | Host + CrossOriginProtection +    |  | |
|  |  |  RequireIpps=1)          |        | Zero CORS + 256-bit Bearer/Cookie |  | |
|  |  | Rejects browser headers! |        | Direct Print / Wizard / OS Diag   |  | |
|  |  +------------+-------------+        +-----------------+-----------------+  | |
|  |               |                                        |                    | |
|  |               +-------------------+--------------------+                    | |
|  |                                   v                                         | |
|  |  +-----------------------------------------------------------------------+  | |
|  |  | Durable Encrypted Spool & Job State Machine (internal/spool)          |  | |
|  |  |  - One worker goroutine per physical printer_id (strict serial order) |  | |
|  |  |  - Append-only NDJSON WAL (schema_version=1, tail-truncation safe)    |  | |
|  |  |  - Per-job AES-256-GCM DEK (DPAPI on Win / 0600 key on POSIX; wiped!) |  | |
|  |  |  - Protected explicit-SID DACL (Win) / 0700 (POSIX) + hard quotas     |  | |
|  |  +--------------------------------+--------------------------------------+  | |
|  |                                   v                                         | |
|  |  +-----------------------------------------------------------------------+  | |
|  |  | Pure-Go Raster & Print-Feature Pipeline (internal/raster)             |  | |
|  |  |  Ingress: PWG Raster (from Win/macOS/Linux!), PNG, JPEG, PDF, Text    |  | |
|  |  |  Transforms: Page Range, N-up (1/2/4/6/9/16 + double-imposition guard)|  | |
|  |  |              Color / BT.709 Gray / 1-bit Dither, Scaling, Duplex Back |  | |
|  |  |  Egress: PWG Raster | Apple URF | PCLm | PDF passthrough | PCL5e+PJL  |  | |
|  |  +--------------------------------+--------------------------------------+  | |
|  |                                   v                                         | |
|  |  +----------------------------+   |   +----------------------------------+  | |
|  |  | Transport Multiplexer      |<--+-->| Truthful Health Watchdog         |  | |
|  |  | (internal/transport)       |       | (internal/health)                |  | |
|  |  |  - IPPS/IPP (goipp)        |       |  - 6-state model synced to IPP   |  | |
|  |  |  - RAW 9100 / LPR 515      |       |  - Adaptive polling (0 idle!)    |  | |
|  |  |  - SSRF guard + TOFU SPKI  |       |  - marker-* / printer-supply     |  | |
|  |  |  - HP/Canon/Epson quirks   |       +----------------+-----------------+  | |
|  |  +-------------+--------------+                        ^                    | |
|  |                |                                       |                    | |
|  |                v                                       |                    | |
|  |  +-----------------------------------------------------+-----------------+  | |
|  |  | 6-Tier Identity Graph (internal/identity)                             |  | |
|  |  |   <-- 4-Signal Discovery (internal/discovery):                        |  | |
|  |  |       Stdlib mDNS + dnsapi (Win) | WSD 3702 | SNMP + OS ARP | /24     |  | |
|  |  +----------------------------------+------------------------------------+  | |
|  |  +-----------------------------------------------------------------------+  | |
|  |  | Build-Tagged OS Integration (internal/osprint: windows/darwin/linux)  |  | |
|  |  +-----------------------------------------------------------------------+  | |
|  ======================================|======================================== |
|                                        | LAN (IPPS/IPP/RAW/LPR/mDNS/WSD/SNMP)    |
+----------------------------------------|-----------------------------------------+
                                         v
             [ Physical Consumer Printers: HP Smart Tank 660-670,
               Canon PIXMA, Epson EcoTank, Brother, Xerox, Lexmark, ... ]
```

### 2.2 Multi-Platform Native OS Matrix (`CGO_ENABLED=0` Across All 6 Targets)

| Capability | Windows (`amd64`, `arm64`) | macOS (`amd64`, `arm64`) | Linux (`amd64`, `arm64`) |
| :--- | :--- | :--- | :--- |
| **Native OS Print Queue Binding** | Inbox signed **`Microsoft IPP Class Driver`** via static env-bound PowerShell `Add-Printer -IppURL "http://127.0.0.1:16310/ipp/printers/<slug>"` (or `https://...:16312` if `RequireIpps=1`) | Inbox CUPS driverless **`lpadmin -p opd-<slug> -E -v ipp://127.0.0.1:16310/ipp/printers/<slug> -m everywhere`** (strict argv array, zero shell) | Inbox CUPS driverless **`lpadmin -p opd-<slug> -E -v ipp://127.0.0.1:16310/ipp/printers/<slug> -m everywhere`** (strict argv array, zero shell) |
| **OS Rasterization to Loopback** | Inbox `PWGRRenderFilter.dll` (and `PDFRenderFilter.dll`) renders all apps to `image/pwg-raster` | Inbox macOS CUPS `cgpdftoraster` renders all apps to `image/pwg-raster` | Inbox Linux `cups-filters` (`pdftoraster`/`gstoraster`) renders all apps to `image/pwg-raster` |
| **Background Service / Autostart** | **Headless Session 0** Windows Service (`NT AUTHORITY\LocalService` + `SERVICE_SID_TYPE_UNRESTRICTED`, zero GUI calls!) OR per-user logon startup (`HKCU\...\Run`) | User **`launchd` LaunchAgent** (`~/Library/LaunchAgents/io.openprinterdriver.agent.plist`, zero root needed!) | User **`systemd --user`** unit (`~/.config/systemd/user/openprinterd.service`, zero root needed!) |
| **System Tray / UI Launcher** | Separate **Session 1 interactive** `openprinterd tray` using pure-Go Win32 `Shell_NotifyIconW` talking over `:16311` (never inside Session 0 service!) | Default browser auto-open (`open` argv) + Web UI (`--open-ui`) | Default browser auto-open (`xdg-open` argv) + Web UI (`--open-ui`) |
| **Spool Dir Permissions & Crypto** | Protected explicit-SID DACL (`SetNamedSecurityInfoW`, zero `OW` pitfall) + reparse-point check + DPAPI-wrapped per-job AES-256-GCM DEK | POSIX `0700` dir / `0600` files (`O_CREATE\|O_EXCL\|O_NOFOLLOW`) + per-job AES-256-GCM DEK (zeroized on done) | POSIX `0700` dir / `0600` files (`O_CREATE\|O_EXCL\|O_NOFOLLOW`) + per-job AES-256-GCM DEK (zeroized on done) |
| **Kernel ARP Neighbor Cache** | Zero-admin `GetIpNetTable2` syscall (`iphlpapi.dll`) | `exec.CommandContext(ctx, "arp", "-an")` strict parser | Direct read of `/proc/net/arp` (zero subprocess!) |
| **mDNS Discovery** | Pure-Go stdlib RFC 6762/6763 UDP 5353 browser (active physical adapters) + `dnsapi.dll` `DnsServiceBrowse` fallback | Pure-Go stdlib RFC 6762/6763 UDP 5353 browser (active physical adapters) | Pure-Go stdlib RFC 6762/6763 UDP 5353 browser (active physical adapters) |
| **Read-Only Health Diagnostic** | Inspects Windows `WSD-<uuid>` queues, WPP & `RequireIpps` policies | Inspects CUPS queues (`lpstat -v`) for brittle static-IP / legacy PPD queues | Inspects CUPS queues (`lpstat -v`) for brittle static-IP / legacy PPD queues |
| **Install / Uninstall Scripts** | `openprinterd install` / `uninstall` + `scripts/install.ps1` & `scripts/uninstall.ps1` | `openprinterd install` / `uninstall` + `scripts/install.sh` & `scripts/uninstall.sh` | `openprinterd install` / `uninstall` + `scripts/install.sh` & `scripts/uninstall.sh` |

### 2.3 Subsystem Specifications

#### A. Local IPP Everywhere Loopback Server (`internal/ipp`)
- **Binding:** Strictly `127.0.0.1:16310` (fixed configurable port, never `0.0.0.0`, never ephemeral). On Windows, detects `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP\RequireIpps` read-only; if `1`, also binds TLS loopback on `127.0.0.1:16312` with a local loopback cert (`127.0.0.1`/`localhost` SAN) and registers `https://127.0.0.1:16312/ipp/printers/<slug>`.
- **URL Layout (Permanent Stability Contract):** One immutable endpoint per paired physical printer: `/ipp/printers/<slug>` (validated `^[a-z0-9][a-z0-9-]{0,47}$`), derived deterministically from `printer_uuid` / identity record so DHCP IP changes and binary upgrades NEVER alter the OS queue URL.
- **Dynamic Ingress PDL Strategy (Ponytail Rung 4 across Windows, macOS & Linux):**
  - **Default for all raster-first / consumer printers (HP Smart Tank 660-670, Canon PIXMA, Epson EcoTank, Brother MFC-J):** Advertise `document-format-supported = ["image/pwg-raster"]`, `document-format-default = "image/pwg-raster"`. All three host OSes (`Microsoft IPP Class Driver` `PWGRRenderFilter.dll`, macOS CUPS, Linux CUPS) natively render *every* desktop app (including all system/CJK fonts & transparencies) into clean 300/600 DPI PWG Raster bitmaps before bytes hit our daemon. Zero external Ghostscript/Poppler/PDFium needed.
  - **Optional PDF-Capable Printer Mode:** If a paired physical printer natively supports `application/pdf` AND user enables "Direct PDF Pass-Through", that queue advertises `["application/pdf", "image/pwg-raster"]` (`default: "application/pdf"`).
  - **Never advertise `application/oxps`**, avoiding `IXpsRasterizer` entirely.
  - **Loopback Compression Policy:** Advertise `compression-supported = ["none"]` on loopback `127.0.0.1` (eliminates gzip-bomb attack surface with zero latency penalty over localhost).
- **Full Native Print Dialog Contract (`Get-Printer-Attributes`):**
  - Protocol & identity: `ipp-versions-supported=["1.1","2.0"]`, `operations-supported` (`Print-Job 0x0002`, `Validate-Job 0x0004`, `Create-Job 0x0005`, `Send-Document 0x0006`, `Cancel-Job 0x0008`, `Get-Job-Attributes 0x0009`, `Get-Jobs 0x000A`, `Get-Printer-Attributes 0x000B`, `Create-Printer-Subscription 0x0016`, `Get-Notifications 0x001C`), `printer-uuid="urn:uuid:<stable-v5-uuid>"`, `ipp-features-supported=["ipp-everywhere"]`, `compression-supported=["none"]`.
  - PWG Raster caps: `pwg-raster-document-resolution-supported` (intersected with physical printer, e.g., `300x300dpi`, `600x600dpi`), `pwg-raster-document-type-supported=["srgb_8","sgray_8","black_1"]`, `pwg-raster-document-sheet-back="normal"`.
  - Print features: `color-supported`, `print-color-mode-supported=["color","monochrome","bi-level","auto"]` (including explicit `"bi-level"` for 1-bit B&W), `sides-supported` (mirroring hardware duplex; simplex-only advertises `["one-sided"]` unless user opts into queue-level Assisted Manual Duplex), `number-up-supported=[1,2,4,6,9,16]`, `presentation-direction-number-up-supported=["toright-tobottom","toleft-tobottom","tobottom-toright","tobottom-toleft"]`, `print-scaling-supported=["auto","auto-fit","fill","fit","none"]`, complete `media-supported`/`media-ready`/`media-col-database`/`media-col-ready` (PWG 5101.1 standardized names + 1/100 mm dimensions), `copies-supported=1..999`, `multiple-document-handling-supported`, `print-quality-supported=[3,4,5]`, `printer-resolution-supported`, `orientation-requested-supported=[3,4,5,6]`, `page-ranges-supported=true`.
  - **Double-Imposition Guard:** Only perform daemon-side N-up imposition when incoming IPP job attribute `number-up > 1`; always transmit downstream with `number-up = 1`.
  - Live state: `printer-state`, `printer-state-reasons`, `printer-is-accepting-jobs`, `printer-up-time`, `queued-job-count`, `printer-state-change-time`, `printer-config-change-time` + RFC 3995 pull notifications (`printer-state-changed`, `job-state-changed`).

#### B. Multi-Signal Discovery & 6-Tier Identity Graph (`internal/discovery`, `internal/identity`)
- **Four Concurrent Discovery Signals:**
  1. **mDNS / DNS-SD (Pure-Go Stdlib RFC 6762/6763 + Windows `dnsapi.dll`):** Browse `_ipps._tcp.local.`, `_ipp._tcp.local.`, `_pdl-datastream._tcp.local.`, `_printer._tcp.local.` using a clean ~220-line pure-Go stdlib UDP `224.0.0.251:5353` browser (`net` + `encoding/binary`, bound per active physical non-VPN/non-WSL adapter with `SO_REUSEADDR`, strict 4 KiB packet cap, visited-offset bitmap + max 16 pointer-compression hops to eliminate DNS compression loops). On Windows, **supplemented by** native `dnsapi.dll` (`DnsServiceBrowse` / `DnsStartMulticastQuery`) with app-level TTL expiry so discovery survives Windows Defender Firewall raw UDP 5353 drops. Parse all RFC 6763 / PWG 5100.14 TXT keys (`UUID`, `rp`, `ty`, `pdl`, `URF`, `TLS`, `Color`, `Duplex`, `mac`, `adminurl`, `usb_MFG`, `usb_MDL`, `usb_CMD`, `product`, `priority`, `note`, `mopria-certified`). Never key identity on mutable mDNS instance names (`HP Smart Tank (2)`).
  2. **WS-Discovery (UDP 3702):** OASIS WS-Discovery 1.1 SOAP `Probe` (`wprt:PrintDeviceType`, `wsdp:Device`) to `239.255.255.250:3702` & `[ff02::c]:3702` per active LAN adapter. Parse `ProbeMatches` with stdlib `encoding/xml` (capped 64 KiB, depth <= 32, XXE/Billion-Laughs immune) to extract `wsd_uuid` + IP, bind `XAddrs` host strictly to the UDP source IP, then immediately probe IPP/IPPS (never speak brittle WSD-Print XML).
  3. **SNMPv1/v2c (`gosnmp`, 0 transitive deps) + Cross-Platform Kernel ARP Cache:** Read-only allowlisted Printer-MIB/Host-Resources-MIB (`sysDescr`, `ifPhysAddress`, `hrDeviceDescr`, `hrPrinterStatus`, `hrPrinterDetectedErrorState`, `prtGeneralSerialNumber`, `prtMarkerSupplies*`, `prtAlert*`, `HP-MIB gdStatusId`). Handles quirky consumer printer BER encodings safely. Before any subnet sweep on disconnect, check OS ARP cache (`GetIpNetTable2` on Windows, `arp -an` on macOS, `/proc/net/arp` on Linux) to resolve a known MAC's new DHCP IP in **<5 ms**.
  4. **Bounded Rate-Limited Subnet Fallback Probe (Last Resort Only):** Strictly local RFC1918/link-local interface, capped at `/24` (<= 254 hosts), token-bucket max 24 concurrent dials, 250 ms connect timeout, ports `631 -> 443 -> 9100`, **strict identity verification required before rebinding**.
- **6-Tier Identity Graph (`internal/identity`):**
  1. `printer_uuid` (RFC 4122 lowercase) - immediate auto-rebind.
  2. `hardware_serial` (`prtGeneralSerialNumber` / IEEE 1284 `SN:` / `printer-serial-number`) - immediate auto-rebind (survives factory reset).
  3. `mac_addresses[]` (set) - immediate auto-rebind when model matches.
  4. `wsd_uuid` (WS-Discovery `wsa:Address`) - auto-rebind after IPP model match.
  5. `tls_spki_sha256` (IPPS leaf cert SPKI SHA-256) - auto-rebind + TOFU MitM detection.
  6. `soft_key` (normalized model + `usb_MDL`) - auto-rebind ONLY if 1 unique candidate exists on LAN; otherwise pause and ask user.
- **Persistence (`schema_version: 1`):** Atomic JSON (`printers.json.tmp` -> `fsync` -> `os.Rename` to `printers.json`). Ranked endpoints (`ipps` -> `ipp` -> `socket:9100` -> `lpd:515`), preferring routable IPv4 -> global/ULA IPv6 -> scoped link-local IPv6.

#### C. Truthful Health Watchdog (`internal/health`)
- **6-State Model (Plus Cold-Start `Checking`):**

| Daemon State | Condition | Loopback IPP `printer-state` | Loopback IPP `printer-state-reasons` | `accepting-jobs` | OS Queue UI |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **`Ready`** | Live-verified (`<= 30s` active or pre-flight OK), `idle`, no `-error` | `3` (`idle`) | `["none"]` | `true` | Ready |
| **`Printing`** | Downstream job active (`processing`) or `queued-job-count > 0` | `4` (`processing`) | `["none"]` | `true` | Printing |
| **`Sleeping`** *(Wakeable)* | `sleep`/`standby` reason, or mDNS/ARP live within 15m, or TCP wake latency >500ms | `3` (`idle`) | `["none"]` | `true` | Ready (auto-wakes in 3-8s on print) |
| **`Attention`** *(Warning vs Blocking)* | **Warning** (`-warning`, e.g., low ink): non-blocking.<br>**Blocking** (`stopped`, `media-empty`, `media-jam`, `door-open`, `marker-supply-empty`): holds jobs. | Warning: `3` (`idle`)<br>Blocking: `5` (`stopped`) | Exact PWG keyword(s) (`marker-supply-low-warning`, `media-empty-error`, `media-jam-error`, `door-open-error`) | `true` | Warning: Ready (Low Ink)<br>Blocking: Out of Paper / Paper Jam / Door Open |
| **`Relocating`** | Endpoint lost; actively running fast mDNS/WSD/ARP/`/24` identity rebind (<15s grace window) | `3` (`idle`) | `["connecting-to-device"]` | `true` | Ready (seamless recovery without flapping) |
| **`Offline`** | Rebind failed past grace window (15-30s) or mDNS Goodbye + TCP unreachable | `5` (`stopped`) | `["offline-report"]` | `true` *(holds jobs in WAL until online)* | **Offline** (never falsely "Ready") |

- **Adaptive Polling Cadence (Sleep-Friendly):**
  - Idle + Web UI closed + queue empty -> **0 active polls** (passive mDNS/WSD only; printer sleeps undisturbed).
  - Web UI open + queue empty -> 1 probe on open, then every **45s** (compact ~1 KiB `requested-attributes` list, never `"all"`).
  - Active job -> **2s** (backing off to **5s** after 2 min).
  - Blocked / Offline with queued jobs -> instant passive wake on mDNS/WSD `Hello` + active probe **5s -> 15s -> 30s**.
  - On PC wake / `last_verified > 60s` -> Web UI shows `Checking...` until 4s verification completes.
- **Dual-Standard Supply Parser:** CUPS/AirPrint `marker-*` parallel arrays -> PWG 5100.13 `printer-supply` -> SNMP fallback; faithfully maps `-1` (`"N/A"`), `-2` (`"Unknown"`), `-3` (`"OK"`).

#### D. Durable Encrypted Spool & Job State Machine (`internal/spool`)
- **Zero-SQLite Atomic Storage (`schema_version: 1`):**
  - `spool/wal.ndjson`: append-only line-delimited JSON event log (`JobCreated`, `StateChanged`, `RemoteJobBound`, `PageProgress`, `ManualDuplexPass1Done`, `JobFinalized`) with `fsync` on state transitions and periodic compaction when active queue empties. **Crash-safe tail recovery:** On startup replay, if the final line is truncated or invalid JSON (power loss mid-write), log a structured warning, truncate cleanly to the last valid `\n` boundary, `fsync`, and continue cleanly (never wedge daemon startup).
  - `spool/jobs/<job-id>.enc`: streaming chunked **AES-256-GCM** encrypted payload (64 KiB frames, unique 96-bit nonce prefix + frame index + AAD `<job-id>|<frame-idx>`).
  - Per-job random 256-bit DEK kept in RAM for active jobs and persisted (`CryptProtectData` DPAPI on Windows; `0600` file in `0700` dir on macOS/Linux) ONLY while queued for retry/reboot recovery.
  - **Cryptographic Erasure:** Upon `Completed`, `Canceled`, or 24h orphan TTL expiry -> `clear(dek)` in RAM, remove `.key` + `.enc` files, compact WAL. Guarantees zero plaintext leftovers even on wear-leveled NVMe SSDs.
- **Concurrency & Cancellation Invariant:**
  - Strictly **one worker goroutine per physical `printer_id`** (serializes jobs to the same physical printer, prevents interleaving on RAW 9100 or single-slot consumer inkjets, while allowing concurrent printing across *different* printers).
  - Each active job holds a per-job `context.CancelFunc`. Cancel transitions WAL to `Canceling`, cancels the active HTTP/TCP stream, sends IPP `Cancel-Job` (`0x0008`) if `remote_job_id != 0` (3s bounded timeout), transitions to `Canceled`, and cryptographically wipes `.enc`/`.key`.
- **Resilient State Machine:** `Spooled -> Preflight -> Submitting -> Streaming -> Monitoring -> Completed` with:
  - `Preflight`: Live UUID-pinned `Get-Printer-Attributes` (6s sleep-aware connect + 1 immediate 8s retry). Aborts immediately on `printer-uuid` mismatch.
  - `BlockedWait`: Holds job on `media-empty`/`media-jam`/`door-open`, polls 5s-30s, auto-resumes when cleared.
  - `Rebinding -> BackoffWait -> Suspended`: 4-signal discovery via Identity Graph; exponential backoff `2s, 4s, 8s, 15s, 30s, 60s` (+/-20% jitter) + instant wake on passive `Hello`; never auto-deletes jobs.
  - `Submitting -> Streaming`: Prefers **`Create-Job` (0x0005)** -> WAL checkpoint `remote_job_id` -> **`Send-Document` (0x0006, `last-document=true`)**; seamless fallback to **`Print-Job` (0x0002)** on `0x0501`.
  - `Reconciling`: On mid-stream TCP drop after `Create-Job`, rebinds first then calls `Get-Job-Attributes(remote_job_id)` to prevent duplicate prints (`completed` -> done, `processing` -> monitor, `aborted` -> retry from `impressions_completed + 1` or prompt on ambiguous duplex boundary). On RAW 9100 mid-stream drop -> `NeedsUserConfirm`.
  - `ManualDuplexWait`: Pauses after Pass 1, displays flip guide in Web UI/CLI, runs fresh pre-flight before Pass 2.

#### E. Pure-Go Raster & Print-Feature Pipeline (`internal/raster`)
100% Go standard library pixel pipeline streaming page-by-page under strict bounds:
- **Ingress:** `image/pwg-raster` (PWG 5102.4 BE header + PackBits decode, primary OS ingress across Win/macOS/Linux), `image/png`, `image/jpeg` (`DecodeConfig` bounds check first), `application/pdf` (direct passthrough to PDF-capable printers), `text/plain` (UTF-8) & built-in Diagnostic Test Page (embedded minimal 8x16 bitmap font, zero OS font deps).
- **Transforms:**
  - **Page Range & Copies:** `"1-3,5,8-10"`; software copy unrolling when printer `copies-supported < N` (`CP1`), always emitting raster `NumCopies = 1` to prevent $N \times N$ multiplication.
  - **N-Up (`1, 2, 4, 6, 9, 16`):** Only runs when `number-up > 1` (double-imposition guard). Auto-rotation (`2->2x1`, `6->3x2` landscape for portrait input; inverted for landscape input), printable margins (default 4.23 mm), 2 mm gutter, reading orders (`lrtb`, `rltb`, `tblr`, `tbrl`), aspect-preserving `fit`/`fill`/`actual`, optional 0.5 pt `#888888` cell borders (omitted on empty trailing cells).
  - **Color / Grayscale / 1-Bit B&W:**
    - Color: sRGB 8-bit (`srgb_8`, CS=19, additive `0=black, 255=white`).
    - Grayscale: ITU-R BT.709 fast integer luminance `Y = (54*R + 183*G + 19*B + 128) >> 8` (`sgray_8`, CS=18, additive `0=black, 255=white`) paired with **mandatory IPP `print-color-mode=monochrome`** (forces pigment K ink on color inkjets).
    - 1-bit B&W: Text-Sharp (`Y < 168`) and Photo/Mixed (**Serpentine Floyd-Steinberg** + 4x4 Bayer), emitting `black_1` (CS=3, **subtractive polarity: bit `0`=white, bit `1`=black**, packed 8 pixels/byte MSB-first!) ONLY if printer advertises `black_1` in `pwg-raster-document-type-supported`; otherwise emit crisp `0x00`/`0xFF` pixels inside `sgray_8` + IPP `print-color-mode=bi-level` (or `monochrome`).
  - **Duplex:** Hardware duplex appends **1 blank white page when total pages is odd** and applies exact 4-mode `sheet-back` matrix on even pages (`normal`/`DM1`: no-op; `rotated`/`DM3`: 180-deg on long-edge; `flipped`/`DM2`: Y-flip on long-edge, X-flip on short-edge; `manual-tumble`/`DM4`: 180-deg on short-edge) while setting `CrossFeedTransform@456` and `FeedTransform@460` (`+1`/`-1`). Guided Manual Duplex splits Pass 1 (odd) / Pass 2 (even forward or reverse per tray profile, prompting user to remove trailing odd sheet).
- **Exact Egress Wire Codecs & Quirk Mitigations (`internal/raster` + `internal/transport`):**
  - **`image/pwg-raster` (PWG 5102.4):** Sync `"RaS2"` (BE only), 1796-byte BE page header (`PwgRaster@0..63="PwgRaster\0"`, `Duplex@272`, `HWResolution@276`, `Tumble@368`, `Width@372`, `Height@376`, `BitsPerColor@384`, `BitsPerPixel@388`, `BytesPerLine@392=(BPP*W+7)/8`, `ColorOrder@396=0`, `ColorSpace@400`, `NumColors@420`, `TotalPageCount@452`, `CrossFeedTransform@456`, `FeedTransform@460`, `PrintQuality@484`, `RenderingIntent@1668`, `PageSizeName@1732`), two-level PackBits (line-repeat `0..255`, unit-repeat `0..127`, literal `129..255` = `257-count`, **never emit `0x80`**, unit = `max(1, BPP/8)`).
  - **`image/urf` (Apple Raster / UNIRAST):** 12-byte header (`"UNIRAST\0"` + uint32 BE `pageCount`) + 32-byte BE page header (`+0` bpp, `+1` colorspace `0=sGray/1=sRGB/3=AdobeRGB/4=DeviceGray/6=CMYK`, `+2` duplex `0=none/1=short/2=long`, `+3` quality `0/3/4/5`, `+4` mediaType, `+5` inputSlot, `+12` width, `+16` height, `+20` dpi) + PackBits (decoder supports `0x80` white-fill-to-EOL).
  - **`application/PCLm` (Mopria):** `%PDF-1.7\n%PCLm 1.0\n`, horizontal strips sized to `pclm-strip-height-supported` (powers of 2 >= 16), `/FlateDecode` (text/gray) or `/DCTDecode` (color photos), streamable object order before `/Catalog`/`xref`.
  - **`application/pdf` pass-through** & **`PCL 5e + PJL`** (300 DPI Mode-2 TIFF over RAW 9100 & LPR 515 RFC 1179).
  - **HP/Consumer HTTP Quirk Mitigations:** Buffered fixed **`Content-Length`** (avoids HP/Brother chunked stalls), disabled **`Expect: 100-continue`**, **`Connection: close`** on job POSTs, strict RFC 8011 §4.1.4 attribute ordering (`attributes-charset`, `attributes-natural-language`, `printer-uri`), IPP `2.0 -> 1.1` fallback on `0x0503`, well-known `rp` probe chain (`/ipp/print` -> `/ipp/port1` -> `/ipp` -> `/printer` -> `/printers/lp` -> `/`).

#### F. Embedded Web UI Design Spec (`internal/webui`) — OPERATE Mode
- **Embedded Assets:** `//go:embed static/*` — vanilla HTML5 + accessible WCAG AA CSS + ES2022 JS (~25 KB, zero CDN, zero Node/npm build step).
- **Information Architecture & Shell Layout (Constraint Worship: Status -> Queue -> Print):**
  ```text
  +-------------------------------------------------------------------------------+
  | OpenPrinterDriver   [o] Loopback IPP :16310 OK                [+ Add Printer] |
  +------------------+------------------------------------------------------------+
  | [Printers]       | Paired Printers                                            |
  | [Direct Print]   | +--------------------------------------------------------+ |
  | [Jobs (2)]       | | HP Smart Tank 670 series          [Ready]  192.168.1.87| |
  | [Diagnostics]    | | Ink: K 78% | C 64% | M 52% | Y 41%   OS Queue: Active  | |
  |                  | | [Print Test Page]  [Direct Print]  [Details / Queue]   | |
  |                  | +--------------------------------------------------------+ |
  +------------------+------------------------------------------------------------+
  ```
- **Visual Design Tokens (`:root`, Light + `prefers-color-scheme: dark`):**
  - Light palette: `--bg: #F7F8FA`, `--surface: #FFFFFF`, `--border: #E2E6EC`, `--text: #111827`, `--text-muted: #4B5563`, `--accent: #1D4ED8` (hover `#1E40AF`).
  - Dark palette: `--bg: #0F1419`, `--surface: #181F27`, `--border: #2B3544`, `--text: #F3F4F6`, `--text-muted: #9CA3AF`, `--accent: #60A5FA`.
  - Semantic status tokens (all >= 4.5:1 WCAG AA, paired with distinct SVG icon + text label for colorblind users): Ready (`#15803D`/`#DCFCE7`), Sleeping (`#0369A1`/`#E0F2FE`), Attention (`#B45309`/`#FEF3C7`), Blocked/Offline (`#B91C1C`/`#FEE2E2`), Relocating (`#4338CA`/`#E0E7FF`).
  - Typography: `"IBM Plex Sans", "Segoe UI Variable", "Segoe UI", "SF Pro Text", sans-serif` (body `16px`/1rem, line-height `1.5`, heading spacing greater above than below) + `"IBM Plex Mono", "Cascadia Mono", ui-monospace, monospace` with `font-variant-numeric: tabular-nums` for IPs, ports, page counts, and SPKI hashes. Custom `::selection`, `accent-color`, and `:focus-visible` `2px solid var(--accent)`.
  - Anti-Slop Rules: Utility list/panel layout (zero 3-col marketing card grids, zero purple gradients, zero emoji icons, zero pulsing dots, zero colored left-border bars, zero placeholder-as-label inputs).
- **Interaction State Matrix (Required Coverage):**

| Feature | Loading | Empty | Error | Success | Partial |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Printers Home** | Skeleton rows + `Checking printer health...` | Warm welcome panel + auto-triggered LAN scan CTA + "Add by IP" button | Non-blocking error banner with exact cause + `[Retry]` | Live 6-state rows, ink bars, IP auto-heal toast, OS queue badge | Some printers Ready while 1 is Offline/Relocating (scoped per-row, never global lock) |
| **Add Printer Wizard** | Progressive streaming list (`Scanning mDNS, WS-Discovery, ARP...`) | Helpful checklist (check Wi-Fi band, Public Firewall note, manual IP entry input) | Clear inline error (`Port 631 unreachable on 192.168.1.99 — verify IP or power`) | Shows UUID, Model, Protocols, TOFU SPKI fingerprint -> `[Pair Printer]` | Printer found via WSD/9100 only -> warns Tier 3/Tier 5 capability honestly |
| **Direct Print** | File validation + live `<canvas>` preview render | Dropzone accepting PNG, JPEG, PWG, TXT, PDF + file picker button | Client-side 256 MB cap warning; PDF-on-raster-only friendly actionable banner (use OS queue or `-tags pdfium`) | Job queued toast + link to Jobs view; submit button `disabled` + `aria-busy` during POST | Multi-page preview with page-range filter & N-up grid overlay |
| **Jobs & Manual Duplex** | Initial fetch skeleton | Quiet state (`No active jobs — your print history is cryptographically cleared on completion`) | Blocking alert (`Out of paper — load Letter paper to auto-resume`) or Cert-Changed modal (old vs new SPKI) | Live SSE page progress bar + auto-clear to Completed | **Manual Duplex Pass 1 Done:** clear SVG flip-edge illustration (Long vs Short edge) + odd-page sheet removal note + `[Continue Pass 2]` |
| **OS Diagnostics** | `Inspecting OS queues...` | `All OS print queues look healthy` | Elevation/CUPS-stopped notice with exact copyable fix | Side-by-side table flagging brittle `WSD-<uuid>` / static-IP queues + `[Create Safe Queue]` | Mix of healthy OPD queues + untouched pre-existing vendor queues |
| **SSE Event Stream** | Connecting dot | N/A | Top slim banner `Reconnecting to openprinterd...` (auto-backoff, keeps cached read-only view) | Live silent updates (`aria-live="polite"`) | Restores full state snapshot immediately on reconnect |

- **Responsive & Accessibility Contract:**
  - Viewports: Desktop (`>=1024px` 220px left rail + max 1120px content), Tablet (`768-1023px` slim top nav), Narrow/Snapped (`<768px` fixed bottom 4-tab nav, single-column stack, >= 44x44px touch targets).
  - Full keyboard nav (`Tab`, `Esc` closes modals + restores focus), explicit `<label for>` on all controls, `aria-live="assertive"` on jams/cert mismatches, `prefers-reduced-motion: reduce` disables transitions, `47+` char printer names truncate cleanly with full `title` tooltip.

#### G. CLI Ergonomics, TTHW (<60s) & Lifecycle (`cmd/openprinterd`, `scripts/`)
- **<60-Second Time-to-First-Print (TTHW) Journey:**
  1. `openprinterd run --open-ui` (0-15s, zero admin): starts loopback servers (or if an instance is **already running**, detects it via authenticated `/api/health` and opens its UI directly instead of crashing with `address already in use`!), redeems a 60s single-use `/auth/redeem` nonce, opens browser.
  2. Pair discovered printer & click **Print Test Page** (15-35s).
  3. Click **Add OS Queue** or run `openprinterd install` (35-60s) -> print from any app via `Ctrl+P` / `Cmd+P`.
- **CLI Subcommands & Deterministic Exit Codes:**
  - `openprinterd run [--open-ui] [--ipp-port 16310] [--ui-port 16311] [--mock-printer]` (portable zero-install mode; `--mock-printer` spins up an in-process virtual printer for zero-hardware testing/demos!).
  - `openprinterd install [--dry-run]` / `openprinterd uninstall [--dry-run]` (idempotent service + queue setup/teardown; clear elevation hint on insufficient privileges).
  - `openprinterd install-queue <slug>` / `uninstall-queue <slug>`
  - `openprinterd discover [--json]` / `status [--json]` / `diagnose [--json] [--bundle]` / `test-page <slug>` / `print <slug> <file> [--color color|gray|bw-text|bw-photo] [--duplex off|long|short|manual] [--nup 1|2|4|6|9|16] [--pages 1-3] [--copies 1] [--dry-run] [--json]`
  - `openprinterd service` (Windows SCM headless Session 0) / `openprinterd tray` (Windows interactive Session 1 tray) / `openprinterd version`.
  - **Exit Codes:** `0` success, `1` runtime/network error, `2` invalid flags/args, `3` elevation required, `4` printer blocked/offline, `5` IPPS TOFU certificate mismatch.
  - **Structured Error Format:** Every CLI & API error returns **Problem + Cause + Exact Fix** (`{"error": {"code", "message", "cause", "hint"}}`).
  - Thin convenience wrappers: `scripts/install.ps1`, `scripts/uninstall.ps1` (Windows) and `scripts/install.sh`, `scripts/uninstall.sh` (macOS + Linux).

---

## 3. Explicit CSO Security Controls (Zero-Flaw Invariant)

Every control below is implemented in `internal/security` / `internal/osprint` and enforced by automated regression tests + **5 Go fuzz targets** + a mandatory pre-ship `/cso` audit gate:

| # | Threat Vector | Mandatory Control | Exact Implementation |
| :---: | :--- | :--- | :--- |
| **S1** | **Network Exposure** | Strict loopback-only bind | IPP binds ONLY `127.0.0.1:16310` (opt TLS `:16312`), Web UI ONLY `127.0.0.1:16311`. Never `0.0.0.0` or `[::]`. |
| **S2** | **DNS Rebinding (Both Ports)** | Exact `Host` allowlist | Middleware rejects any `r.Host` not matching `127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>` with `421 Misdirected Request`. |
| **S3** | **Browser Drive-by Printing on IPP Port** | Dual-port isolation + Browser-header rejection | IPP port serves ONLY `/ipp/printers/<slug>`, requires `POST` + exact `Content-Type: application/ipp`, and **rejects (`403`) ANY request carrying `Origin`, `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`, or `Referer`**. |
| **S4** | **CSRF & Cross-Origin Theft on Web UI** | Go 1.27 `http.CrossOriginProtection` + Zero CORS + 256-bit Auth | Wrap UI/API in stdlib `http.NewCrossOriginProtection()`. Never emit `Access-Control-Allow-Origin`. Require 256-bit `crypto/rand` Bearer token (`api.token`, ACL-protected, `subtle.ConstantTimeCompare`) or single-use 60s-TTL `/auth/redeem?code=<nonce>` setting `HttpOnly; SameSite=Strict; Path=/` cookie and `303` redirecting to `/` (`Referrer-Policy: no-referrer`). Emit strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`. |
| **S5** | **SSRF (LAN Pivot / IPv4-Mapped IPv6 / Cloud Metadata)** | Post-DNS `Unmap()` Egress Allowlist + Zero Redirects | Outbound dialer `Control` callback (post-DNS resolution!) calls **`addr = addr.Unmap()` FIRST** (closing `::ffff:127.0.0.1` / `::ffff:169.254.169.254` bypasses!), allows ONLY RFC1918 (`10/8`, `172.16/12`, `192.168/16`), RFC 4193 ULA (`fc00::/7`), or IPv6 link-local (`fe80::/10`), and explicitly blocks loopback (`127/8`, `::1`), unspecified (`0/8`, `::`), IPv4 link-local/cloud metadata (`169.254/16`, `fd00:ec2::254`, `100.100.100.200`), multicast TCP, routed WAN IPs, and non-printing ports (allowlist: `80, 443, 631, 515, 9100-9103, 3910, 3911, 8080, 8443`). `http.Client.CheckRedirect` rejects all 3xx responses. Discovery scans rate-limited (1/10s, `/24` max). |
| **S6** | **Sensitive Spool Leakage (Shared PC / SSD)** | Protected OS ACLs + Per-Job AES-256-GCM + Crypto Erasure | Windows: `SetNamedSecurityInfoW` protected explicit-SID DACL (`D:P` with `SY` + `BA` + `<Service-Virtual-SID>` or `<Current-User-SID>`, **explicitly avoiding the `OW` SDDL pitfall**) + reject `FILE_ATTRIBUTE_REPARSE_POINT`. macOS/Linux: `0700` dir / `0600` files (`O_CREATE\|O_EXCL\|O_NOFOLLOW`). All spool payloads encrypted with unique random 256-bit AES-256-GCM DEK (DPAPI-wrapped on Win for queued retries); `clear(dek)` + unlink immediately on done/cancel + 24h orphan GC. Never log document content; redact titles. |
| **S7** | **Print / Decompression Bombs (DoS)** | Hard Stream, Disk & Pixel Caps | Per-job cap **256 MB** (`io.LimitReader`), loopback `compression-supported=["none"]` (no ingress gzip bomb), total spool quota **1 GB** (`507`/`server-error-busy`), max **16** active jobs, max **1,000** pages/job, max **1200 DPI**, max **15,000 x 15,000 px**, max **32 MB** scanline buffer, streaming page-by-page, 30s per-page timeout. |
| **S8** | **Untrusted LAN Responses (`CVE-2024-47176` class)** | Zero Auto-Add + Zero PPD + Bounded Parsers | Never auto-add discovered printers; zero PPD generation. IPP cap **1 MB**, **1,024** attrs, `begCollection` depth **4**, strings **1,023 B**; strip control + Unicode bidi overrides; HTML-escape UI strings; validate `adminurl` to `http://`/`https://` + same-LAN host. mDNS UDP packet cap **4 KiB**, TXT cap **1,500 B**, DNS compression-pointer loop guard (visited bitmap + <=16 hops), strict `rp`/`UUID`/`pdl` validation. WS-Discovery cap **64 KiB**, stdlib `encoding/xml` (no DTD/XXE/Billion-Laughs), depth <= **32**, bind `XAddrs` host to UDP source IP. SNMP read-only allowlist, 4 KiB PDU cap, strictly-increasing OID walk guard. |
| **S9** | **IPPS MitM & Downgrade** | RFC 8010/7435 TOFU SPKI Pinning + No Silent Downgrade | TLS >= 1.2 default. Try OS CA first; for self-signed consumer certs, pin leaf **SPKI SHA-256** bound to `printer_uuid` on explicit user pairing and verify inside `VerifyPeerCertificate` (never blind `InsecureSkipVerify`). Mismatch -> **HARD PAUSE** + explicit user re-trust modal. Never silently downgrade `ipps://` -> plaintext `ipp://` or RAW 9100 on rebind. |
| **S10** | **Privilege & Safe-Install Boundary** | Least Privilege + Zero Unsigned Drivers + Ownership Tagging | Windows: headless Session 0 `NT AUTHORITY\LocalService` + `SERVICE_SID_TYPE_UNRESTRICTED` (never `LocalSystem`), separate Session 1 tray, inbox `Microsoft IPP Class Driver` only. macOS/Linux: user-level `launchd`/`systemd --user` + inbox CUPS `-m everywhere`. All owned queues/ports tagged (`OPD_IPP_*` / `opd-*` / `Managed by OpenPrinterDriver`) and tracked in `owned_queues.json` (`schema_version: 1`); **never alters pre-existing OS printers**. |
| **S11** | **OS Command & Argument Injection** | Strict Argv-Only Execution + Strict Regex Allowlists | **ZERO shell (`sh -c`, `cmd /c`) or PowerShell string interpolation anywhere.** All subprocess calls (`lpadmin`, `lpstat`, `launchctl`, `systemctl`, `arp`, `open`, `xdg-open`, `powershell.exe`) use `exec.CommandContext(ctx, bin, args...)` with discrete argv elements. On Windows PowerShell, pass dynamic values ONLY via child process env vars (`OPD_QUEUE_NAME`, `OPD_IPP_URL`) into a **compile-time constant** script (`-NoProfile -NonInteractive`). Validate every `slug` against `^[a-z0-9][a-z0-9-]{0,47}$`, every queue name against `^[A-Za-z0-9 _.-]{1,64}$`, every CUPS queue ID against `^opd-[a-z0-9-]{1,48}$` (cannot start with `-`), and construct `IppURL` strictly internally. |

---

## 4. Exact Go Package Layout & Minimal Dependencies

### 4.1 Direct Dependencies (`go.mod` — Ponytail + Apache-2.0 Verified)
Only **3 direct external modules** with **ZERO external transitive dependencies** (100% pure Go, `CGO_ENABLED=0` across all 6 OS/arch targets, 100% BSD-2/3-Clause Apache-2.0 compatible):

| Module | License | Transitive External Deps | Verified Engineering Rationale |
| :--- | :--- | :---: | :--- |
| `github.com/OpenPrinting/goipp` | **BSD-2-Clause** | **0** | Official OpenPrinting RFC 8010/8011 IPP codec powering `ipp-usb`; avoids hand-rolling binary IPP framing & collections. |
| `golang.org/x/sys` | **BSD-3-Clause** | **0** | Official Go OS syscall library for Windows SCM, explicit DACLs, DPAPI, `GetIpNetTable2`, `dnsapi.dll`, `Shell_NotifyIconW`, and Unix `O_NOFOLLOW`/`flock`. |
| `github.com/gosnmp/gosnmp` | **BSD-3-Clause** | **0** *(prod)* | Pure-stdlib SNMPv1/v2c BER reader; handles quirky consumer printer BER tags (`Gauge32`/`Counter32`/non-minimal lengths) that Go's strict DER `encoding/asn1` rejects. |

*(Eliminated `github.com/brutella/dnssd` during `/autoplan` Eng Review: it pulled in `miekg/dns`, `golang.org/x/net`, and Linux-only `vishvananda/netlink` with unimplemented Windows `ControlMessage` and `netlink_others.go` log spam. Replaced with ~220 LOC pure-stdlib RFC 6762/6763 read-only browser + `FuzzParseMDNS` + Windows `dnsapi.dll`.)*  
*(Optional build-tagged extension `-tags pdfium`: `github.com/klippa-app/go-pdfium` Wazero WASM; excluded from default ~9-12 MB build.)*

### 4.2 Directory & Package Tree (12 Packages + Scripts, Clean Dependency DAG)

```text
OpenPrinterDriver/
├── go.mod / go.sum
├── scripts/
│   ├── install.ps1               # Windows thin wrapper -> openprinterd install
│   ├── uninstall.ps1             # Windows thin wrapper -> openprinterd uninstall
│   ├── install.sh                # macOS/Linux thin wrapper -> openprinterd install
│   └── uninstall.sh              # macOS/Linux thin wrapper -> openprinterd uninstall
├── cmd/
│   └── openprinterd/             # Entrypoint, CLI subcommands, DI wiring, lifecycle
│       ├── main.go
│       ├── cmd_run.go            # run (--open-ui, --mock-printer, already-running detect) / service / tray / install / uninstall
│       ├── cmd_cli.go            # discover / status / print / test-page / install-queue / uninstall-queue / diagnose / version
│       └── config.go             # Atomic config.json (schema_version=1) & OS-appropriate default data dirs
└── internal/
    ├── security/                 # Leaf: HTTP guards, SSRF dialer, OS ACLs, AES-GCM, DPAPI/key, TOFU, sanitizers + fuzz
    │   ├── http_guards.go        # Host allowlist, IPP browser-header blocker, UI CrossOriginProtection + /auth/redeem
    │   ├── ssrf.go               # SafeDialContext (post-DNS Unmap() IP/port check) + RejectRedirects
    │   ├── spool_crypto.go       # Chunked AES-256-GCM encrypt/decrypt + zeroize
    │   ├── keywrap_windows.go    # Windows DPAPI CryptProtectData / CryptUnprotectData
    │   ├── keywrap_unix.go       # macOS/Linux 0600 O_NOFOLLOW key wrapping (//go:build unix)
    │   ├── acl_windows.go        # Protected explicit-SID DACL + reparse-point check (zero OW pitfall)
    │   ├── acl_unix.go           # POSIX 0700/0600 + O_CREATE|O_EXCL|O_NOFOLLOW (//go:build unix)
    │   ├── tofu.go               # SPKI SHA-256 extraction + tls.Config TOFU verifier
    │   ├── sanitize.go           # Control/bidi stripper, slug/queue-name/mDNS/adminurl validators
    │   └── security_fuzz_test.go # FuzzHostAndSSRFGuard + unit/regression tests
    ├── identity/                 # Leaf: 6-tier Identity Graph, endpoint ranking, atomic JSON store
    │   ├── graph.go              # PrinterRecord, Endpoint, 6-tier Match() + ambiguity guard
    │   └── store.go              # Atomic write-tmp-fsync-rename persistence (schema_version=1)
    ├── raster/                   # Leaf: Pure-Go PWG/URF/PCLm/PCL5e codecs + N-up/Color/Duplex pipeline + fuzz
    │   ├── types.go              # PageCanvas, JobOptions, Limits (15000px / 1200DPI / 32MB scanline)
    │   ├── packbits.go           # Shared two-level PackBits encoder/decoder (PWG no-0x80 + URF 0x80)
    │   ├── pwg.go                # PWG 5102.4 1796-byte BE header encode/decode + black_1 polarity
    │   ├── urf.go                # Apple UNIRAST 12B+32B BE encode/decode
    │   ├── pclm.go               # Mopria PDF-1.7 strip encoder (FlateDecode / DCTDecode)
    │   ├── pcl5.go               # PJL + PCL 5e 300 DPI Mode-2 TIFF raster encoder
    │   ├── color.go              # sRGB -> BT.709 Gray -> 1-bit Text / Serpentine Floyd-Steinberg / Bayer
    │   ├── impose.go             # N-up 1/2/4/6/9/16 geometry, auto-rotate, margins, borders, reading order
    │   ├── duplex.go             # Sheet-back transforms (normal/rotated/flipped/manual-tumble), odd padding, manual split
    │   ├── ingress.go            # PNG/JPEG/PWG/Text/TestPage decoders + optional pdf_stub.go hook
    │   ├── pipeline.go           # End-to-end streaming page processor
    │   └── pwg_fuzz_test.go      # FuzzParsePWGRaster + golden pixel tests
    ├── osprint/                  # Depends on: security, identity (build-tagged Windows, macOS, Linux)
    │   ├── osprint.go            # Cross-platform QueueManager, ServiceManager, DiagnosticReport interfaces & manifest
    │   ├── osprint_windows.go    # Static env-bound Add/Remove-Printer, WPP/RequireIpps, WSD diag, Session 0 SCM, Session 1 Tray
    │   ├── osprint_darwin.go     # Argv-only lpadmin -m everywhere, lpstat diag, LaunchAgent plist, open browser
    │   └── osprint_linux.go      # Argv-only lpadmin -m everywhere, lpstat diag, systemd --user unit, xdg-open
    ├── discovery/                # Depends on: security, identity
    │   ├── manager.go            # Unified discovery coordinator + passive Hello event bus
    │   ├── mdns.go               # Pure-Go stdlib RFC 6762/6763 UDP 5353 browser + bounded DNS decompression + TXT parser
    │   ├── mdns_windows.go       # dnsapi.dll DnsServiceBrowse supplement + TTL pruner (mdns_unix.go stub)
    │   ├── mdns_fuzz_test.go     # FuzzParseMDNS (compression loops, malformed TXT/SRV/PTR/A/AAAA)
    │   ├── wsd.go                # WS-Discovery UDP 3702 SOAP Probe + stdlib XML ProbeMatch (source-IP bound)
    │   ├── snmp.go               # Read-only allowlisted Printer-MIB + Host-Resources-MIB reader (gosnmp)
    │   ├── arp_windows.go        # Zero-admin GetIpNetTable2 IP<->MAC lookup
    │   ├── arp_darwin.go         # Argv-only `arp -an` parser
    │   ├── arp_linux.go          # Direct `/proc/net/arp` file parser (zero subprocess)
    │   ├── subnet.go             # Bounded rate-limited /24 last-resort probe (24 concurrent, 250ms timeout)
    │   └── wsd_fuzz_test.go      # FuzzParseWSDiscovery
    ├── ipp/                      # Depends on: security, identity
    │   ├── codec.go              # Bounded goipp decode wrapper (1MB, 1024 attrs, depth 4, RFC ordering)
    │   ├── client.go             # IPP/IPPS client (2.0->1.1 fallback, Create-Job->Print-Job fallback, HP quirks)
    │   ├── server.go             # Loopback IPP Everywhere server (Get-Printer-Attributes, media-col-database, jobs)
    │   ├── notify.go             # RFC 3995/3996 Create-Printer-Subscription + Get-Notifications
    │   └── ipp_fuzz_test.go      # FuzzParseIPP
    ├── transport/                # Depends on: security, identity, ipp, raster
    │   ├── selector.go           # Tier 1-4 transport + PDL format negotiation & firmware quirk profiles
    │   ├── raw9100.go            # TCP 9100 AppSocket + PJL sender
    │   └── lpr515.go             # RFC 1179 LPR/LPD sender
    ├── health/                   # Depends on: identity, ipp, discovery
    │   ├── watchdog.go           # 6-state machine + adaptive polling + cold-start Checking
    │   ├── reasons.go            # RFC 8011 printer-state-reasons parser & human messages
    │   └── supplies.go           # Dual CUPS marker-* + PWG 5100.13 printer-supply + SNMP (-1/-2/-3 safe)
    ├── spool/                    # Depends on: security, identity, raster, transport, health, discovery
    │   ├── wal.go                # Append-only NDJSON WAL (schema_version=1) + tail-truncation recovery + compaction + 24h GC
    │   ├── store.go              # Quota-enforced (256MB/1GB) encrypted job file store
    │   └── worker.go             # Per-printer serialized Job State Machine (Preflight, Rebind, Backoff, Reconcile, ManualDuplex, Cancel)
    ├── webui/                    # Depends on: security, identity, spool, health, discovery, osprint, raster
    │   ├── server.go             # 127.0.0.1:16311 HTTP server, /auth/redeem (60s single-use), REST API, SSE /api/events
    │   ├── api_handlers.go       # Printers, Discovery, Direct Print, Jobs, Manual Duplex, OS Health Diagnose
    │   └── static/               # Embedded via //go:embed (index.html, app.css, app.js — zero build step)
    └── mockprinter/              # Test & --mock-printer demo package: In-process Chaos Mock Printer Harness
        ├── server.go             # Full IPP 2.0/1.1 + IPPS + RAW 9100 + LPR 515 + WSD + SNMP simulator
        ├── chaos.go              # Fault injectors (IP/port move, UUID collision, sleep, HP stalls, cert swap, bombs)
        └── capture.go            # Captures decoded PWG/URF/PCLm/PCL5e pages & IPP attrs for golden assertions
```

---

## 5. Error & Rescue Registry + Failure Modes Registry

### 5.1 Error & Rescue Registry

| Subsystem | Failure Condition | User-Visible Symptom (Honest!) | Automated Recovery / Rescue Action |
| :--- | :--- | :--- | :--- |
| **Loopback Bind (Already Running)** | `openprinterd run --open-ui` launched while daemon already owns `:16310`/`:16311` | Seamless browser open to running dashboard (no crash!) | Probe authenticated `/api/health` with local `api.token`; if healthy openprinterd, trigger browser open and exit `0`. |
| **Loopback Bind (Foreign Port Conflict)** | Port `16310` or `16311` occupied by another app | Actionable startup error naming port & `--ipp-port`/`--ui-port` fix | Fail fast with exit code `1`; never silently switch to ephemeral port (would orphan OS queue URL). |
| **WAL Truncated Final Line** | Power loss mid-`wal.ndjson` append | None (logged cleanly at startup) | Truncate trailing incomplete line to last valid `\n`, `fsync`, replay intact records cleanly. |
| **WPP `RequireIpps=1` (Win)** | Enterprise policy blocks plain `http://` IPP | Detected automatically at install/diagnose | Switch loopback queue URL to `https://127.0.0.1:16312/ipp/printers/<slug>` with local loopback cert. |
| **Insufficient Privilege (`install`)** | Non-admin user runs `openprinterd install` on Windows or non-`lpadmin` user on Linux | Clear fix naming elevated command + zero-admin `openprinterd run --open-ui` alternative | Exit code `3` with exact copyable command; zero partial install state left behind. |
| **DHCP IP / Port Change** | `ECONNREFUSED` / `ETIMEDOUT` / `EHOSTUNREACH` on known IP | State briefly `Relocating`, then `Ready` + toast *"Auto-healed to new IP"* | 1) OS ARP MAC lookup (<5ms) -> 2) Active mDNS + WS-Discovery -> 3) Bounded `/24` probe -> Verify 6-tier Identity Graph -> Resume job seamlessly. |
| **DHCP IP Collision (Wrong Printer)** | Pre-flight `printer-uuid` mismatches paired printer | State `Relocating`; confidential pages NEVER leak | Abort pre-flight before streaming; trigger Identity Graph rebind to locate the real printer. |
| **Printer Wi-Fi Deep Sleep** | Initial TCP SYN takes 3-7s or first SYN times out | State `Sleeping (Wakeable)` -> `Printing` | 6s initial connect timeout + 1 immediate 8s retry before declaring endpoint unreachable. |
| **HP Chunked / `100-continue` Stall** | Printer hangs on chunked POST or `Expect: 100-continue` | None (structurally eliminated) | Spool rendered raster first; send fixed `Content-Length`, disable `Expect: 100-continue`, send `Connection: close`. |
| **Legacy IPP 1.1 / No `Create-Job`** | Printer returns `0x0503` (version) or `0x0501` (op) | None (transparent downgrade) | Retry with IPP `1.1` on `0x0503`; fall back to single-call `Print-Job` on `0x0501` and cache capability. |
| **Mid-Stream Wi-Fi Drop** | TCP reset/EOF during `Send-Document` | Status *"Reconnecting & checking printer progress..."* | Rebind -> `Get-Job-Attributes(remote_job_id)`: skip if `completed`, monitor if `processing`, retry remaining pages if `aborted`. On RAW 9100 mid-stream drop -> pause in `NeedsUserConfirm`. |
| **Paper Out / Jam / Door Open** | `printer-state=stopped` + `media-empty`/`media-jam`/`door-open` | Exact actionable alert in OS Queue + Web UI | Transition to `Attention (Blocking)` + `BlockedWait`; preserve encrypted spool; poll 5s-30s; auto-resume when cleared. |
| **IPPS Cert Changed (MitM/Reset)** | Leaf SPKI SHA-256 != pinned fingerprint | Red alert *"Security certificate changed - verify before printing"* | **Hard pause** job & block traffic (exit code `5` in CLI) until user explicitly reviews fingerprint & clicks Re-Trust. Zero silent downgrade to plaintext HTTP. |
| **Windows Firewall Drops Raw mDNS** | UDP 5353 blocked on Public profile / unsigned `.exe` | Transparently rescued | `dnsapi.dll` `DnsServiceBrowse` + WS-Discovery + ARP/SNMP continue discovering; UI notes Public network profile if detected. |
| **CUPS Not Running (Linux/macOS)** | `lpadmin` fails because `cupsd` is stopped/absent | Honest UI guidance *"CUPS unavailable - Direct Print still works; start CUPS to add native OS queue"* | Portable Direct Print (`openprinterd run --open-ui`) continues working 100% independently of CUPS. |
| **Tier 5 Proprietary GDI Printer** | Port 9100 open, no IPP/AirPrint/Mopria/PCL5e/PS | Honest badge *"Proprietary host-based printer (not supported)"* | Refuse to blast raw bytes at port 9100 (prevents 50-page ASCII garbage waste). |
| **Spool Quota / Print Bomb** | Upload > 256 MB, disk > 1 GB, or page > 15,000 px | Clean error *"Job exceeds safety limit"* | Reject immediately with IPP `server-error-busy` / HTTP `413`/`507`; zero OOM, zero disk exhaustion. |

### 5.2 Critical Failure Modes Registry (Design Invariants)

| # | Catastrophic Failure Mode | Structural Prevention |
| :---: | :--- | :--- |
| **F1** | **Silent Double-Imposition** (OS imposes 4-up AND daemon imposes 4-up -> tiny 16-up) | Only impose in `internal/raster` when IPP job `number-up > 1`; always emit downstream `number-up = 1`. |
| **F2** | **Solid-Black Page / Ink Tank Drain (`black_1` polarity inversion)** | Unit + golden pixel test asserting PWG `black_1` uses subtractive `0=white, 1=black` and falls back to `sgray_8` (`0x00`/`0xFF`) if printer omits `black_1`. |
| **F3** | **Color Inkjet Using C+M+Y Dye for Grayscale** | Always pair `sgray_8` raster with IPP `print-color-mode=monochrome`. |
| **F4** | **Upside-Down Duplex Back Page or Stuck Final Sheet** | Apply exact 4-mode `sheet-back` matrix on even pages AND append 1 blank white page when duplex page count is odd. |
| **F5** | **$N \times N$ Copy Multiplication** | Always set raster header `NumCopies = 1`; unroll copies in software only when printer lacks `copies-supported >= N` (then send IPP `copies = 1`). |
| **F6** | **Breaking User's Existing OS Printers** | Every uninstall/remove call checks ownership manifest AND ownership tag (`Managed by OpenPrinterDriver` / `OPD_IPP_*` / `opd-*`); zero writes to non-owned queues. |
| **F7** | **Plaintext Sensitive Documents Left on Disk** | Spool writer ONLY writes through AES-256-GCM stream wrapper; plaintext never touches disk; startup GC purges orphans >24h. |
| **F8** | **Drive-By Website Printing, LAN SSRF (incl. `::ffff:127.0.0.1`), or OS Command Injection** | Dual-port split + `Host` allowlist + IPP browser-header reject + UI `http.CrossOriginProtection` + Bearer/60s-redeem auth + post-DNS `Unmap()` SSRF dialer + zero 3xx redirects + strict argv-only `exec.CommandContext` + regex allowlists. |
| **F9** | **Windows Session 0 Service Crash from GUI Tray Calls** | Strict separation: `openprinterd service` is 100% headless Session 0; `openprinterd tray` runs only in interactive Session 1 over `:16311`. |
| **F10** | **Concurrent Jobs Interleaving / Cancel-During-Stream Leak** | One serialized worker goroutine per physical `printer_id`; cancel immediately triggers per-job context cancel + IPP `Cancel-Job` + crypto wipe (tested under `-race`). |

---

## 6. Comprehensive Test, Fuzzing & Cross-Compile Plan

All tests run deterministically via `go test -race ./...` with **zero writes to real OS printers or physical LAN devices**:

1. **Unit & Golden Pixel Tests (`internal/raster`):**
   - **PWG Raster Wire Conformance:** Verify `"RaS2"`, exact 1796-byte BE header offsets (`PwgRaster@0`, `Duplex@272`, `HWResolution@276`, `Tumble@368`, `Width@372`, `Height@376`, `BitsPerColor@384`, `BitsPerPixel@388`, `BytesPerLine@392`, `ColorOrder@396==0`, `ColorSpace@400`, `NumColors@420`, `TotalPageCount@452`, `CrossFeedTransform@456`, `FeedTransform@460`, `PrintQuality@484`, `PageSizeName@1732`), PackBits round-trip for `srgb_8`, `sgray_8`, `black_1` (subtractive polarity + zero `0x80`).
   - **Apple URF, PCLm, PCL 5e & LPR 515 Conformance:** Verify `"UNIRAST\0"` + 32B header + `0x80` decode; `%PDF-1.7\n%PCLm 1.0\n` strips + Flate/DCT decode; PJL + PCL 5e Mode-2 TIFF rows + RFC 1179 ACK sequence.
   - **Pixel-Accurate Feature Golden Tests:** Synthetic checkerboard/gradient/text pages verifying Color, BT.709 Grayscale, 1-bit Text vs Serpentine Floyd-Steinberg vs Bayer, N-up `1/2/4/6/9/16` cell geometry/margins/auto-rotation/borders/reading-order, all 4 duplex sheet-back transforms x long/short edge + odd-page padding, and Guided Manual Duplex splits.
2. **Chaos Mock Printer Integration Tests (`internal/mockprinter` + `internal/spool` + `internal/transport` + `internal/health`):**
   - **Chaos 1 (DHCP IP + Port Shift):** Mock moves ports/schemes mid-idle and mid-queue -> Identity Graph rebinds via `printer-uuid` / `serial` with zero lost pages.
   - **Chaos 2 (IP Collision):** Different mock `printer-uuid` answers on old IP -> pre-flight aborts; zero pages leaked.
   - **Chaos 3 (Wi-Fi Deep Sleep):** 4.5s delayed accept + `sleep` reason -> `Sleeping`, wakes & prints without false `Offline`.
   - **Chaos 4 (HP Smart Tank Quirks):** Rejects chunked transfer, drops `Expect: 100-continue`, closes keep-alive early, returns `0x0501` for `Create-Job`, cycles `media-empty-error` -> recovers cleanly.
   - **Chaos 5 (Mid-Stream TCP Drop Reconciliation):** Kills TCP mid-`Send-Document` with `job-state=completed` (zero duplicate) and `job-state=aborted` (`impressions=0`, clean retry).
   - **Chaos 6 (Truthful Offline & Recovery):** Mock shuts down -> `Relocating` -> `Offline` (`printer-state=5`, `offline-report`); restarts on new port -> `Ready` + drains WAL automatically.
   - **Chaos 7 (Double-Imposition Guard & Copy Unrolling):** `number-up=1` skips imposition; `number-up=4` imposes once and sends `number-up=1` downstream; `copies=3` on `CP1` unrolls 3x with `copies=1` & `NumCopies=1`.
   - **Chaos 8 (Cancel-During-Stream & WAL Truncation Crash Recovery):** Cancel mid-stream under `-race` triggers IPP `Cancel-Job` + crypto wipe with zero leaked files; truncated final line in `wal.ndjson` replays cleanly without blocking startup.
3. **CSO Security Regression Tests (`internal/security` + `internal/ipp` + `internal/webui` + `internal/osprint` + `internal/discovery`):**
   - DNS rebinding (`Host: evil.com`) rejected on `:16310` and `:16311`.
   - Browser headers (`Origin`, `Sec-Fetch-Site`, `Referer`) and non-`application/ipp` rejected (`403`) on `:16310`.
   - Unauthenticated `/api/*`, cross-site `POST` (`Sec-Fetch-Site: cross-site`), CORS preflight, expired/reused `/auth/redeem` nonce rejected on `:16311`.
   - SSRF attempts (`127.0.0.1`, **`::ffff:127.0.0.1`**, **`::ffff:169.254.169.254`**, `169.254.169.254`, `::1`, `fd00:ec2::254`, non-printing ports, rogue `302` redirect to loopback) rejected.
   - IPPS TOFU: pin stored on pairing; IP change with same SPKI succeeds; cert swap hard-pauses job; zero silent IPPS->IPP downgrade.
   - **Command-Injection Regression Suite (`internal/osprint`):** Malicious printer names/slugs (`$(calc)`, `` `id` ``, `"; Remove-Printer *`, `--delete-all`, `-v evil`, `..\foo`, CRLF, NUL bytes) strictly rejected by allowlist validators before any exec boundary.
   - Encrypted Spool & ACL Verification: assert plaintext bytes absent in `.enc` on disk, assert `.enc`/`.key` deleted immediately on completion/cancel, assert Windows DACL has zero `Users`/`Everyone`/`OW` ACEs.
4. **5 Mandatory Go Native Fuzz Targets (Run in Wave 4):**
   - `FuzzParseIPP` (`internal/ipp/ipp_fuzz_test.go`) — untrusted IPP binary frames (bounded size, attr count, collection depth).
   - `FuzzParseMDNS` (`internal/discovery/mdns_fuzz_test.go`) — malformed UDP 5353 DNS packets, compression-pointer loops, oversized TXT records.
   - `FuzzParseWSDiscovery` (`internal/discovery/wsd_fuzz_test.go`) — untrusted SOAP XML, XXE/Billion-Laughs, `XAddrs` SSRF extraction.
   - `FuzzParsePWGRaster` (`internal/raster/pwg_fuzz_test.go`) — malformed 1796B headers, integer overflow dimensions, PackBits bombs, `0x80` rejection.
   - `FuzzHostAndSSRFGuard` (`internal/security/security_fuzz_test.go`) — `Host` header parser, browser-header guard, mDNS `rp`/`UUID`/`adminurl` sanitizers, `Unmap()` IP/port SSRF validator, queue slug/name regex validator.
5. **6-Target `CGO_ENABLED=0` Cross-Compilation Verification Gate:**
   - Every build wave verifies `CGO_ENABLED=0 GOOS=<os> GOARCH=<arch> go build -trimpath ./cmd/openprinterd` passes with zero errors for ALL 6 targets: `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`.

---

## 7. Parallel Implementation Breakdown (Zero File Overlap for Build Swarm)

```text
Wave 1 (Foundations — 4 parallel workers, ZERO shared files):
  [W1-A] go.mod + internal/security        (HTTP guards, /auth/redeem, Unmap SSRF, AES-GCM, Win DACL/DPAPI + Unix 0700/0600, TOFU, sanitizers, FuzzHostAndSSRFGuard)
  [W1-B] internal/identity                 (6-tier Identity Graph, endpoint ranking, atomic JSON store schema_version=1)
  [W1-C] internal/raster                   (PWG/URF/PCLm/PCL5e codecs, PackBits, N-up, Color/BW/black_1, Duplex, Text/TestPage, FuzzParsePWGRaster)
  [W1-D] internal/osprint + scripts/       (osprint_{windows,darwin,linux}.go: strict argv/env queue & service mgmt, Session 0/1 split, diagnostics + install/uninstall scripts)

Wave 2 (Protocol, Discovery & Chaos Harness — 3 parallel workers):
  [W2-A] internal/ipp + internal/transport (goipp bounded codec + FuzzParseIPP, IPP server/client, RFC 3995, RAW 9100, LPR 515, PDL negotiator, HP quirks)
  [W2-B] internal/discovery + internal/health (Stdlib mDNS + FuzzParseMDNS + dnsapi, WSD 3702 + FuzzParseWSDiscovery, gosnmp + Win/macOS/Linux ARP, /24 probe, 6-state watchdog, supplies)
  [W2-C] internal/mockprinter              (Full in-process Chaos Mock Printer Harness)

Wave 3 (Core Engine, UI & CLI — 3 parallel workers):
  [W3-A] internal/spool                    (NDJSON WAL + tail-truncation recovery, encrypted spool store, per-printer serialized Job State Machine + cancel race guard)
  [W3-B] internal/webui                    (127.0.0.1:16311 REST/SSE API + embedded WCAG AA zero-build HTML/CSS/JS UI per §2.3F)
  [W3-C] cmd/openprinterd                  (CLI subcommands: run --open-ui/--mock-printer, already-running detect, install/uninstall --dry-run, discover, status, print, test-page, diagnose --bundle, service, tray, version + E2E tests)

Wave 4 (Verification, Fuzzing, Cross-Compile & /cso Audit Gate):
  1. `go test -race ./...` (unit, golden pixels, 8 chaos scenarios, security & command-injection regressions)
  2. All 5 fuzz targets (`go test -fuzz=Fuzz... -fuzztime=15s`)
  3. 6-target `CGO_ENABLED=0` cross-compile (`windows|darwin|linux` x `amd64|arm64`) + binary size & dependency license check
  4. Full independent `/cso` security audit gate before completion.
```

---

## 8. Resolved Architecture & Taste Decisions (Locked by `/autoplan`)

All 4 open taste calls from initial planning plus 2 newly surfaced engineering/security decisions are resolved and integrated directly into §§1-7 above:

1. **Direct `.pdf` Upload to Raster-Only Printers -> Option A (Lean ~9-12 MB Core Binary):** OS `Ctrl+P`/`Cmd+P` renders all PDFs natively via OS inbox IPP rasterizers (`PWGRRenderFilter.dll`, macOS/Linux CUPS). Web UI/CLI direct `.pdf` uploads pass straight through to PDF-capable printers; on raster-only printers (e.g., HP Smart Tank 660-670), UI/CLI surface a clear actionable path to the OS queue while keeping an optional `-tags pdfium` build hook.
2. **SNMP & mDNS Dependencies -> 3 Direct Modules, 0 External Transitive Dependencies:** Keep `github.com/gosnmp/gosnmp` (BSD-3-Clause, 0 prod deps, handles consumer printer BER vs stdlib strict DER); **cut `github.com/brutella/dnssd`** (avoids `miekg/dns` + `x/net` + Linux-only `netlink` + broken Windows `ControlMessage`) in favor of a ~220 LOC pure-Go stdlib RFC 6762/6763 browser + `FuzzParseMDNS` + Windows `dnsapi.dll`.
3. **Loopback Default Ingress PDL -> `image/pwg-raster` Default + `bi-level` + `compression-supported=["none"]`:** Instant 95%+ consumer inkjet/laser coverage across Windows/macOS/Linux with zero bundled PDF renderer, optional per-queue `application/pdf` pass-through, explicit `"bi-level"` 1-bit B&W support, double-imposition guard, and zero localhost gzip-bomb surface.
4. **Cross-Platform UX & Windows Session Isolation -> Strict `CGO_ENABLED=0` + Session 0 / Session 1 Split:** Headless Session 0 `openprinterd service` + separate Session 1 `openprinterd tray` (`Shell_NotifyIconW`) on Windows; `--open-ui` browser + `launchd`/`systemd --user` on macOS/Linux.

---

## Review Record

### Phase 1: CEO Review (Strategy, Scope, Premises & Failure Modes)

**Mode:** `HOLD SCOPE` + targeted hardening (zero bloat; close every user-facing failure mode before Wave 1).  
**Scope Audit:** 12 Go packages + 4 install/uninstall wrapper scripts, 3 direct dependencies (0 transitive), zero external runtimes.

- **Premise Challenge:** The plan attacks the true root cause (Windows WSD port staleness + DHCP rotation + vendor V4 Bidi expiry + consumer inkjet firmware PDF/HTTP quirks) directly by placing a permanent localhost IPP Everywhere proxy between inbox OS drivers and physical LAN printers, rather than patching WSD or building a deprecated V4 driver.
- **What Already Exists (Reuse Leveraged):** Inbox signed `Microsoft IPP Class Driver` + `PWGRRenderFilter.dll` (Windows), inbox CUPS `-m everywhere` (macOS/Linux), `OpenPrinting/goipp` (BSD-2-Clause), `golang.org/x/sys` (BSD-3-Clause), `gosnmp` (BSD-3-Clause), Go 1.27 stdlib `http.CrossOriginProtection`, `crypto/aes`, `encoding/xml`, `embed.FS`.
- **Dream State Delta (12-Month Trajectory):** Moves directly from fragile vendor drivers/WSD ports to a zero-trouble, WPP-compliant, multi-platform local print fabric whose immutable `/ipp/printers/<slug>` contract and `schema_version: 1` state files survive OS upgrades without re-pairing.
- **Temporal Interrogation (Hours 1-6+):**
  - *Hour 1 (Foundations):* Wave 1 workers need exact PWG 1796B offsets, `black_1` subtractive polarity, `Unmap()` SSRF rule, explicit-SID DACL rule, and `schema_version: 1` JSON schemas (all locked in §§2-4).
  - *Hour 2-3 (Core Logic):* Wave 2 needs exact HP quirk behavior (no chunked, no `100-continue`, `Connection: close`, IPP `2.0->1.1`, `Create-Job->Print-Job`) and bounded pure-Go mDNS compression-pointer guard (all locked).
  - *Hour 4-5 (Integration):* Wave 3 needs Windows Session 0/1 separation (`service` vs `tray`), already-running daemon handoff on `run --open-ui`, per-printer worker serialization, and WAL truncated-tail recovery (all locked).
  - *Hour 6+ (Verification):* Wave 4 runs `-race`, 5 fuzz targets, 6-target cross-compile, and `/cso` audit.
- **Findings Closed in Plan:** Added `"bi-level"` to `print-color-mode-supported`, WAL truncated-tail crash recovery, already-running daemon handoff for `run --open-ui`, explicit elevation guidance with exit code `3`, and locked Taste 1 (Option A lean binary).
- **Error & Rescue / Failure Modes Verification:** All 17 Error & Rescue rows (§5.1) and 10 Failure Modes (§5.2) map concrete triggers to honest user symptoms, deterministic rescue actions, and automated tests. Zero catch-all silent swallows.
- **Accepted Obligations (CEO):**
<!-- autoplan-accepted:ceo -->
- Lock lean ~9-12 MB default binary (Option A); native OS IPP rasterizers handle OS PDF printing; direct Web UI PDF drop on raster-only printer shows actionable OS-queue guidance + `-tags pdfium` hook.
- Include `"bi-level"` in loopback `print-color-mode-supported` and enforce double-imposition guard (`number-up > 1`).
- Implement crash-safe WAL tail truncation on startup replay in `internal/spool/wal.go` with regression test (Chaos 8).
- Detect already-running healthy daemon in `openprinterd run --open-ui` and open browser cleanly instead of failing on port bind.
- Fail fast with exit code `3` and actionable elevation + zero-admin portable guidance if `install` lacks OS privileges.
<!-- /autoplan-accepted:ceo -->

---

### Phase 2: Design Review (7 Dimensions — OPERATE / App UI Mode)

**UI Scope:** Yes (`internal/webui` embedded SPA: Printers, Add Printer Wizard, Direct Print, Jobs/Manual Duplex, Diagnostics).  
**Mode Classifier:** **OPERATE (App UI)** — scanability, truthful status hierarchy, and calm utility chrome beat decorative flair.  
**Initial Design Score:** 5/10 (summary-only view list, missing states/tokens/a11y) -> **Post-Amendment Score: 9/10** (lowest rated pass = 9/10).

| Pass | Dimension | Before | After | Key Concrete Spec Added to `docs/PLAN.md` §2.3F |
| :---: | :--- | :---: | :---: | :--- |
| 1 | **Information Architecture** | 5/10 | **9/10** | Persistent 220px left rail (4 workspaces) + top loopback status bar + single `+ Add Printer` CTA; ASCII layout locked around Status -> Queue -> Print hierarchy. |
| 2 | **Interaction State Coverage** | 3/10 | **9/10** | Full 6-feature x 5-state (`Loading/Empty/Error/Success/Partial`) matrix including warm onboarding empty state, Manual Duplex SVG flip wizard, Cert-Changed side-by-side SPKI modal, and SSE reconnect banner. |
| 3 | **User Journey & Emotional Arc** | 4/10 | **9/10** | 5-second visceral ("sees real status + why WSD broke"), 5-minute behavioral ("prints cleanly via Ctrl+P"), 5-year reflective ("silent DHCP auto-heal toast"). |
| 4 | **AI Slop Risk** | 5/10 | **9/10** | Explicit OPERATE utility layout; banned 3-col marketing card grids, purple gradients, emoji icons, pulsing dots, colored left-borders, and placeholder-as-label inputs. |
| 5 | **Design System & Tokens** | 3/10 | **9/10** | Concrete light + dark CSS custom properties (`#F7F8FA` / `#0F1419` ground, WCAG AA >=4.5:1 semantic status tokens, local font stack, tabular numerals, themed focus/selection surfaces). |
| 6 | **Responsive & Accessibility** | 4/10 | **9/10** | Intentional Desktop/Tablet/Narrow-snapped (`<768px` bottom tab bar, 44px touch targets) layouts, semantic landmarks, `aria-live` polite/assertive split, Esc modal focus return, color+icon+text encoding, `prefers-reduced-motion`. |
| 7 | **Unresolved Design Decisions** | Unscored | **Resolved** | Dark mode token overrides, `47+` char ellipsis + `title` tooltip, in-flight button `disabled` + `aria-busy` double-click guard all specified. |

- **Pass 4 Litmus Scorecard (7/7 YES):** (1) Product unmistakable on first screen? YES (loopback IPP status + printer list). (2) One strong visual anchor? YES (paired printer status list / empty-state onboarding scan panel). (3) Understandable scanning headlines only? YES. (4) Each section one job? YES. (5) Cards actually necessary? YES (list/panel rows only where each printer row IS the interactive control). (6) Motion improves clarity? YES (subtle state updates only, respects `prefers-reduced-motion`). (7) Premium with zero decorative shadows? YES (crisp `#E2E6EC` hairlines).
- **Accepted Obligations (Design):**
<!-- autoplan-accepted:design -->
- Implement §2.3F OPERATE layout, light+dark CSS tokens, tabular numerals, WCAG AA >=4.5:1 contrast, and anti-slop rules in `internal/webui/static/{index.html,app.css,app.js}`.
- Implement all 6 features x 5 interaction states (including Manual Duplex SVG flip prompt, odd-sheet removal callout, Cert-Changed SPKI modal, SSE reconnect banner, and double-click `aria-busy` guard).
- Support Desktop (>=1024px), Tablet (768-1023px), and Narrow (<768px bottom tab bar, 44px touch targets) with full keyboard nav and `aria-live` announcements.
<!-- /autoplan-accepted:design -->

---

### Phase 2.5: DX Review (8 Dimensions — CLI, Daemon & OSS Contributor Experience)

**Product Type:** CLI Tool + Local Daemon + Self-Hosted Localhost API + Open-Source Go Repo.  
**Target Personas:** (1) Home/SOHO technical user escaping broken Windows WSD drivers, (2) OSS Go contributor / sysadmin running CLI automation & diagnostics.  
**TTHW Benchmark:** **Champion Tier (<60 seconds)** — `openprinterd run --open-ui` (0-15s) -> pair & Test Page (15-35s) -> `openprinterd install` / OS queue `Ctrl+P` (35-60s).

| Pass | Dimension | Before | After | Concrete Fix Integrated into `docs/PLAN.md` |
| :---: | :--- | :---: | :---: | :--- |
| 1 | **Getting Started (Zero Friction)** | 6/10 | **9/10** | 3-step <60s TTHW flow, already-running daemon handoff on `run --open-ui`, `--dry-run` on `install`/`uninstall`/`print`. |
| 2 | **CLI & API Design** | 6/10 | **9/10** | Added `--json` across CLI commands, `test-page` & `version` commands, deterministic exit codes `0..5`, uniform JSON error envelope `{"error": {"code","message","cause","hint"}}`. |
| 3 | **Error Messages & Debugging** | 5/10 | **9/10** | Enforced Problem + Cause + Exact Fix on all 3 critical failure paths (elevation needed, PDF-on-raster-only printer, foreign port conflict); added `diagnose --bundle` redacted bug-report export & `OPD_LOG_LEVEL=debug`. |
| 4 | **Documentation & Learning** | 7/10 | **9/10** | Self-contained `--help` examples per subcommand and OS-specific install/uninstall wrappers (`scripts/install.{ps1,sh}`). |
| 5 | **Upgrade & Migration Path** | 5/10 | **9/10** | Explicit `schema_version: 1` in `config.json`, `printers.json`, `manifest.json`, and `wal.ndjson`; permanent `/ipp/printers/<slug>` URL stability contract. |
| 6 | **Dev Environment & Tooling** | 7/10 | **9/10** | Added `openprinterd run --mock-printer` so contributors can exercise full UI, manual duplex, and chaos flows with zero physical hardware; `CGO_ENABLED=0` 2-second Go compile loop. |
| 7 | **Community & Ecosystem** | 8/10 | **9/10** | Apache-2.0 licensed, 100% BSD zero-transitive-dep `go.mod`, clean-room open standards, explicit `LICENSE` + `NOTICE`. |
| 8 | **Measurement & Feedback** | 6/10 | **8/10** | Privacy-preserving local-only timing telemetry (`discover_ms`, `rebind_ms`, `first_page_ms`) surfaced in `diagnose` / UI Diagnostics without phoning home (residual 8/10 reflects intentional Non-Goal #4 zero cloud analytics). |

- **Accepted Obligations (DX):**
<!-- autoplan-accepted:dx -->
- Support `--json` on `discover`, `status`, `diagnose`, `print`; add `test-page`, `version`, `--dry-run`, `diagnose --bundle`, and `run --mock-printer`.
- Enforce deterministic exit codes (`0..5`) and structured Problem+Cause+Fix error envelopes across CLI and REST API.
- Include `schema_version: 1` on `config.json`, `printers.json`, `manifest.json`, and `wal.ndjson` for safe future migrations.
<!-- /autoplan-accepted:dx -->

---

### Phase 3: Eng Review (Runs LAST — Architecture, Ponytail, Dependencies, Security & Test Matrix)

**Mode:** `FULL_REVIEW` (reviews all prior CEO, Design, and DX amendments together).  
**Scope & Ponytail Audit:** 12 crisp Go packages with acyclic dependency DAG; cut `brutella/dnssd` (+ its `miekg/dns`, `x/net`, `vishvananda/netlink` transitive tree) to achieve **3 direct modules and 0 external transitive dependencies**, all BSD-2/3-Clause (Apache-2.0 compliant) and `CGO_ENABLED=0` across all 6 OS/arch targets.

- **Critical Engineering & Security Gaps Caught and Closed:**
  1. **[P1, Confidence 10/10] `internal/security/ssrf.go` (`S5`):** Added mandatory `addr = addr.Unmap()` before prefix checks so IPv4-mapped IPv6 literals (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) cannot bypass SSRF guards; blocked cloud metadata `fd00:ec2::254` and routed WAN IPs.
  2. **[P1, Confidence 10/10] `internal/discovery/mdns.go` (Dependency & Windows Bug):** Replaced `brutella/dnssd` (broken Windows `ControlMessage` + Linux-only `netlink` no-op spam + ~6-10 transitive deps) with a ~220 LOC pure-Go stdlib RFC 6762/6763 UDP 5353 browser with visited-offset compression-loop protection + 5th fuzz target `FuzzParseMDNS`.
  3. **[P1, Confidence 10/10] `internal/osprint/osprint_windows.go` (Windows Session 0 Isolation):** Split headless Session 0 `openprinterd service` (`NT AUTHORITY\LocalService`) from interactive Session 1 `openprinterd tray` (`Shell_NotifyIconW` over `:16311`) so Session 0 never invokes Win32 GUI APIs.
  4. **[P1, Confidence 10/10] `internal/ipp/server.go` (Loopback Gzip Bomb Surface):** Changed loopback `compression-supported` from `["none","gzip"]` to `["none"]` — faster on localhost and removes ingress decompression-bomb exposure entirely.
  5. **[P1, Confidence 9/10] `internal/spool/worker.go` (Concurrency & Cancel Ordering):** Locked 1 worker goroutine per physical `printer_id` + per-job `context.CancelFunc` + bounded IPP `Cancel-Job` + crypto erase verified under `-race` (Chaos 8).
  6. **[P2, Confidence 9/10] `internal/webui/server.go` (`/auth/redeem` Security):** Locked 60s TTL single-use CSPRNG nonce, `subtle.ConstantTimeCompare`, `303` redirect to `/`, and `Referrer-Policy: no-referrer`.

- **Codepath-to-Test Coverage Diagram (Planned Wave 1-4 Target = 100% Critical Path Coverage):**

```text
CODE PATHS (12 Packages)                              USER FLOWS & CHAOS / SECURITY GATES
[+] internal/security                                 [+] Localhost & LAN Security [->E2E + FUZZ]
  ├── HostGuard + IPPBrowserHeaderBlocker [★★★]         ├── DNS rebinding & Origin/Sec-Fetch reject [★★★]
  ├── CrossOriginProtection + /auth/redeem[★★★]         ├── Auth 60s single-use redeem & zero CORS  [★★★]
  ├── SafeDialContext (Unmap + ports)     [★★★+FUZZ]    ├── SSRF IPv4/::ffff/metadata/302 block     [★★★]
  ├── AES-256-GCM + DPAPI/0600 + DACL     [★★★]         ├── Zero plaintext on disk + DACL no-OW     [★★★]
  └── TOFU SPKI + sanitizers + regex      [★★★+FUZZ]    └── IPPS cert swap hard-pause (no downgrade)[★★★]
[+] internal/raster                                   [+] Print Features [->GOLDEN PIXELS + FUZZ]
  ├── PWG 5102.4 1796B + PackBits         [★★★+FUZZ]    ├── Color / BT.709 Gray(K) / 1-bit polarity [★★★]
  ├── Apple URF 12B+32B + PCLm + PCL5e    [★★★]         ├── N-up 1/2/4/6/9/16 + double-impose guard [★★★]
  └── Impose + Color + Duplex sheet-back  [★★★]         └── HW Duplex (4 modes + odd pad) & Manual  [★★★]
[+] internal/discovery + internal/identity            [+] Resilience & Truthful Status [->CHAOS]
  ├── Stdlib mDNS + dnsapi + WSD + SNMP   [★★★+FUZZ]    ├── Chaos 1/2: DHCP IP+port move & collision[★★★]
  ├── ARP (Win/macOS/Linux) + /24 probe   [★★★]         ├── Chaos 3/4: Wi-Fi sleep + HP HTTP quirks [★★★]
  └── 6-tier Identity Graph + atomic JSON [★★★]         └── Chaos 5/6/8: Mid-drop reconcile, Offline,
[+] internal/ipp + transport + health + spool                           WAL tail recovery & Cancel  [★★★]
  ├── goipp bounded codec + HP quirks     [★★★+FUZZ]  [+] Multi-Platform & Easy Install [->6-TARGET]
  ├── 6-state Watchdog + marker/supply    [★★★]         ├── Windows/macOS/Linux argv-only cmd guard [★★★]
  └── Per-printer Worker + NDJSON WAL     [★★★]         ├── Install/uninstall manifest non-destructive[★★★]
[+] internal/osprint + webui + cmd                      └── 6-target CGO_ENABLED=0 build + --mock   [★★★]

COVERAGE TARGET: 100% of critical paths (★★★ unit + golden + 8 chaos + security regressions + 5 fuzz targets)
Legend: ★★★ behavior + edge + error  |  [+FUZZ] = Go native fuzz target  |  [->CHAOS/E2E] = MockPrinter harness
```

- **Performance & Resource Bounds Verified:** Streaming page-by-page rasterizer capped at 32 MB scanline buffer (~25-40 MB steady RSS), 0 active network polls when idle/UI closed, ~1 KiB compact IPP status polls, <5 ms ARP IP-change rebind, ~9-12 MB static binary.
- **Accepted Obligations (Eng):**
<!-- autoplan-accepted:eng -->
- Enforce `go.mod` to exactly 3 direct BSD modules (`OpenPrinting/goipp`, `golang.org/x/sys`, `gosnmp/gosnmp`, 0 external transitive deps); implement pure-Go stdlib RFC 6762/6763 mDNS browser + `FuzzParseMDNS` (5 total fuzz targets).
- Enforce `addr.Unmap()` in post-DNS `SafeDialContext`, `compression-supported=["none"]` on loopback IPP, 60s single-use `/auth/redeem` with `Referrer-Policy: no-referrer`, Session 0/1 Windows service/tray split, and 1 worker goroutine per physical `printer_id` with `-race` cancel test.
- Pass all Wave 4 gates: `go test -race ./...`, 5 Go fuzz targets, 6-target `CGO_ENABLED=0` cross-compilation, and independent `/cso` audit.
<!-- /autoplan-accepted:eng -->

---

<!-- AUTONOMOUS DECISION LOG -->
## Decision Audit Trail

| # | Phase | Decision | Classification | Principle | Rationale | Rejected |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | CEO | Direct `.pdf` uploads to raster-only printers use Option A (lean ~9-12 MB core + OS inbox IPP rasterizers + optional `-tags pdfium`) | Taste | P3 (Pragmatic) + Ponytail | Native OS `Ctrl+P`/`Cmd+P` renders 100% of PDFs cleanly on Win/macOS/Linux without shipping a 20 MB WASM engine in default binary. | Option B (~30-35 MB default binary bundling `go-pdfium`) |
| 2 | CEO | Add `"bi-level"` to loopback `print-color-mode-supported` | Mechanical | P1 (Completeness) | Exposes native 1-bit B&W cleanly alongside Color and Grayscale while respecting printer `black_1` capability fallback. | Omitting `"bi-level"` from IPP attributes |
| 3 | CEO | Add crash-safe WAL tail truncation on startup replay | Mechanical | P1 (Completeness) | Power loss mid-append must never wedge daemon startup; truncating partial trailing line preserves all committed jobs. | Failing startup on malformed trailing WAL line |
| 4 | CEO | `openprinterd run --open-ui` detects already-running healthy daemon and opens UI | Mechanical | P2 (Boil lakes) | Re-clicking binary or re-running command should feel effortless rather than crashing with `bind: address already in use`. | Hard exit on port `16311` conflict when daemon is already healthy |
| 5 | Design | Specify OPERATE App UI shell, WCAG AA light+dark CSS tokens, 6x5 interaction state table, Manual Duplex SVG stepper & anti-slop rules | Mechanical | P5 (Explicit) + P1 (Completeness) | Eliminates vague "clean UI" handwaving so Wave 3-B builds an accessible, non-generic utility interface on first pass. | Leaving Web UI layout/states unspecified for Wave 3-B to guess |
| 6 | DX | Add `--json`, `test-page`, `version`, `--dry-run`, `diagnose --bundle`, `run --mock-printer`, exit codes `0..5`, and `schema_version: 1` | Mechanical | P2 (Boil lakes) + P5 (Explicit) | Enables <60s TTHW, zero-hardware contributor testing, scriptable CLI automation, and fearless future upgrades. | Minimal untyped CLI output and unversioned JSON files |
| 7 | Eng | Keep `gosnmp` (BSD, 0 transitive deps) AND replace `brutella/dnssd` with ~220 LOC pure-Go stdlib RFC 6762/6763 mDNS browser + `FuzzParseMDNS` | Taste | P3 (Pragmatic) + P5 (Explicit) + Ponytail | `gosnmp` solves strict-DER vs printer-BER safely with 0 transitive deps; dropping `brutella/dnssd` eliminates 6-10 transitive deps (`miekg/dns`, `x/net`, Linux-only `netlink`), fixes Windows `ControlMessage`/netlink log bugs, and enables direct mDNS fuzzing. | Keeping `brutella/dnssd` OR hand-rolling BER in stdlib `encoding/asn1` |
| 8 | Eng | Default loopback ingress PDL to `image/pwg-raster` + set loopback `compression-supported=["none"]` | Taste | P3 (Pragmatic) + CSO | Gives 95%+ consumer inkjet coverage via inbox OS rasterizers and eliminates localhost gzip decompression bombs with zero latency loss. | Defaulting to `application/pdf` or enabling localhost gzip |
| 9 | Eng | Preserve strict `CGO_ENABLED=0` across all 6 targets & split Windows Session 0 `service` from Session 1 `tray` | Taste | P5 (Explicit) + P1 (Completeness) | Guarantees reliable cross-compilation and prevents Session 0 Win32 GUI crashes on Windows Services. | CGo Cocoa/GTK tray OR running tray icon inside Session 0 service |
| 10 | Eng | Mandate `addr.Unmap()` in post-DNS SSRF dialer, 60s single-use `/auth/redeem` (`no-referrer`), and 1 serialized worker goroutine per physical `printer_id` | Mechanical | P1 (Completeness) + CSO | Closes IPv4-mapped IPv6 SSRF bypass (`::ffff:127.0.0.1`), token history leaks, and concurrent job interleaving / cancel races. | Raw prefix checks without `Unmap()` or shared unsynchronized printer dispatch |

---

## GSTACK REVIEW REPORT

| Review | Trigger | Why | Runs | Status | Findings |
| :--- | :--- | :--- | :---: | :--- | :--- |
| **CEO Review** | `/autoplan` Phase 1 | Premise, scope, failure modes, and Dream State verification | 1 | **CLEAR** (PLAN via /autoplan) | 5 findings (bi-level attr, WAL tail recovery, already-running UI handoff, elevation UX, Taste 1 Option A) — all closed in plan |
| **Design Review** | `/autoplan` Phase 2 | UI scope detected (`internal/webui` embedded SPA) | 1 | **CLEAR** (FULL via /autoplan) | 7/7 passes raised 5/10 -> 9/10; OPERATE layout, WCAG AA light+dark tokens, 6x5 state matrix, a11y & 7/7 Litmus YES |
| **DX Review** | `/autoplan` Phase 2.5 | CLI + local daemon + OSS contributor scope detected | 1 | **CLEAR** (FULL via /autoplan) | 8/8 passes raised to 8-9/10; <60s TTHW, `--json`/`--dry-run`/`--mock-printer`, exit codes `0..5`, `schema_version: 1` |
| **Eng Review** | `/autoplan` Phase 3 (LAST) | Architecture, Ponytail dep/license audit, security & test matrix | 1 | **CLEAR** (PLAN via /autoplan) | 6 critical gaps closed (`Unmap()` SSRF, cut `brutella/dnssd` -> 3 deps / 0 transitive, Session 0/1 split, loopback `none` compression, per-printer worker serialization, `FuzzParseMDNS`) |
| **Outside Voice** | `/autoplan` dual-voice check | Independent cross-model challenge | 0 | **UNAVAILABLE** (swarm in-host review) | Native multi-perspective CEO/Design/DX/Eng review completed in full; independent `/cso` audit scheduled as Wave 4 gate |

**VERDICT:** CLEARED — All 4 `/autoplan` phases (CEO -> Design -> DX -> Eng) passed with all findings amended directly into `docs/PLAN.md`. Ready for Wave 1-4 parallel build execution.

NO UNRESOLVED DECISIONS
