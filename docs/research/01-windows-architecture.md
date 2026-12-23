# 01 — Windows Printing Architecture Research

> **Historical snapshot:** Phase 1 pre-implementation research report. Early draft port numbers (e.g., `16311`/`16312`) and Web-UI-first drafts were later finalized in [`README.md`](../../README.md) and [`docs/SECURITY.md`](../SECURITY.md) as `:16310` loopback IPP, default Native UI over OS-ACL local IPC, and opt-in `:16311` Web UI.

**Project:** OpenPrinterDriver  
**Scope:** Windows 10/11 (2025–2026) print stack evolution, root causes of WSD/V4 "false Ready" failures, comparative evaluation of zero-trouble Windows integration paths, exact `Microsoft IPP Class Driver` contract, and clean install/uninstall/status architecture.  
**Verification Basis:** Microsoft Learn documentation, IETF/PWG IPP standards (RFC 8011, RFC 3995, PWG 5100.14, PWG 5102.4), and live **read-only** probes on **Windows 11 Pro Build 26300 (x64)** (`DriverStore` INF/XML/PPD/GPD packages, `Printing.admx`/`Printing.adml`, `PrintManagement` PowerShell/CIM metadata, and active Print Spooler configuration).

---

## Executive Summary & Recommended Path

1. **The Windows print landscape has decisively shifted away from third-party drivers.** As of **January 15, 2026**, Microsoft ended new V3/V4 third-party driver publishing to Windows Update; as of **July 1, 2026**, **Windows Ready Print** ranks the inbox `Microsoft IPP Class Driver` above vendor drivers by default (confirmed enabled by default in `Printing.adml` on Windows 11 Build 26300); and on **July 1, 2027**, Windows Update restricts third-party drivers to security fixes only. **Windows Protected Print Mode (WPP)** (Windows 11 24H2+) goes further, purging all V3/V4 third-party drivers and blocking `Standard TCP/IP` (Raw 9100/LPR) ports outright.
2. **Why consumer WSD + HP V4 printing silently fails ("Ready" while nothing prints):** Live inspection of an active `HP Smart Tank 660-670 series PCL-3 (V4)` queue on a `WSD-<uuid>` port confirmed the exact failure chain: `WSD Port` (`APMon.dll`) relies on multicast WS-Discovery (`fdPHost`/`FDResPub`, manual-start services) to map a UUID to an ephemeral DHCP IP; when DHCP leases change, routers drop multicast, or printers deep-sleep, the WSD SOAP/Bidi channel (`hpgid35v4-bidiWSD.xml`) stops updating while Windows caches `Ready`, and the 14+ MB, 29-file HP V4 filter/connector pipeline stalls or silently drops jobs.
3. **Recommended Architecture — Hybrid `Path A + Path E`:**
   - **Path A (Core Windows Integration):** A local, user-mode **IPP Everywhere / Mopria loopback server** (`http://127.0.0.1:<port>/ipp/printers/<stable-id>`, with optional `https://` for `RequireIpps` enterprise policies) bound via native `Add-Printer -IppURL` to Windows' **pre-installed, Microsoft-signed inbox `Microsoft IPP Class Driver`**.
   - **Path E (Companion Tray/Web UI + Non-Destructive WSD Diagnostic):** A local system tray + localhost Web UI providing truthful device health, auto-healing IP/port discovery, direct drag-and-drop printing (zero-admin portable mode), manual duplex/advanced controls, and a read-only WSD diagnostic tool that installs reliable OpenPrinterDriver queues **side-by-side** without modifying or deleting existing user printers.
4. **Why `Path A + Path E` wins decisively:**
   - **Zero unsigned drivers, zero `.inf`/`.sys` files, zero WHQL/EV signing costs ($0 vs. $300–$500+/yr), zero Secure Boot changes.**
   - **100% compatible with BOTH Windows 10 (1809+/22H2) and Windows 11 (including Windows Ready Print and Windows Protected Print Mode).**
   - **Native PDF delivery from Windows (`PDFRenderFilter.dll`):** Live inspection of `MSIPP-manifest.ini` confirms `Microsoft IPP Class Driver` natively renders Windows print jobs to **`application/pdf`** (plus `image/pwg-raster`, `application/PCLm`, and `image/tiff`), giving OpenPrinterDriver a crisp vector PDF stream plus structured IPP job attributes (`print-color-mode`, `sides`, `number-up`, `copies`, `media-col`, `print-quality`) that can be forwarded or re-rendered to *any* physical LAN printer (IPP, PDF, PWG Raster, URF, PCLm, PostScript, PCL, or Raw 9100).
   - **Empirically verified WPP HTTP/TLS myth-bust:** Live inspection of `C:\Windows\PolicyDefinitions\en-US\Printing.adml` on Build 26300 proves that by default `RequireIpps` is **off** (plain `http://` IPP is allowed) and `IppTlsCertificatePolicy` **ignores self-signed certificate errors** — meaning `http://127.0.0.1:<port>/...` works out of the box on consumer Windows 11 even under WPP, and optional `https://127.0.0.1:<port>/...` seamlessly covers strict enterprise `RequireIpps=1` machines.

---

## 1. Windows 10/11 Print Driver Landscape (2025–2026)

### 1.1 Official Microsoft V3/V4 End-of-Servicing Roadmap

Announced in September 2023 and finalized in mid-2025 (*Microsoft Learn: End of servicing plan for third-party printer drivers on Windows*), Microsoft's phase-out of legacy third-party V3 and V4 drivers on Windows Update follows three binding milestones:

| Milestone | Date | Policy / Architectural Effect |
| :--- | :--- | :--- |
| **End of New WU Publishing** | **January 15, 2026** | Microsoft stopped publishing new third-party V3 and V4 printer drivers to Windows Update for Windows 11 and Windows Server 2025+. Exceptions require manual justification and review. |
| **Windows Ready Print Ranking** | **July 1, 2026** | Windows changed default driver ranking so newly discovered IPP and IPP-over-USB printers **always prefer the inbox `Microsoft IPP Class Driver`** over vendor V3/V4 drivers. Existing queues are unaffected until reinstalled. |
| **Security-Only Servicing** | **July 1, 2027** | Third-party V3/V4 driver updates on Windows Update are restricted exclusively to security fixes; feature/bug updates must be distributed out-of-band by OEMs. |

> **Note:** Windows 10 reached end of free support in October 2025, though extended/LTSC installations remain on Windows 10 21H2/22H2 (which already include `Microsoft IPP Class Driver` and `Add-Printer -IppURL`, introduced starting in Windows 10 1809).

### 1.2 Windows Ready Print vs. Windows Protected Print Mode (WPP)

Understanding the exact distinction between **Windows Ready Print** and **Windows Protected Print Mode (WPP)** is essential for avoiding design errors. Verified directly from `C:\Windows\PolicyDefinitions\Printing.admx` and `en-US\Printing.adml` on Windows 11 Pro Build 26300:

| Capability / Behavior | Standard Windows 11 + **Windows Ready Print** (Default in 2026) | **Windows Protected Print Mode (WPP)** (Opt-in 24H2+, future default trajectory) |
| :--- | :--- | :--- |
| **Policy Key** | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\DriverRanking` (`UseWindowsReadyPrintDriverRankingGroupPolicy`) — **enabled by default** | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP` (`WindowsProtectedPrintGroupPolicyState`) — disabled by default |
| **Third-party V3/V4 Drivers** | Permitted as fallback or manual install, but demoted below `Microsoft IPP Class Driver` | **Completely blocked & purged** upon enabling WPP (existing third-party queues and `.inf` packages are deleted) |
| **Standard TCP/IP Port (Raw 9100 / LPR 515)** | Permitted (`tcpmon.dll`) | **Blocked / removed** |
| **Custom Port / Language Monitors** | Permitted (runs in `spoolsv.exe` as `SYSTEM`) | **Blocked** (eliminates PrintNightmare-class attack surface) |
| **Allowed Drivers** | All signed inbox + third-party V3/V4 | **Subset of inbox drivers only:** `Microsoft IPP Class Driver`, `Microsoft Print To PDF`, `Microsoft Virtual Print Class Driver` (MSIX Virtual PSAs), `Universal Print Class Driver` |
| **Spooler Execution Privilege** | Legacy filters can run elevated / PrintIsolationHost | Modern XPS/PDL rendering isolated at **reduced user privilege** |
| **Plain HTTP (`http://` / `ipp://`) IPP** | **Allowed by default** | **Allowed by default** *unless* enterprise policy `RequireIpps=1` is separately enabled |
| **Self-Signed TLS Certs (`https://` / `ipps://`)** | **Allowed by default** | **Allowed by default** *unless* enterprise policy `ConfigureIppTlsCertificatePolicy` is separately enabled |

#### Ground-Truth Verification of IPP Transport Policies (Windows 11 Build 26300)

Many third-party blog summaries erroneously claim that WPP unconditionally blocks `http://` IPP or rejects self-signed TLS certificates. Live inspection of Microsoft's own `Printing.admx` / `Printing.adml` (shipped in Windows 11 Build 26300) establishes the exact independent controls under `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP`:

1. **`RequireIppsPolicy` (`RequireIpps`, DWORD, supported Windows 11 24H2+):**
   > *"If you disable this setting or do not configure it, the default is to allow installation of IPP printers which do not support IPPS."*
2. **`ConfigureIppTlsCertificatePolicy` (`SecurityFlagsBlockUnknownCA`, etc., supported Windows 11 24H2+):**
   > *"Determines the TLS/SSL security policy (`WINHTTP_OPTION_SECURITY_FLAGS`) for printers using the Microsoft IPP Class Driver. By default, security policy is set to ignore all certificate errors, allowing use of self-signed certificates for printers."*

**Architectural Implication:**
- On standard consumer and default WPP machines, a local loopback server listening on **`http://127.0.0.1:<port>/ipp/print`** works cleanly with zero certificate friction.
- On hardened enterprise machines where `RequireIpps = 1` is set in registry, OpenPrinterDriver can detect the policy value at install time (read-only registry check) and switch its loopback registration to **`https://127.0.0.1:<port>/ipp/print`** using a locally generated TLS certificate (which Windows accepts automatically unless `SecurityFlagsBlockUnknownCA = 1`, in which case the installer can explicitly prompt to trust a loopback-only cert).

### 1.3 Live Inventory of Windows 11 Build 26300 Inbox Print Stack

Read-only inspection of `Get-PrinterDriver`, `HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors`, and `C:\Windows\System32\DriverStore\FileRepository\prnms*` on this Windows 11 Pro Build 26300 host confirms the exact inbox components available out of the box:

- **Pre-installed Inbox Class Drivers (`Get-PrinterDriver`):**
  - `Microsoft IPP Class Driver` (`prnms012.inf`, ClassVer 4.1, HWID `{B71661F4-A4DC-43DF-BC16-39D337D15A95}`)
  - `Microsoft PWG Raster Class Driver` (`prnms007.inf`, V4)
  - `Microsoft Print To PDF` (`prnms009.inf`, V4)
  - `Microsoft Virtual Print Class Driver` (`prnms015.inf`, V4 — used by `OneNote (Desktop) - Protected`)
  - `Universal Print Class Driver` (`prnms014.inf`, V4)
- **Staged in DriverStore (NOT pre-registered in `Get-PrinterDriver`):**
  - `Microsoft PS Class Driver` & `Microsoft PCL6 Class Driver` & `Microsoft XPS Class Driver` (`prnms005.inf`)
  - `Microsoft Software Printer Driver` (`prnms011.inf`, `AppMon.dll`)
- **Inbox Port Monitors & Core IPP System DLLs:**
  - `WSD Port` → `APMon.dll` (*Microsoft Adaptive Port Monitor*, handles both WSD and IPP adaptive ports created via `MSFT_Printer::AddByAdaptivePort`)
  - `Standard TCP/IP Port` → `tcpmon.dll`
  - `Virtual Port Monitor` → `VirtualMon.dll` (*Microsoft Virtual Printer Monitor*, used by Virtual PSAs)
  - `Appmon` → `AppMon.dll`
  - `Internet Print Provider` → `inetpp.dll` (legacy HTTP print provider)
  - `DAFIPP.dll` (*IPP DAF Provider*), `IppCommon.dll`, `VirtualIppEndpointProxyStub.dll`

---

## 2. Root Causes: Why Windows WSD Ports & HP/Vendor V4 Drivers Falsely Show "Ready" While Failing to Print

Live read-only inspection of the active consumer printer on this test host (`HP Smart Tank 660-670 series`, using `HP Smart Tank 660-670 series PCL-3 (V4)` bound to port `WSD-<uuid>`) reveals the exact five-layer failure mechanism behind the infamous "Windows says Ready, nothing ever prints" bug:

### 2.1 WSD UUID Indirection and Multicast Fragility (`APMon.dll` + WS-Discovery)

Inspecting `HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\WSD Port\Ports\WSD-<uuid>` shows that a WSD port stores **no IP address** — only a `Printer UUID`, `Install Protocol` (`2`), `Print Service Type` (`0`), and a `WSD PortId` (`WSD-<uuid>.0067`). Every time Windows needs to reach the printer, the Adaptive Port Monitor (`APMon.dll`) depends on the Windows Function Discovery / Device Association Framework (`fdPHost` and `FDResPub`, both configured as **Manual** startup services on Windows 11) resolving that UUID via **WS-Discovery UDP multicast (port 3702)**.

This chain breaks routinely on consumer Wi-Fi networks when:
1. **DHCP IP rotation:** The router renews or reassigns the printer's IPv4 lease (e.g., after power outage or printer reboot), while Windows holds a stale cached endpoint binding.
2. **Router multicast suppression:** Consumer mesh Wi-Fi routers (IGMP snooping, multicast-to-unicast translation, AP/client isolation, or 2.4 GHz vs. 5 GHz band steering) silently drop UDP 3702 WS-Discovery probes/hellos.
3. **Windows Network Profile drift:** Windows flips a home Wi-Fi network from **Private** to **Public**, silently blocking Function Discovery / WS-Discovery traffic in Windows Defender Firewall.
4. **Printer Wi-Fi deep sleep:** Battery/power-saving modes put the printer's SOAP/WSD HTTP listener to sleep; WS-Discovery fails to receive a timely ProbeMatch.

### 2.2 Asymmetric Status Caching ("False Ready" vs. "Stuck Offline")

Direct inspection of `hpgid35v4-bidiWSD.xml` in the HP V4 driver package reveals how WSD status tracking deceives users:
- The driver queries WSD Print XML (`wprt:PrinterStatus/wprt:PrinterPrimaryStateReason`) over SOAP/HTTP and maps discrete hardware states (`None` = Code 0, `MediaJam` = 2, `MediaEmpty` = 3, `DoorOpen` = 7, `AttentionRequired` = 8, `Paused`, etc.).
- **Crucially, there is no continuous end-to-end health heartbeat.** When a WSD WS-Eventing subscription silently expires (after Wi-Fi sleep or an IP change), the Print Spooler retains the **last known status (`None` → UI displays "Ready")** rather than proactively transitioning to an error state.
- When the user clicks **Print**, the job enters `spoolsv.exe` (`Datatype: RAW`, `PrintProcessor: winprint`), passes through the HP filter pipeline, and hits `APMon.dll`'s WSD SOAP `CreatePrintJob` call against a dead endpoint. The connection hangs until long HTTP/SOAP timeouts expire, leaving jobs wedged in `Spooling`/`Printing` or silently purged while the Windows Settings UI continues displaying "Ready" — or flipping permanently to `Offline` and refusing to recover even after the printer returns online.

### 2.3 Vendor V4 Driver Pipeline Bloat & State Desync

Inspecting `hpygid35_v4.inf` and `hpygid35_st660-manifest.ini` on this host illustrates why vendor V4 drivers compound WSD fragility:
- A single consumer inkjet driver ships **29 files totaling >14 MB**, including a **9.0 MB** proprietary XPS raster filter (`hpbxpsv435.dll`), a **142 KB** JavaScript constraint engine (`hpgid35v4-constraints.js`), a **1.9 MB** Printer Extension binary (`hpgid35v4PE.exe`), a **1.0 MB** background connector (`HPPdsmqConnector35.exe`), and **four separate Bidi stacks** (`bidiWSD`, `bidiSPM`, `bidiUSB-CCA.xml`, `bidiUSB-CCA.js`).
- If the vendor's Bidi query, JavaScript constraint validation, or WSD SOAP handshake stalls, the spooler cannot distinguish between a wedged vendor DLL, a stale WSD UUID mapping, and a real hardware fault.

### 2.4 Why the Classic Workaround ("Switch to Standard TCP/IP Port") Is Insufficient for Consumers

IT forums universally advise replacing `WSD-<uuid>` with a `Standard TCP/IP Port` (`tcpmon.dll`). That workaround still fails ordinary consumers for three reasons:
1. **Brittle to DHCP IP changes:** Without manually logging into the home router to configure a MAC-based DHCP reservation, the next IP lease change breaks the static TCP/IP port completely.
2. **SNMP Status False-Offline Bug:** `tcpmon.dll` enables *"SNMP Status Enabled"* (`public` community) by default; printers with SNMP disabled or slow to respond during sleep get marked permanently **Offline** even when Raw 9100 is reachable.
3. **Blocked under WPP:** Standard TCP/IP ports are purged and prohibited once Windows Protected Print Mode is enabled.

---

## 3. Comparative Analysis of Windows Integration Paths (Paths A–E)

### 3.1 Master Decision Matrix

| Evaluation Criterion | **Path A:** Local IPP Loopback + Inbox `Microsoft IPP Class Driver` | **Path B:** Local Raw 9100/LPR + Inbox PS/PCL6/PDF Driver | **Path C:** MSIX Virtual Print Support App (`Microsoft Virtual Print Class Driver`) | **Path D:** Custom V4 Driver / Custom Port Monitor | **Path E:** Companion Tray/Web App + Direct Print + WSD Diagnostic |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Zero unsigned drivers / Secure Boot safe** | **Yes** (inbox signed) | **Yes** (inbox signed) | **Yes** (inbox signed) | **No** (needs WHQL/EV) | **Yes** (pure user-mode) |
| **Windows Protected Print (WPP) compatible** | **Yes** (native IPP stack) | **No** (blocked/purged) | **Yes** (WPP-native) | **No** (blocked/purged) | **Yes** (independent of spooler) |
| **Windows 10 (21H2/22H2) + Windows 11 support** | **Yes** (Win10 1809+ & Win11) | Yes (non-WPP only) | **No** (Win11 **24H2+** only) | Deprecated (2026–2027) | **Yes** (Win10 & Win11) |
| **Native `Ctrl+P` in ALL Windows apps** | **Yes** | Yes | Yes | Yes | No (app-initiated only; pairs with Path A) |
| **Color / Grayscale / B&W in native dialog** | **Yes** (dynamic IPP) | **No** (PS/PCL6/PDF lack it!) | Static PDC XML | Yes | Yes (in companion UI) |
| **Simplex / Duplex in native dialog** | **Yes** (dynamic IPP) | **No** (PS/PCL6/PDF lack it!) | Static PDC XML | Yes | Yes (incl. manual duplex!) |
| **N-up (Pages per sheet) in native dialog** | **Yes** (`number-up` + app/OS) | PS/PCL6 only (no duplex/color) | Static PDC XML | Yes | Yes (full imposition) |
| **Truthful live Online/Offline & error status** | **Yes** (IPP `printer-state`) | **No** (one-way TCP / SNMP hack) | Limited (virtual file sink) | Complex Bidi | **Yes** (real-time dashboard + toasts) |
| **Resilient to physical printer IP/port changes** | **Yes** (loopback URI fixed!) | Yes (loopback IP fixed) | Yes | Fragile | **Yes** (mDNS/MAC/SNMP re-resolve) |
| **Code signing / Store cost** | **$0** dev / optional ~$10/mo Artifact Signing for installer | $0 dev | Store account + review OR CA cert + sideloading | **$300–$500+/yr EV cert + HSM + HLK** | **$0** dev / optional ~$10/mo Artifact Signing |
| **End-user install/uninstall cleanliness** | **Excellent** (one-click, reversible) | Good (breaks on WPP) | Moderate (MSIX sideload friction) | Poor (DriverStore/INF) | **Excellent** (portable or MSI) |
| **Verdict** | **PRIMARY ENGINE** | **Rejected** | **Defer (optional future Store v2)** | **Strictly Rejected** | **ESSENTIAL COMPANION** |

---

### 3.2 Path A Deep Dive: Local IPP Everywhere / Mopria Loopback Server + Inbox `Microsoft IPP Class Driver`

#### How Binding Works in Windows 10 & 11
Running:
```powershell
Add-Printer -Name "OpenPrinterDriver - HP Smart Tank" -IppURL "http://127.0.0.1:16310/ipp/printers/hp-smart-tank"
```
invokes `MSFT_Printer::AddByAdaptivePort` (verified on Build 26300 via `Get-CimClass MSFT_Printer`), which routes through `APMon.dll` + `DAFIPP.dll` + `IppCommon.dll`. Windows immediately queries `Get-Printer-Attributes` against the loopback endpoint, verifies IPP conformance, creates an adaptive IPP port bound to that fixed loopback URL, and assigns the **pre-installed inbox `Microsoft IPP Class Driver`** (`prnms012.inf`) automatically — no `-DriverName` and no `-PortName` required.

Because the Windows queue points to **`127.0.0.1:16310`**, the Windows Print Spooler **never sees the physical printer's changing LAN IP address, unstable WSD UUID, or flaky Wi-Fi multicast**. All discovery, MAC/UUID-to-IP re-binding, wake-up retries, and PDL translation happen inside OpenPrinterDriver's resilient local daemon.

#### Verified Document Formats Emitted by `Microsoft IPP Class Driver`
Direct inspection of `C:\Windows\System32\DriverStore\FileRepository\prnms012.inf_amd64_a77ed62afaebe358\MSIPP-manifest.ini` and `MSIPP-pipelineconfig.xml` proves the exact inbox render pipeline on Windows 11 Build 26300:

```ini
[DriverConfig]
DataFile=MSIPP.xml
DataFileType=application/vnd.ms-PrintDeviceCapabilities+xml
RequiredFiles=PDFRenderFilter.dll,PWGRRenderFilter.dll,PCLmRenderFilter.dll,TiffRenderFilter.dll
PrinterDriverID={B71661F4-A4DC-43DF-BC16-39D337D15A95}
RetrievePrintDeviceCapabilitiesFromDevice=true
RetrievePrintPageDescriptionLanguageFromDevice=true
DriverCategory=PrintFax.Printer

[DriverRender]
OutputFormat=application/pdf
XpsFormat=OpenXPS
```

When `RetrievePrintPageDescriptionLanguageFromDevice=true` runs, `Microsoft IPP Class Driver` reads our loopback server's `document-format-supported` list and selects its inbox filter in priority order:

| Priority | MIME Type in `document-format-supported` | Windows Inbox Filter DLL | Characteristics & Recommendation |
| :---: | :--- | :--- | :--- |
| **1 (Best)** | `application/pdf` | `PDFRenderFilter.dll` (365 KB) | **Recommended Primary Format.** Native OpenXPS-to-PDF conversion preserving vector text, embedded fonts, crisp line art, and small payloads. Gives OpenPrinterDriver maximum fidelity to pass through to PDF-capable printers OR impose N-up / convert grayscale/B&W / rasterize to PWG Raster, URF, PCLm, PCL, or PS for non-PDF printers. |
| **2 (Fallback)** | `image/pwg-raster` | `PWGRRenderFilter.dll` (360 KB) | Standardized PWG 5102.4 raster. Useful to advertise as secondary fallback for strict IPP Everywhere conformance (PWG 5100.14 requires `image/pwg-raster`), though Windows will pick `application/pdf` whenever both are listed. |
| **3 (Optional)** | `application/PCLm` | `PCLmRenderFilter.dll` (360 KB) | Compressed PDF-subset raster used by mobile/HP/Mopria printers. Not needed on the loopback ingress if `application/pdf` is accepted. |
| **4 (Legacy)** | `image/tiff` | `TiffRenderFilter.dll` (406 KB) | Legacy fallback only; avoid advertising. |

*(Note: `application/oxps` / `application/vnd.ms-xpsdocument` is Windows' internal spool format converted by the filter pipeline; `Microsoft IPP Class Driver` outputs PDF / PWG Raster / PCLm / TIFF over the wire rather than raw OpenXPS.)*

> **Design Optimization — Per-Printer Dynamic Ingress PDL Selection:** Because `MSIPP-manifest.ini` ships all three modern inbox render filters (`PDFRenderFilter.dll`, `PWGRRenderFilter.dll`, `PCLmRenderFilter.dll`), OpenPrinterDriver can dynamically tailor `document-format-supported` per virtual printer endpoint:
> - **For PDF-capable LAN printers (or when N-up/vector passthrough is desired):** Advertise `["application/pdf", "image/pwg-raster"]` (`default: application/pdf`) so Windows emits compact vector PDF.
> - **For raster-only / legacy LAN printers (PWG Raster, Apple URF, PCLm, or Raw 9100 PCL/ESC-P) when minimizing dependencies (zero external Ghostscript/Poppler/PDFium):** Advertise `["image/pwg-raster"]` (or `["application/PCLm", "image/pwg-raster"]`) so **Windows' own inbox `PWGRRenderFilter.dll`** performs high-fidelity font/OpenXPS rasterization natively before handing clean `srgb_8`/`sgray_8`/`black_1` PWG Raster pages to our daemon for trivial pure-stdlib grayscale/B&W dithering, N-up pixel composition, or URF/PCLm/PCL transcoding!

#### Exact IPP `Get-Printer-Attributes` Contract for Full Windows Print Dialog Exposure

Because `MSIPP-manifest.ini` sets `RetrievePrintDeviceCapabilitiesFromDevice=true`, Windows dynamically generates the native Print Dialog (both modern XAML `PrintDialog.exe` and Win32 `Printing Preferences`) from our loopback server's `Get-Printer-Attributes` response. If required attributes or IPP syntax tags are missing/malformed, Windows falls back to the barebones `MSIPP.xml` defaults (color-only, 600 dpi only, no duplex, no N-up, basic paper list).

Our loopback IPP server MUST implement RFC 8011 + PWG 5100.14 (IPP Everywhere) with the following verified attributes:

| Feature / Domain | Required IPP Attributes & Syntax Tags | Exact Values to Advertise | Windows Print Dialog / Spooler Behavior |
| :--- | :--- | :--- | :--- |
| **Protocol & Identity** | `ipp-versions-supported` (`1setOf keyword`)<br>`operations-supported` (`1setOf enum`)<br>`charset-configured` / `charset-supported`<br>`natural-language-configured` / `generated-natural-language-supported`<br>`printer-uri-supported` (`1setOf uri`)<br>`uri-security-supported` (`1setOf keyword`)<br>`uri-authentication-supported` (`1setOf keyword`)<br>`printer-uuid` (`uri`)<br>`printer-name` (`nameWithoutLanguage`)<br>`printer-make-and-model` (`textWithoutLanguage`)<br>`compression-supported` (`1setOf keyword`)<br>`ipp-features-supported` (`1setOf keyword`) | `["1.1", "2.0"]`<br>`Print-Job (0x0002)`, `Validate-Job (0x0004)`, `Create-Job (0x0005)`, `Send-Document (0x0006)`, `Cancel-Job (0x0008)`, `Get-Job-Attributes (0x0009)`, `Get-Jobs (0x000A)`, `Get-Printer-Attributes (0x000B)`, optionally `Create-Printer-Subscription (0x0016)`, `Get-Notifications (0x001C)`<br>`"utf-8"`, `"en"` (or `"en-us"`)<br>`["http://127.0.0.1:<port>/ipp/printers/<id>"]`<br>`["none"]` (or `["tls"]` for IPPS)<br>`["none"]`<br>`"urn:uuid:<stable-v5-uuid>"`<br>Queue name & real printer model<br>`["none", "gzip"]`<br>`["ipp-everywhere"]` | Required for `Add-Printer -IppURL` handshake and `DAFIPP.dll` device association. Stable `printer-uuid` prevents ghost duplicate devices. |
| **PDL / Document Formats** | `document-format-supported` (`1setOf mimeMediaType`)<br>`document-format-default` (`mimeMediaType`)<br>`pdf-versions-supported` (`1setOf keyword`)<br>`pwg-raster-document-resolution-supported` (`1setOf resolution`)<br>`pwg-raster-document-type-supported` (`1setOf keyword`)<br>`pwg-raster-document-sheet-back` (`keyword`) | `["application/pdf", "image/pwg-raster"]`<br>`"application/pdf"`<br>`["iso-32000-1_2008", "adobe-1.7"]`<br>`[300x300dpi, 600x600dpi]`<br>`["srgb_8", "sgray_8", "black_1"]`<br>`"normal"` | Ensures Windows selects `PDFRenderFilter.dll` (and satisfies IPP Everywhere / Mopria PDL conformance checks). |
| **Color / Grayscale / B&W** | `color-supported` (`boolean`)<br>`print-color-mode-supported` (`1setOf keyword`)<br>`print-color-mode-default` (`keyword`) | `true` (if physical printer supports color; `false` if mono-only)<br>`["color", "monochrome", "auto"]` (add `"bi-level"` if distinct 1-bit B&W wanted; note Windows UI exposes **Color** and **Grayscale/Monochrome** via `psk:PageOutputColor`)<br>`"color"` (or `"monochrome"`) | Populates **Color / Monochrome** selector in Windows Print Dialog (`psk:PageOutputColor`). **Important:** `PDFRenderFilter.dll` may still emit RGB PDF content while tagging the IPP job with `print-color-mode=monochrome`; OpenPrinterDriver **must** honor the job attribute when rendering/forwarding (and expose crisp Grayscale vs. 1-bit B&W modes in companion settings if needed). |
| **Simplex / Duplex** | `sides-supported` (`1setOf keyword`)<br>`sides-default` (`keyword`) | `["one-sided", "two-sided-long-edge", "two-sided-short-edge"]` (mirror target printer's hardware duplexer; if hardware is simplex-only, advertise `["one-sided"]` unless user opts into assisted Manual Duplex!)<br>`"one-sided"` | Populates **Print on both sides** (`One-sided`, `Flip on long edge`, `Flip on short edge`) in Windows Print Dialog (`psk:JobDuplexAllDocumentsContiguously`). |
| **N-up (Pages per Sheet) & Scaling** | `number-up-supported` (`1setOf integer` or `rangeOfInteger`)<br>`number-up-default` (`integer`)<br>`presentation-direction-number-up-supported` (`1setOf keyword`)<br>`print-scaling-supported` (`1setOf keyword`)<br>`print-scaling-default` (`keyword`) | `[1, 2, 4, 6, 9, 16]`<br>`1`<br>`["toright-tobottom", "tobottom-toright", "toleft-tobottom", "tobottom-toleft"]`<br>`["auto", "auto-fit", "fill", "fit", "none"]`<br>`"auto"` | Populates **Pages per sheet** (`psk:DocumentNUp`). **CRITICAL DOUBLE-IMPOSITION GUARD:** See Section 3.2.1 below! |
| **Paper Sizes, Trays & Margins** | `media-supported` (`1setOf keyword`)<br>`media-default` (`keyword`)<br>`media-ready` (`1setOf keyword`)<br>`media-size-supported` (`1setOf collection`)<br>`media-type-supported` (`1setOf keyword`)<br>`media-source-supported` (`1setOf keyword`)<br>`media-bottom/left/right/top-margin-supported` (`1setOf integer`, 1/100 mm)<br>`media-col-supported` (`1setOf keyword`)<br>`media-col-default` (`collection`)<br>`media-col-ready` (`1setOf collection`)<br>`media-col-database` (`1setOf collection`) | Standard PWG 5101.1 media names (`na_letter_8.5x11in`, `iso_a4_210x297mm`, `na_legal_8.5x14in`, `iso_a5_148x210mm`, `na_executive_7.25x10.5in`, `na_index-4x6_4x6in`, `na_5x7_5x7in`, `na_number-10_4.125x9.5in`, `iso_dl_110x220mm`, etc.) intersected with physical printer capabilities.<br>`media-col-supported`: `["media-size", "media-bottom-margin", "media-left-margin", "media-right-margin", "media-top-margin", "media-source", "media-type"]`.<br>Margins e.g. `[0, 423]` (0 mm borderless + 4.23 mm / ~1/6" standard). | **CRITICAL:** `Microsoft IPP Class Driver` relies heavily on `media-col-database` and `media-col-ready` (with `x-dimension` / `y-dimension` in 1/100 mm) to populate paper sizes, borderless margins, and input trays. Omitting `media-col-*` causes fallback to only Letter/A4! |
| **Copies & Collation** | `copies-supported` (`rangeOfInteger`)<br>`copies-default` (`integer`)<br>`multiple-document-handling-supported` (`1setOf keyword`) | `1..999`<br>`1`<br>`["separate-documents-collated-copies", "separate-documents-uncollated-copies"]` | Populates Copies spinner & Collate toggle. |
| **Quality, Resolution & Orientation** | `print-quality-supported` (`1setOf enum`)<br>`print-quality-default` (`enum`)<br>`printer-resolution-supported` (`1setOf resolution`)<br>`printer-resolution-default` (`resolution`)<br>`orientation-requested-supported` (`1setOf enum`)<br>`orientation-requested-default` (`enum`)<br>`page-ranges-supported` (`boolean`) | `[3, 4, 5]` (Draft=3, Normal=4, High=5)<br>`4`<br>`[300x300dpi, 600x600dpi]` (or printer's true DPIs)<br>`600x600dpi`<br>`[3, 4, 5, 6]` (Portrait, Landscape, Rev-Landscape, Rev-Portrait)<br>`3`<br>`true` | Populates Quality (Draft/Normal/High), Resolution, Orientation, and Page Ranges. |
| **Truthful Live State** | `printer-state` (`enum`)<br>`printer-state-reasons` (`1setOf keyword`)<br>`printer-is-accepting-jobs` (`boolean`)<br>`printer-up-time` (`integer`, seconds)<br>`queued-job-count` (`integer`)<br>`printer-state-change-time` (`integer`)<br>`printer-config-change-time` (`integer`) | Dynamic per physical printer health (see Section 4.3 mapping table). | Drives Windows Print Queue / Settings UI status (`Ready`, `Offline`, `Out of Paper`, `Paper Jam`, `Door Open`, `Toner Low`). |

##### 3.2.1 Critical Implementation Note: N-up (Multi-Page per Sheet) & Double-Imposition Prevention
In Windows 10/11, N-up can be applied at **three** layers:
1. **Application layer** (Chrome, Edge, Adobe Acrobat, Microsoft Word): The app performs N-up page layout itself before emitting GDI/XPS to Windows and sends `number-up = 1` (or omits it) in the IPP job request.
2. **Windows Print Pipeline layer** (Windows Modern Print Dialog / Win32 Print Preferences): Depending on the app and print dialog version, Windows either performs client-side XPS N-up composition (emitting already-imposed pages in the PDF with `number-up = 1`) **or** leaves logical pages un-imposed and passes `number-up = N` (e.g., `2`, `4`, `6`, `9`, `16`) and `presentation-direction-number-up` in the IPP `Create-Job` / `Print-Job` operation attributes.
3. **Downstream Physical Printer layer**: Many cheap consumer inkjets ignore or reject IPP `number-up > 1` (or choke on PDF imposition).

**Required Daemon Rule:**
- Inspect `number-up` in the incoming IPP job attributes from Windows.
- If `number-up` is absent or `1`: **Do NOT re-impose** (pages are either 1-up or already imposed client-side).
- If `number-up > 1`: OpenPrinterDriver performs clean, deterministic **PDF/page imposition** itself (respecting `presentation-direction-number-up`, sheet orientation, margins, and aspect ratio), and then sends the imposed document downstream with **`number-up = 1`** so the physical printer never double-imposes or fails due to missing firmware N-up support!

#### Loopback Gotchas & Proven Mitigations for Path A
1. **Listener Must Be Up Before `Add-Printer -IppURL`:** `Add-Printer` synchronously queries the URL; if the daemon is not yet listening, PowerShell fails with *"The specified WSD or IPP print device was not found"*. Installer must wait for a local health check before calling `Add-Printer`.
2. **Fixed Non-Conflicting Loopback Port:** Bind strictly to `127.0.0.1:<fixed-port>` (e.g., default `16310`, configurable if occupied — never ephemeral, because the port is persisted in the Windows spooler URL, and avoid `631` to prevent clashes with local CUPS/WSL/other services).
3. **One Endpoint Per Physical Printer (Recommended) + Optional Smart Queue:**
   - Hosting `/ipp/printers/<stable-printer-id>` per discovered LAN printer gives Windows **truthful per-printer capabilities** (e.g., monochrome laser vs. color duplex inkjet) and **truthful per-printer Online/Offline status**, while keeping the loopback URL immutable across infinite DHCP IP changes.
   - An optional `/ipp/universal` queue can also be offered if the user wants a single virtual target that pops up a printer picker.
4. **Ghost DAF Queue Error (`0x80070010`):** If an earlier install aborted mid-way, Windows DAF can retain an orphaned printer association. Clean uninstall/reinstall must call `Remove-Printer` cleanly and use deterministic queue names + stable `printer-uuid` values.
5. **Enterprise `RequireIpps=1` Policy:** Check `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP\RequireIpps` during setup; if `1`, bind TLS (`https://127.0.0.1:<tls-port>/ipp/printers/<id>`).

---

### 3.3 Path B Analysis: Local Standard TCP/IP (Raw 9100 / LPR 515) + Inbox Signed Driver

Evaluated via live DriverStore inspection of `prnms005.inf` (`MSxpsPS.ppd`, `MSxpsPCL6.gpd`), `prnms007.inf` (`MSPWGR.xml`), and `prnms009.inf` (`MPDW-PDC.xml`):

1. **Blocked under WPP:** `tcpmon.dll` (`Standard TCP/IP Port`), `Microsoft PS Class Driver`, and `Microsoft PCL6 Class Driver` are all **removed and blocked** when Windows Protected Print Mode is enabled.
2. **Severely Crippled Inbox Capabilities (Empirically Verified):**
   - `Microsoft PS Class Driver` (`MSxpsPS.ppd`, 112 lines) ONLY declares **Letter and A4**, **NO Duplex (`*Duplex` absent)**, **NO Color/Grayscale/Monochrome selection**, and is **not pre-installed** in `Get-PrinterDriver` (only staged in DriverStore).
   - `Microsoft PCL6 Class Driver` (`MSxpsPCL6.gpd`, 150 lines) likewise ONLY declares **Letter and A4**, **NO Duplex**, and **NO Color/Grayscale/Monochrome**.
   - `Microsoft Print To PDF` (`MPDW-manifest.ini`, `MPDW-PDC.xml`) has `Flags=NotShareable,ArchiveEnabled`, `DriverCategory=PrintFax.Printer.File`, `[FileSave] pdf=0` (designed for `PORTPROMPT:` file-save dialogs), **NO Duplex** (`DuplexingMode: OneSided`), **NO Monochrome/Grayscale** (`PageOutputColor` only lists `Color`), and **NO N-up**.
   - `Microsoft PWG Raster Class Driver` (`MSPWGR.xml`) defaults to Letter/A4 + Color + No Duplex + No N-up unless dynamic WSD/IPP capability retrieval succeeds (which Raw 9100 does not provide).
3. **No Native Bidirectional Status or Job Ticket:** Raw TCP 9100 is a blind byte stream. Reporting truthful Online/Offline/Paper-Jam status would require faking an SNMPv1/v2c Printer-MIB responder on privileged `UDP 127.0.0.1:161` (fragile and conflicting with Windows SNMP).

**Verdict:** **Rejected.** Strictly inferior to Path A on every axis (features, status, WPP survival, and fidelity).

---

### 3.4 Path C Analysis: Windows Print Support App (PSA) / Virtual Print Support App (`Microsoft Virtual Print Class Driver`)

Verified live via the `OneNote (Desktop) - Protected` queue on Build 26300 (`DriverName: Microsoft Virtual Print Class Driver`, `prnms015.inf`, `PortMonitor: Virtual Port Monitor / VirtualMon.dll`) and Microsoft Learn's *Print Support App v4 API Design Guide* & *MSIX Manifest Specification for Print Support Virtual Printers*:

- **How it works:** An MSIX-packaged UWP/WinUI app declares `windows.printSupportVirtualPrinterWorkflow` and `<printsupport2:PrintSupportVirtualPrinter>` with `DisplayName`, `PdcFile`, `PdrFile`, and `OutputFileTypes` (`application/oxps` or `application/postscript` only — NOT native `application/pdf`). Windows creates a per-user virtual queue backed by `Microsoft Virtual Print Class Driver` and passes the spooled OpenXPS/PS stream to the app's background task.
- **Strengths:** WPP-native; per-user registration via MSIX; zero loopback HTTP port; runs at user privilege.
- **Dealbreakers for v1 Zero-Trouble Open-Source Delivery:**
  1. **Windows 11 24H2+ Only:** Virtual PSA (`printSupport2`) excludes all Windows 10 and Windows 11 22H2/23H2 users.
  2. **Signing & Distribution Friction:** MSIX requires either **Microsoft Store publishing** (Partner Center verification, Store certification rules, sandboxed AppContainer restrictions around LAN discovery/mDNS/raw sockets) OR a **commercial CA-trusted code-signing certificate** (e.g., Azure Artifact Signing at ~$9.99/mo or DigiCert/Sectigo) plus user-enabled sideloading. Self-signed MSIX requires installing a custom Root CA into `LocalMachine\Root` — violating the "zero trouble" requirement.
  3. **Static PDC & OpenXPS/PS-Only Ingress:** `PdcFile` is static per package (harder to mirror heterogeneous LAN printers dynamically than IPP `Get-Printer-Attributes`), and receiving `application/oxps` forces full OpenXPS parsing instead of receiving crisp `application/pdf` from `PDFRenderFilter.dll`.
  4. **High Implementation Complexity:** Requires MSIX toolchain + WinRT/COM background broker + UWP packaging vs. a single clean binary.

**Verdict:** **Defer.** Keep as an optional future Microsoft Store distribution experiment if Microsoft ever restricts loopback IPP, not as the primary architecture.

---

### 3.5 Path D Analysis: Custom V4 Printer Driver / Custom Port Monitor

- **End-of-Life Trajectory:** Blocked from Windows Update publishing (Jan 15, 2026), demoted under Windows Ready Print (Jul 1, 2026), security-only servicing (Jul 1, 2027), and **purged/blocked completely under Windows Protected Print Mode**.
- **Prohibitive Signing & Certification Barrier (2025–2026 Verified):**
  - Microsoft Hardware Dev Center requires a legal organization account plus a traditional **EV Code Signing Certificate ($300–$500+/yr)** stored on a **FIPS-compliant USB hardware token / HSM**.
  - **Azure Artifact Signing (formerly Azure Trusted Signing, $9.99/mo) explicitly CANNOT sign Windows kernel/print drivers or pass Hardware Dev Center WHQL/Attestation submissions.**
  - Requires Windows Hardware Lab Kit (HLK) testing (`.hlkx`) for WHQL release signatures.
- **Security Liability:** Custom Port Monitors execute DLL code inside `spoolsv.exe` (`NT AUTHORITY\SYSTEM`), violating modern least-privilege design.

**Verdict:** **Strictly Rejected.** Directly contradicts every user goal (zero trouble, zero unsigned drivers, future-proof, minimal complexity).

---

### 3.6 Path E Analysis: Companion Desktop/Tray/Web Utility + Non-Destructive WSD Diagnostic

While Path E alone cannot intercept `Ctrl+P` from Word, Chrome, or Notepad, **pairing Path E with Path A (`Path A + Path E`)** solves the remaining consumer pain points that Windows' Print Dialog cannot:

1. **Zero-Admin Portable Direct Printing:** Users on locked-down machines (or without wanting to elevate UAC) can drop PDFs/images into the local web/tray app and print immediately to any LAN printer with full color/grayscale/B&W, duplex/manual-duplex, and N-up controls.
2. **Truthful Real-Time Health & Transparency:** Tray icon + local dashboard shows live printer reachability, IP address (including automatic recovery notifications when a printer's DHCP IP changes!), ink/toner/paper-tray telemetry, active job progress, and instant retry/cancel.
3. **Non-Destructive WSD-to-Stable-Bridge Diagnostic Tool:**
   - Performs a **read-only** scan of `Get-Printer` / `Get-PrinterPort` to detect fragile `WSD-<uuid>` queues (like `HP Smart Tank 660-670 series PCL-3 (V4)` on `WSD-...`) or SNMP-misconfigured TCP ports.
   - **Never modifies, disables, or deletes existing user printers.** Instead, displays a clear explanation (*"Your HP Smart Tank is currently using a fragile Windows WSD port"*) and offers a one-click opt-in button: **"Create Reliable OpenPrinterDriver Queue"** alongside the original queue so the user can test risk-free and optionally set it as default.

---

## 4. Cleanest Zero-Trouble Installation, Uninstallation & Status Architecture

### 4.1 Privilege Model & Zero-Trouble Setup

| Mode | Admin / UAC Needed? | What It Provides |
| :--- | :---: | :--- |
| **Full Native Mode (Recommended Installer)** | **One-time UAC at install/uninstall** | Installs single user-mode binary + hardened `LocalService` Windows Service (listening on `127.0.0.1:16310`) + registers per-printer native Windows IPP queues via `Add-Printer -IppURL`. Works in `Ctrl+P` from every Windows app and survives reboot/WPP. |
| **Portable Direct-Print Mode (No Queue)** | **Zero Admin / Zero UAC** | Runs user-space tray/Web UI (`127.0.0.1:16310`) for discovering LAN printers, monitoring truthful status, diagnosing WSD queues (read-only), and direct-printing PDF/images without touching Windows Spooler. |

> **Nuance on Non-Admin Printer Addition:** Even though `Microsoft IPP Class Driver` is pre-installed inbox (avoiding the PrintNightmare `RestrictDriverInstallationToAdministrators = 1` driver-install block), calling `Add-Printer -IppURL` programmatically writes a local printer queue to `HKLM\SYSTEM\CurrentControlSet\Control\Print\Printers` and therefore requires Administrator elevation. (Windows Settings' GUI *"Add device"* can bind mDNS `_ipp._tcp.local` printers for standard users in some configurations, which could be explored as an optional non-admin fallback via local mDNS advertisement, but an elevated one-click installer/setup helper invoking `Add-Printer -IppURL` is far more deterministic and reliable.)

### 4.2 Idempotent Install & Clean Uninstall Flows

#### Installation Flow (One-Click MSI / Setup EXE / PowerShell)
1. **Deploy Binary Only:** Place the single self-contained executable in `C:\Program Files\OpenPrinterDriver\` (zero kernel drivers, zero `.inf` files, zero `spoolsv.exe` DLLs).
2. **Detect Enterprise IPP Policies (Read-Only):** Inspect `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP\RequireIpps`. Use `http://127.0.0.1:16310` by default, or `https://127.0.0.1:16311` if `RequireIpps == 1`.
3. **Register & Start Least-Privilege Windows Service:** Create service `OpenPrinterDriver` running under **`NT AUTHORITY\LocalService`** (NOT `LocalSystem`), startup `Automatic (Delayed Start)` or `Automatic`, with recovery actions (`Restart` on failure).
4. **Verify Loopback Readiness:** Poll `127.0.0.1:16310` (e.g., IPP `Get-Printer-Attributes` returning HTTP `200` + IPP `0x0000 successful-ok`) before touching Print Spooler.
5. **Discover Physical LAN Printers & Register Queues (Opt-In / Auto):**
   - For each selected physical printer (keyed by immutable hardware identity: MAC / mDNS serial / IPP `printer-uuid`), expose `/ipp/printers/<stable-slug>` and register:
     ```powershell
     Add-Printer -Name "OpenPrinterDriver - <FriendlyModel>" `
                 -IppURL "http://127.0.0.1:16310/ipp/printers/<stable-slug>"
     ```
   - Never delete, rename, or alter existing user printers or ports.
6. **Launch User Tray / Local Web Dashboard** (user-session autostart via `HKCU\...\Run` or Start Menu shortcut).

#### Uninstallation Flow (Zero Leftovers)
1. **Remove ONLY OpenPrinterDriver Queues:** Query `Get-Printer` and remove only queues owned/tracked by OpenPrinterDriver (matching our loopback URL/registry manifest) via `Remove-Printer -Name <QueueName>`. Existing vendor printers remain 100% untouched.
2. **Stop & Remove Service / Tray Autostart:** Stop `OpenPrinterDriver` service, delete service entry, remove user autostart entry.
3. **Secure Cleanup:** Delete temporary spool directory (`%PROGRAMDATA%\OpenPrinterDriver\spool` / `%LOCALAPPDATA%\OpenPrinterDriver\spool`), binaries, and (optionally, per user prompt) saved printer configs.
4. **Zero System Residue:** No DriverStore `.inf` packages to uninstall, no modified registry policies, no broken spooler state.

### 4.3 Truthful Windows Spooler Status Mapping via IPP

To permanently eliminate the "Ready while broken" lie, OpenPrinterDriver decouples **Windows Spooler ↔ Loopback Daemon** (always reliable over `127.0.0.1`) from **Loopback Daemon ↔ Physical LAN Printer** (actively monitored with automatic IP/port re-discovery):

| Physical Printer Reality (Detected by Daemon) | Loopback IPP `printer-state` | Loopback IPP `printer-state-reasons` | `printer-is-accepting-jobs` | Resulting Windows Spooler / UI Status | Daemon Action |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **Online & Healthy** (responds to IPP/TCP probe) | `3` (`idle`) | `["none"]` | `true` | **Ready** | Accept & deliver immediately. |
| **Wi-Fi Deep Sleep** (mDNS/ARP known, wakes on TCP SYN within 2–6s) | `3` (`idle`) | `["none"]` | `true` | **Ready** | On job arrival, wake printer with bounded TCP/IPP retries; if wake fails, auto-rediscover IP by MAC/UUID/mDNS! |
| **Printing Active Job** | `4` (`processing`) | `["none"]` | `true` | **Printing** | Stream job; track downstream completion via IPP `Get-Job-Attributes` (or TCP write completion + status check). |
| **DHCP IP Changed (Auto-Healing)** | `3` (`idle`) once re-bound | `["connecting-to-device"]` briefly → `["none"]` | `true` | **Ready** (seamless!) | Re-resolve new IP via mDNS/SSDP/ARP/subnet probe automatically without altering Windows queue URL! |
| **Genuinely Unreachable / Powered Off** (fails probe + re-discovery beyond grace window, e.g., 15–30s) | `5` (`stopped`) | `["offline-report"]` | `false` *(or `true` in optional Hold-and-Deliver mode)* | **Offline / Attention Required** | **Truthfully reports Offline** to Windows; immediately transitions back to `3 (idle)` + `["none"]` the moment the printer reappears on any IP! |
| **Out of Paper** (reported by physical printer IPP/SNMP) | `5` (`stopped`) | `["media-empty-error"]` | `true` | **Out of Paper** | Surface clear actionable alert in Windows Queue + tray notification. |
| **Paper Jam** | `5` (`stopped`) | `["media-jam-error"]` | `true` | **Paper Jam** | Surface clear jam alert; preserve job for resume/cancel. |
| **Cover / Door Open** | `5` (`stopped`) | `["door-open-error"]` | `true` | **Door Open** | Surface clear alert; auto-resume on close. |
| **Low Ink / Toner (Warning)** | `3` (`idle`) | `["marker-supply-low-warning"]` | `true` | **Ready (Low Ink warning)** | Continue printing without blocking; show warning in tray. |
| **Empty Ink / Toner (Halted)** | `5` (`stopped`) | `["marker-supply-empty-error"]` | `true` | **Out of Ink / Toner** | Surface error accurately. |
| **OpenPrinterDriver Daemon Stopped** | *(socket refused)* | *(TCP RST on `127.0.0.1`)* | — | **Offline** | Windows immediately detects refused loopback socket and displays **Offline** (never hangs waiting on WSD timeouts!). |

#### Instant Status Propagation Mechanics
- **Pull (`Get-Printer-Attributes`):** Windows queries `printer-state`, `printer-state-reasons`, `printer-state-change-time`, and `printer-is-accepting-jobs` whenever the Print Dialog opens, the Print Queue window refreshes, or a job starts. Returning fresh, accurately cached daemon health (sub-millisecond on loopback) makes Windows UI snappy and truthful.
- **Push/Subscription (RFC 3995 / RFC 3996):** Implementing `Create-Printer-Subscription` + `Get-Notifications` (pull-notification subscription with `notify-events = ["printer-state-changed", "job-state-changed"]`) allows `DAFIPP.dll` / `Microsoft IPP Class Driver` to receive near-instant state transitions without excessive polling.
- **No Stale WSD Cache:** Because `127.0.0.1` never suffers multicast loss, firewall profile shifts, or DHCP changes, the Windows ↔ Daemon control plane stays 100% deterministic, while the Daemon ↔ Physical Printer data plane handles all real-world consumer Wi-Fi chaos with retries, IP re-binding, and honest status reporting.

---

## 5. Summary of Key Windows Architectural Decisions for Downstream Design

1. **Adopt `Path A + Path E`:** Local loopback IPP Everywhere server (`http://127.0.0.1:<port>/ipp/printers/<stable-id>`) paired with inbox `Microsoft IPP Class Driver`, complemented by a companion Tray/Web UI and read-only WSD diagnostic helper.
2. **Advertise `application/pdf` as primary `document-format-supported`** (with `image/pwg-raster` secondary) so Windows' inbox `PDFRenderFilter.dll` hands OpenPrinterDriver clean, vector-preserving PDF jobs.
3. **Implement full PWG 5100.14 `Get-Printer-Attributes` including `media-col-database`/`media-col-ready`**, `print-color-mode-supported`, `sides-supported`, `number-up-supported`, `copies-supported`, `print-quality-supported`, and dynamic `printer-state`/`printer-state-reasons`.
4. **Guard against N-up double-imposition** (only impose when IPP job attribute `number-up > 1`, then send `number-up = 1` downstream) and **always honor IPP `print-color-mode`** even when `PDFRenderFilter.dll` sends an RGB PDF.
5. **Run the background daemon as `NT AUTHORITY\LocalService`**, bind strictly to `127.0.0.1`, detect `RequireIpps` for enterprise TLS fallback, and keep install/uninstall 100% additive and reversible without ever touching existing user printers.
