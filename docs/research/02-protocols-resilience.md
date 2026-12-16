# Network Printing Protocols, Resilience & Document Pipeline Specification

> **Document ID:** `02-protocols-resilience.md`  
> **Scope:** Protocol coverage (2013–2026 consumer & SOHO network printers), multi-signal discovery & identity rebinding, truthful health/status monitoring, universal document processing & wire-format raster encoders, and real-world firmware quirks.  
> **Target Systems:** Windows 11 (primary) and cross-platform OpenPrinterDriver engine; explicitly verified against modern inkjets/lasers including **HP Smart Tank 660–670 series**, Canon, Epson, Brother, Xerox, Lexmark, Kyocera, Pantum, and legacy Samsung network printers.

---

## Executive Summary

Modern consumer network printing suffers from **four systemic failure modes** rather than a lack of open standards:

1. **Fragile Endpoint Binding:** OS spoolers bind to a static IPv4 address, a volatile mDNS instance string, or a flaky WSD port. When DHCP reassigns the printer's IP or the router reboots, jobs hang silently in "Offline" or disappear.
2. **Dishonest Status Reporting:** Spoolers either cache stale "Ready" states when a printer is unplugged/jammed, or misclassify Wi-Fi deep-sleep (DTIM power saving) as permanent "Offline" after a single missed SNMP/WSD probe.
3. **Host/Firmware PDL Mismatches:** Most consumer inkjets (including HP Smart Tank 660–670, Canon PIXMA, Epson EcoTank, Brother MFC-J) **do not have onboard PDF interpreters**. Even among laser printers that advertise `application/pdf`, low-RAM firmware PDF RIPs routinely misrender fonts, transparency, or client-side N-up/grayscale overrides.
4. **Proprietary Vendor Bloat & Quirk Fragility:** Vendor suites install multi-hundred-megabyte bloatware, break on OS updates, and still trip over HTTP chunked encoding, IPPS self-signed certs, or duplex sheet-back inversion.

**Core Architectural Conclusions:**
- **Universal Driverless Core (95%+ of 2013–2026 Wi-Fi/Ethernet printers):** Speak **IPP 2.0 / IPP Everywhere (PWG 5100.14)** over **IPPS (RFC 7472)** or **IPP (RFC 8010/8011)**, negotiating **raster-first** output (`image/pwg-raster` → `image/urf` → `application/PCLm`), with `application/pdf` as an optional vector pass-through and **RAW TCP 9100 + PJL (PCL 5e/5c/6, PS)** / **LPR/LPD (RFC 1179 TCP 515)** as deterministic legacy fallbacks.
- **Zero-Loss Identity Rebinding:** Anchor every logical printer to a **Multi-Signal Identity Graph** (`printer-uuid` → `MAC address set` → `hardware serial` → `IPPS SPKI fingerprint` → `mDNS instance + model`), dynamically resolving IP, port, and transport via mDNS/DNS-SD + WS-Discovery + SNMP/ARP + bounded rate-limited `/24` fallback probing, paired with a durable spool WAL and IPP `Create-Job` + `Get-Job-Attributes` checkpointing.
- **Deterministic Host-Side Pipeline:** Perform page selection, **N-up imposition (1/2/4/6/9/16)**, **Color / BT.709 Grayscale / 1-bit B&W dithering**, and **Hardware Duplex sheet-back transforms / Guided Manual Duplex** in our own engine so every feature works identically on every printer regardless of firmware limitations.

---

## 1. Consumer Printer Protocol Coverage Matrix (2013–2026)

### 1.1 Five-Tier Protocol Architecture

OpenPrinterDriver classifies every network printer into one of five transport/PDL tiers negotiated at discovery and re-verified at pre-flight:

| Tier | Protocol / Transport | Default Port(s) | Target PDLs (Priority Order) | Fleet Coverage (2013–2026) | Status & Job Fidelity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Tier 1 (Gold)** | **IPPS** (RFC 7472) or **IPP 2.0** (RFC 8010/8011) — IPP Everywhere (PWG 5100.14) / Mopria / AirPrint | `631` (IPP/IPPS), `443` (IPPS) | `image/pwg-raster` → `image/urf` → `application/PCLm` → `application/pdf` → `image/jpeg` | **~90–95%** of consumer & SOHO network printers shipped 2014–2026 (all AirPrint/Mopria/IPP Everywhere devices) | Full bidirectional: exact `printer-state-reasons`, ink/toner markers, `media-ready`, per-page `job-impressions-completed` |
| **Tier 2 (Silver)** | **IPP 1.1 / 2.0** (older AirPrint-only or early IPP printers without PWG Raster) | `631`, `80` | `image/urf` → `application/PCLm` → `application/pdf` → `application/postscript` → `application/vnd.hp-PCL` | **~4–6%** (2011–2015 early AirPrint inkjets & mid-tier lasers) | Full IPP state/job tracking; may lack `printer-supply` (use CUPS `marker-*` or SNMP fallback) |
| **Tier 3 (Bronze)** | **RAW AppSocket / HP JetDirect** (`_pdl-datastream._tcp`) + **PJL** wrapper | `9100` (and `9101–9103` on multi-port servers) | `PCL 6 (PCL XL)` / `PCL 5c` / `PCL 5e` / `PostScript 2/3` / `PDF` (if PJL-supported) | **~3–5%** (legacy 2005–2015 monochrome/color lasers, print servers, routers with USB-to-LAN bridges) | One-way byte stream; augment status via **SNMPv1/v2c** (RFC 3805 / 2790) or `@PJL INFO STATUS` |
| **Tier 4 (Legacy)** | **LPR / LPD** (RFC 1179, `_printer._tcp`) | `515` (queue names: `AUTO`, `PASSTHRU`, `BINARY_P1`, `lp`, `raw`) | `PCL 5e/5c`, `PostScript`, `PDF` | **<1%** (legacy print servers, firewalled LANs blocking 9100/631) | Minimal ACK per control/data file; pair with SNMP for status |
| **Tier 5 (Explicit Out-of-Scope Boundary)** | Proprietary host-based **GDI / CAPT / SPL / PCL3GUI-only** without IPP/AirPrint/Mopria | `9100` / proprietary UDP/TCP | Undocumented vendor compression (Canon CAPT/UFR II-LT, HP LIDIL/PCL3GUI-only pre-2012, Samsung SPL-only pre-2013, Pantum GDI-only) | Legacy pre-2013 ultra-budget lasers/inkjets (e.g., HP LaserJet 1020, Canon LBP2900, older USB-only printers) | **Detected truthfully & flagged:** UI reports *"Proprietary host-based printer without IPP/PCL/PS support — vendor driver or CUPS/PAPPL wrapper required"* rather than outputting garbled pages |

> **Important Note on Windows Protected Print (WPP) & Industry Trajectory:** Starting in Windows 11 24H2+, Microsoft's Windows Protected Print Mode deprecates legacy v3/v4 vendor drivers in favor of **Mopria / IPP Everywhere** (`image/pwg-raster`, `application/PCLm`, `application/pdf`). Practically every consumer and SOHO network printer shipped from 2015 onward by major vendors implements AirPrint (`image/urf`), Mopria (`application/PCLm` + `image/pwg-raster`), or IPP Everywhere (`image/pwg-raster`).

---

### 1.2 Vendor × Device Class Compatibility Matrix (2013–2026)

| Vendor | Representative Consumer & SOHO Lines | IPP / IPPS | `image/pwg-raster` | `image/urf` (AirPrint) | `application/PCLm` (Mopria) | `application/pdf` (Direct IPP) | RAW 9100 + PCL5e/6/PS | Known Vendor Quirks |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **HP (Inkjet / Tank)** | **Smart Tank 500/600/660/670/7000**, DeskJet, ENVY, OfficeJet, OfficeJet Pro | Yes (631/443) | **Yes** | **Yes** | **Yes** | **Usually NO** on DeskJet/ENVY/Smart Tank; Yes on OfficeJet Pro 9xxx | Port 9100 often open (accepts PCL3GUI/PCLm, **not** PCL5e!) | Deep Wi-Fi sleep causes "Offline"; chunked HTTP & `Expect: 100-continue` stalls; self-signed IPPS cert CN mismatch |
| **HP (Laser)** | LaserJet Pro M15–M404, 3000/4000, Color LaserJet Pro, Neverstop | Yes (631/443) | **Yes** (2015+) | **Yes** (2012+) | **Yes** (Mopria) | Yes on mid/high models; **NO** on ultra-budget M15/M110/Neverstop (PCLm/PWG only) | Yes (`PCL 6`, `PCL 5e/c`, `PS` on mid/high; budget M15w is PCLm-only!) | Ultra-budget LaserJet M15w/M110w reject PCL5e/PS on 9100 — require IPP `PCLm` or `pwg-raster` |
| **Canon (Inkjet)** | PIXMA TS/TR/G (MegaTank), MAXIFY GX/MB | Yes (631/443) | **Yes** (2016+) | **Yes** (2013+) | **Partial** (newer Mopria models) | **NO** on PIXMA/MegaTank; Yes on some MAXIFY | Rarely usable (proprietary BJ/IVEC on 9100) | Older PIXMA (2013–2016) accept **`image/urf` ONLY** over IPP (no `pwg-raster`!) — **URF encoder is mandatory for Canon!** |
| **Canon (Laser)** | imageCLASS / i-SENSYS LBP & MF series | Yes (631/443) | **Yes** (2016+) | **Yes** (2014+) | **Yes** (2017+) | Yes (MF6xx/LBP2xx+); **NO** on UFR-II-only budget LBP6030/MF3010 | PCL5e/6/PS on mid/high; UFR-II only on budget | Budget LBP models omit PCL/PS; IPP URF/PWG/PCLm works cleanly on AirPrint/Mopria models |
| **Epson (Inkjet / Tank)** | EcoTank ET-2xxx/3xxx/4xxx/8xxx, WorkForce WF, Expression XP | Yes (631/443) | **Yes** (2016+) | **Yes** (2013+) | **Partial** | **NO** on EcoTank/XP; Yes on WorkForce Pro enterprise | Port 9100 accepts ESC/P-R (proprietary), not PCL | Older XP/ET models (2013–2016) require **`image/urf`**; Epson IPP frequently sets `pwg-raster-document-sheet-back=rotated` or `flipped`! |
| **Brother (Laser)** | HL-L23xx/L32xx/L5xxx, DCP-L, MFC-L | Yes (631/443) | **Yes** (2015+) | **Yes** (2013+) | **Yes** (2016+) | Yes on L5xxx/L6xxx; **NO** on HL-L2340/L2350/L2370DW (URF/PWG/PCLm + PCL6/BR-Script) | Yes (`PCL 6` / `PCL 5e` / `BR-Script3` on most HL-L/MFC-L; some budget HL-L2325DW are GDI-only on 9100 but support AirPrint/IPP!) | Brother IPP often serves on `/ipp/print` AND `/ipp/port1`; some models report `media-empty` only while processing; occasional `Transfer-Encoding: chunked` timeouts |
| **Brother (Inkjet)** | MFC-J, DCP-J, INKvestment Tank | Yes (631/443) | **Yes** (2016+) | **Yes** (2013+) | **Yes** (2017+) | **NO** (most consumer MFC-J) | Proprietary raster on 9100 | Solid IPP Everywhere / AirPrint; verify `urf-supported` `DM3` back-side rotation |
| **Xerox** | B2xx/B3xx/C2xx/C3xx, VersaLink, AltaLink, WorkCentre | Yes (631/443) | **Yes** | **Yes** | **Yes** | **Yes** (most lasers) | Yes (`PCL 5e/6`, `PostScript 3`) | Older WorkCentre 3xxx (Samsung OEM engines) may only support IPP 1.1 + PCL6/PS/URF |
| **Lexmark** | Go Line (B2236/C3224/MB/MC), MS/MX/CS/CX | Yes (631/443) | **Yes** (PWG certified) | **Yes** | **Yes** | **Yes** (most models) | Yes (`PCL 5e/6`, `PostScript 3`) | Cleanest PWG 5100.14 compliance in industry; some models enforce IPPS-only when admin policy enabled |
| **Kyocera** | ECOSYS P/M/PA/MA series | Yes (631/443) | **Yes** (2016+) | **Yes** (2014+) | **Yes** | **Yes** (KPDL/PDF direct) | Yes (`PCL 5e/6`, `KPDL`/PS) | Older ECOSYS require enabling IPP/AirPrint in Command Center RX; SNMP Printer-MIB very reliable |
| **Pantum** | P2500W/P3300DW, M6550NW/M7100DW, BP/BM series | **Partial** (DW/DN 2019+ only) | **Partial** (newer AirPrint/Mopria models) | **Partial** (newer DW/DN) | **Partial** (Mopria models) | **NO** on P2500/M6550; Yes on newer BP/BM | `PCL 5e/6` on P3xxx/M7xxx/BP/BM; **GDI-only** on entry P2500W/M6500NW | Entry P2500W/M6500NW lack IPP/PCL5e (Tier 5); newer Pantum AirPrint/Mopria models (BP2300W/BM2300AW/P3300DW/BM5100) work on Tier 1 |
| **Samsung (Legacy / HP-acquired)** | Xpress M2020W/M2070W/M2835DW/C430W, ProXpress M3820/M4020 | Yes (631) | Partial (late 2015–2018 Mopria) | **Yes** (2013+ AirPrint) | Partial | Yes on ProXpress; **NO** on Xpress M20xx/C4xx | `PCL 6` / `PCL 5e` / `PS` on M28xx/M38xx/M40xx; **SPL-only** on M2020W/M2070W on 9100 | M2020W/M2070W reject PCL on 9100 but accept IPP **`image/urf`** / Mopria! |

**Critical Takeaway from the Matrix:**
Supporting **three raster formats** (`image/pwg-raster`, `image/urf`, `application/PCLm`) over IPP/IPPS unlocks **>95% of all 2013–2026 consumer and SOHO network printers**, including models that reject `application/pdf`, `PCL 5e`, and `PostScript`. Adding `application/pdf` pass-through + `PCL 5e/5c` over RAW 9100 / LPR 515 pushes coverage near **99%** of all non-GDI network printers.

---

### 1.3 Verified Deep-Dive: HP Smart Tank 660–670 Series

The **HP Smart Tank 660 / 670 series** (660, 670, 671, 672, 674, 675, 678 regional SKUs) is a canonical target consumer color inkjet multifunction printer:

| Capability / Behavior | Verified Specification |
| :--- | :--- |
| **Standards Certification** | **IPP Everywhere (PWG 5100.14)** certified, **Apple AirPrint** certified, **Mopria Print Service** certified |
| **Network Interfaces** | Dual-band Wi-Fi (802.11 b/g/n/ac, 2.4 GHz & 5 GHz with auto-band switching), Wi-Fi Direct, BLE setup |
| **mDNS Services Advertised** | `_ipps._tcp.local` (port 443), `_ipp._tcp.local` (port 631, `rp=ipp/print`), `_http._tcp.local` (EWS port 80), `_uscan._tcp` / `_uscans._tcp` (eSCL) |
| **Accepted IPP Document Formats** (`document-format-supported`) | **`image/pwg-raster`**, **`application/PCLm`**, **`image/urf`**, **`image/jpeg`**, `application/octet-stream` *(Note: raw `application/pdf` is generally **NOT** natively interpreted on Smart Tank 660/670 firmware — client MUST send PWG Raster, PCLm, or URF!)* |
| **Hardware Duplex** | **Yes — Automatic two-sided printing** (`sides-supported`: `one-sided`, `two-sided-long-edge`, `two-sided-short-edge`). Check `pwg-raster-document-sheet-back` dynamically (HP inkjets commonly advertise `normal` or `rotated` depending on feed path) |
| **Raster Input Resolutions** | Standard IPP raster modes: **`300×300 dpi`** (Normal/Draft) and **`600×600 dpi`** (High/Best); hardware nozzle engine renders up to 1200×1200 mono / 4800×1200 optimized color internally |
| **Color Modes** | `srgb_8` (24-bit color), `sgray_8` (8-bit grayscale), `black_1` (check `pwg-raster-document-type-supported`; many HP inkjets list `srgb_8` and `sgray_8` and omit `black_1` — always intersect!). **Crucial:** Must send IPP `print-color-mode=monochrome` for grayscale/B&W so pigment black (K) tank is used instead of C+M+Y dye ink |
| **Supply Monitoring** | Supports IPP `marker-names`, `marker-colors`, `marker-levels`, `marker-types` (4 tanks: pigment Black + dye Cyan/Magenta/Yellow; note tank sensors on some SKUs report discrete step levels or `-2`/`-3` optical-low indicators rather than continuous 1% increments) |
| **Known Real-World Failure Modes** | 1. **Wi-Fi Deep Sleep / "Offline" Trap:** Enters low-power Wi-Fi sleep after idle timeout; drops or delays first ICMP/SNMP probe, causing Windows WSD/Standard TCP ports to mark it permanently "Offline".<br>2. **DHCP Lease Drift:** Reconnecting after sleep or router reboot yields a new IPv4 address.<br>3. **HTTP Chunked / Keep-Alive Quirks:** HP embedded IPP servers can stall on chunked `Send-Document` streams or `Expect: 100-continue` if chunk framing/EOF isn't clean; prefer fixed `Content-Length` from spooled raster file.<br>4. **IPPS Self-Signed Cert:** Uses factory self-signed cert whose CN/SAN (e.g., `HPxxxxxx.local` or hostname) mismatches IP literals (`https://192.168.x.y:443/ipp/print`). |

---

### 1.4 Document Format Negotiation Policy

When submitting a job to an IPP/IPPS printer, query `Get-Printer-Attributes` (cached with ETag/TTL and refreshed on reconnect) and inspect `document-format-supported`, `pwg-raster-document-type-supported`, `pwg-raster-document-resolution-supported`, `urf-supported`, and `pclm-*`.

**Recommended Format Selection Algorithm:**

1. **Always Raster-First when ANY host-side transform is active** (N-up, Grayscale/1-bit B&W conversion, scaling/fit-to-page, manual duplex, page borders, or source is XPS/Image/Text) **OR** when the printer is a consumer/SOHO device (avoiding broken firmware PDF interpreters):
   - **Priority 1: `image/pwg-raster`** (PWG 5102.4) — Open, fully documented spec; explicit 1796-byte page header supports exact media size, resolution, color space, duplex, tumble, and `CrossFeedTransform`/`FeedTransform`.
   - **Priority 2: `image/urf`** (Apple Raster) — Essential for 2013–2016 Canon PIXMA, Epson XP/EcoTank, and legacy Samsung AirPrint models that omit `image/pwg-raster`.
   - **Priority 3: `application/PCLm`** (Mopria/Wi-Fi Direct) — Essential for budget Mopria-only lasers (e.g., HP LaserJet M15w/M110w) or printers where PWG/URF is absent or flaky; also uses `DCTDecode` (JPEG) for dramatically smaller payloads on full-page color photos!
   - **Priority 4: `image/jpeg`** — Only for single-page photo-only jobs when raster PDLs are absent.
2. **Optional `application/pdf` Vector Pass-Through:**
   - Use ONLY when: (a) source is already a validated PDF, (b) printer explicitly lists `application/pdf` in `document-format-supported`, (c) `pdf-versions-supported` (PWG 5100.14) matches or is PDF 1.4–1.7 compatible, (d) user requested **Native Vector Pass-Through** (no custom 1-bit dithering, no software N-up unless rewritten into PDF, no manual duplex), AND (e) printer is not on our firmware PDF-bug denylist.
3. **Legacy Tier 3/4 Fallback (RAW TCP 9100 / LPR 515):**
   - Inspect IEEE 1284 `CMD:` (from mDNS `usb_CMD` or SNMP `1.3.6.1.4.1.11.2.3.9.1.1.7.0` / `hrDeviceDescr` / PJL `@PJL INFO ID`):
     - If `PCLXL` / `PCL6` → PCL 6 (or PCL 5e/5c raster fallback, which every PCL 6 printer emulates).
     - If `PCL` / `PCL5` / `PCL5E` / `PCL5C` → PJL + PCL 5e (mono) / PCL 5c (color) compressed raster (`Mode 2 TIFF` or `Mode 3 Delta Row`).
     - If `POSTSCRIPT` / `BR-SCRIPT` / `KPDL` → PJL + PostScript Level 2/3 wrapper (embedding Flate/DCT image strips).
     - If `PDF` (PJL Direct PDF) → PJL `@PJL ENTER LANGUAGE=PDF` + PDF stream.
     - Otherwise → Flag Tier 5 unsupported proprietary GDI printer clearly; **never** blast raw PDF/raster at port 9100 blindly (which causes 50-page ASCII garbage waste!).

---

## 2. Multi-Signal Discovery, Stable Fingerprinting & Self-Healing Rebinding

To permanently eliminate "Printer Offline" failures caused by DHCP IP reassignment, port changes (631 ↔ 443 ↔ 80 ↔ 9100), router reboots, or mDNS packet drops, OpenPrinterDriver decouples **Logical Printer Identity** from **Transient Network Endpoints**.

### 2.1 Four-Signal Discovery Pipeline

#### Signal 1: mDNS / DNS-SD (RFC 6762, RFC 6763, Bonjour Printing Spec, PWG 5100.14 §4.2)

Browse all four service types concurrently over UDP `5353` (`224.0.0.251` IPv4 / `ff02::fb` IPv6) — both continuous passive listening (catching `Hello` announcements and `TTL=0` `Goodbye` packets) and active PTR queries on demand / network-change events:

| Service Type | Protocol | Typical Port | Subtype / Notes |
| :--- | :--- | :---: | :--- |
| `_ipps._tcp.local.` | IPP over TLS (RFC 7472) | `443` or `631` | Preferred encrypted IPP; AirPrint subtype `_universal._sub._ipps._tcp.local.` |
| `_ipp._tcp.local.` | IPP over HTTP (RFC 8010/8011) | `631` | Standard IPP; AirPrint subtype `_universal._sub._ipp._tcp.local.` |
| `_pdl-datastream._tcp.local.` | RAW TCP / AppSocket | `9100` | Tier 3 fallback discovery |
| `_printer._tcp.local.` | LPR / LPD (RFC 1179) | `515` | Tier 4 fallback discovery |

**Mandatory DNS-SD TXT Record Keys to Parse (RFC 6763 / PWG 5100.14 Table 1 / Bonjour Printing Spec):**

| TXT Key | Meaning | Example Value | Engineering Usage |
| :--- | :--- | :--- | :--- |
| `UUID` | RFC 4122 Printer UUID (without `urn:uuid:`) | `1c852a4d-b800-1f08-abcd-308d99fafac2` | **Primary stable fingerprint** (case-insensitive normalize to lowercase) |
| `rp` | Resource Path for IPP URI | `ipp/print` | Construct `ipps://<host>:<port>/<rp>` (strip any leading `/`) |
| `ty` | Human-readable Make & Model | `HP Smart Tank 670 series` | UI display name + soft fingerprint |
| `pdl` | Comma-separated supported MIME types | `image/pwg-raster,image/urf,application/PCLm,image/jpeg` | Fast pre-query format check (always verify via `Get-Printer-Attributes`) |
| `URF` | Apple Raster capability tokens | `CP1,MT1-2-3-4-5-6,PQ3-4-5,RS300-600,SRGB24,W8,DM3,V1.4` | Fast AirPrint capability check |
| `TLS` | Supported TLS version for `_ipps._tcp` | `1.2` or `1.3` | Signals RFC 7472 IPPS TLS version |
| `Color` | Color support (`T` / `F`) | `T` | Pre-query UI badge |
| `Duplex` | Automatic hardware duplex (`T` / `F`) | `T` | Pre-query UI badge |
| `mac` | Interface MAC address (often included by HP/Canon/Epson) | `30:8d:99:fa:fa:c2` | **Secondary hardware fingerprint** (normalize to lowercase colon-hex) |
| `adminurl` | Printer Embedded Web Server (EWS) URL | `http://HP308D99.local.` | Link for ink-tank/maintenance UI; secondary hostname hint |
| `usb_MFG` / `usb_MDL` / `usb_CMD` | IEEE 1284 Device ID fields | `HP` / `Smart Tank 670 series` / `PCL3GUI,PJL,PCLm` | Fallback PDL detection for Tier 3 & soft fingerprinting |
| `product` | PostScript/model product string | `(HP Smart Tank 670 series)` | Secondary model match |
| `priority` | Preference weight (lower = preferred) | `10` | Break ties between duplicate service ads |
| `qtotal` | Total queues on device | `1` | Multi-queue awareness |
| `note` | Physical location string | `Home Office` | UI metadata |
| `PaperMax` | Max supported paper size | `legal-A4` | UI metadata |
| `mopria-certified` | Mopria certification version | `2.1` | Indicates compliant PCLm/PWG support |

**mDNS Edge Cases to Handle:**
- **Instance Renaming:** When a printer wakes with a stale mDNS cache entry on the LAN, it auto-renames its instance from `HP Smart Tank 670` to `HP Smart Tank 670 (2)`. Never key identity on the raw mDNS service instance name!
- **Dual-Stack IPv4 / IPv6 & Link-Local Scope IDs:** Resolve BOTH `A` and `AAAA` records. Prefer routable IPv4 first (most reliable for consumer printer TLS/HTTP stacks), then global/ULA IPv6, then link-local `fe80::...%<ifIndex>` (must preserve the Windows interface zone index!).
- **Wi-Fi Router Multicast Filtering:** Many consumer mesh routers (e.g., aggressive IGMP snooping / AP client isolation / multicast-to-unicast bugs) silently drop UDP 5353 packets from sleeping Wi-Fi clients. Signals 2, 3, and 4 exist specifically to survive broken mDNS.

---

#### Signal 2: WS-Discovery (OASIS WS-Discovery 1.1 / DPWS — UDP 3702)

Many printers with mDNS disabled or flaky still answer **WS-Discovery** because Windows' built-in printer finder uses it. We use WS-Discovery strictly for **endpoint & UUID discovery**, then immediately probe IPP/IPPS (`631`/`443`) on the discovered IP rather than speaking brittle WSD-Print XML.

- **Multicast Targets:** `239.255.255.250:3702` (IPv4) and `[ff02::c]:3702` (IPv6).
- **Minimal SOAP `Probe` Payload** (send two probes or combined `Types` for `wsdp:Device` and `wprt:PrintDeviceType`):
  ```xml
  <?xml version="1.0" encoding="utf-8"?>
  <soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"
                 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                 xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                 xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                 xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
    <soap:Header>
      <wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>
      <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>
      <wsa:MessageID>urn:uuid:{FRESH-RANDOM-UUID}</wsa:MessageID>
    </soap:Header>
    <soap:Body>
      <wsd:Probe>
        <wsd:Types>wprt:PrintDeviceType</wsd:Types>
      </wsd:Probe>
    </soap:Body>
  </soap:Envelope>
  ```
- **Parsing `ProbeMatches`:** Extract:
  - `wsa:EndpointReference/wsa:Address` → `urn:uuid:...` (record as `wsd_uuid` alias in Identity Graph; note some printers use the same UUID as IPP `printer-uuid`, others generate a separate WSD UUID — linking both after probing IPP on the returned IP permanently bridges them!).
  - `wsd:XAddrs` → space-separated HTTP(S) URLs (extract IPv4/IPv6 host).
  - Security rule: parse XML with **DTD/external entity expansion strictly disabled** and cap packet size at 64 KiB.

---

#### Signal 3: SNMPv1/v2c (RFC 1157 / RFC 2790 / RFC 3805) + OS ARP/NDP Table

SNMP UDP `161` (community `public`, read-only `GetRequest` / `GetNextRequest`) serves two critical roles: (a) extracting **immutable hardware serial numbers & MAC addresses** for fingerprinting, and (b) monitoring **Tier 3/4 RAW/LPR printers** that lack IPP.

| OID | MIB / Name | Syntax | Purpose |
| :--- | :--- | :--- | :--- |
| `1.3.6.1.2.1.1.1.0` | `SNMPv2-MIB::sysDescr` | OctetString | Vendor, model, firmware string |
| `1.3.6.1.2.1.1.5.0` | `SNMPv2-MIB::sysName` | OctetString | Network hostname |
| `1.3.6.1.2.1.2.2.1.6.*` | `IF-MIB::ifPhysAddress` | OctetString (6 bytes) | **Hardware MAC address(es)** (skip all-zero & loopback) |
| `1.3.6.1.2.1.25.3.2.1.3.1` | `HOST-RESOURCES-MIB::hrDeviceDescr` | OctetString | Printer Make & Model |
| `1.3.6.1.2.1.25.3.5.1.1.1` | `HOST-RESOURCES-MIB::hrPrinterStatus` | Integer | `1`=other, `2`=unknown, `3`=idle, `4`=printing, `5`=warmup |
| `1.3.6.1.2.1.25.3.5.1.2.1` | `HOST-RESOURCES-MIB::hrPrinterDetectedErrorState` | OctetString (2-byte bitmask, MSB=bit 0) | Bit 0=`lowPaper`, 1=`noPaper`, 2=`lowToner`, 3=`noToner`, 4=`doorOpen`, 5=`jammed`, 6=`offline`, 7=`serviceRequested`, 8=`inputTrayMissing`, 9=`outputTrayMissing`, 10=`markerSupplyMissing`, 11=`outputNearFull`, 12=`outputFull`, 13=`inputTrayEmpty`, 14=`overduePreventMaint` |
| `1.3.6.1.2.1.43.5.1.1.17.1` | `Printer-MIB::prtGeneralSerialNumber` | OctetString | **Hardware Serial Number** (primary chassis key) |
| `1.3.6.1.2.1.43.11.1.1.6.1.*` | `Printer-MIB::prtMarkerSuppliesDescription` | OctetString | Supply name (e.g., `"Black Ink Tank"`) |
| `1.3.6.1.2.1.43.11.1.1.8.1.*` | `Printer-MIB::prtMarkerSuppliesMaxCapacity` | Integer | Max capacity (`>0`, or `-1`/`-2`) |
| `1.3.6.1.2.1.43.11.1.1.9.1.*` | `Printer-MIB::prtMarkerSuppliesLevel` | Integer | Current level (`>=0`, `-1`=other, `-2`=unknown, `-3`=someRemaining) |
| `1.3.6.1.2.1.43.18.1.1.7.1.*` | `Printer-MIB::prtAlertCode` | Integer | Active Printer-MIB alert enum (RFC 3805 `PrtAlertCodeTC`) |
| `1.3.6.1.2.1.43.18.1.1.8.1.*` | `Printer-MIB::prtAlertDescription` | OctetString | Human-readable alert string |
| `1.3.6.1.4.1.11.2.3.9.1.1.7.0` | `HP-MIB::gdStatusId` (IEEE 1284 Device ID) | OctetString | `MFG:...;MDL:...;CMD:...;SN:...;` (widely implemented across HP, Brother, Lexmark, Xerox) |

**Zero-Privilege OS ARP/NDP Correlation:**  
On Windows, call `GetIpNetTable2` (IP Helper API, requires **zero admin privileges**) to read the kernel ARP/NDP neighbor cache (`IP ↔ MAC`). Whenever a known printer's IP becomes unreachable, **before** scanning any subnet, check `GetIpNetTable2` for any **new IP currently mapped to any of the printer's known MAC addresses**! In home/SOHO DHCP networks, this often resolves an IP change in **<5 milliseconds** even when multicast is completely dead.

---

#### Signal 4: Bounded, Rate-Limited Subnet Fallback Probe (Last Resort Only)

Triggered **ONLY** when: (a) a previously bound printer is unreachable at its last known IP/port, AND (b) active mDNS query + WS-Discovery probe + OS ARP cache lookup all failed to find it (typical cause: strict Wi-Fi router blocking UDP 5353 & UDP 3702 across bands/APs after a DHCP change).

**Hard Engineering & Security Guardrails:**
1. **Local RFC1918 / Link-Local Interface Only:** Never probe routed WAN addresses or VPN tunnels. Only probe the active local LAN interface subnet where the printer was previously seen.
2. **Prefix Cap (`/24` Max):** Even if the LAN is `/16` or `/20`, scan at most the local `/24` block (`<= 254` hosts) containing the printer's last known IP (followed optionally by the host machine's own `/24` if different).
3. **Token-Bucket Rate Limit:** Max **24 concurrent TCP dials**, **250 ms connect timeout** per port, probing in priority order: `631` (IPP) → `443` (IPPS, only if printer previously used IPPS or 631 closed) → `9100` (only for Tier 3 printers). Total worst-case sweep time: ~2.7 seconds, negligible LAN load.
4. **Strict Identity Verification Before Rebinding:** For every responding candidate IP, immediately execute IPP `Get-Printer-Attributes` (requesting `printer-uuid`, `printer-device-id`, `printer-make-and-model`, `printer-dns-sd-name`) and/or SNMP `prtGeneralSerialNumber` + ARP MAC check. **Rebind ONLY upon cryptographic/unique identity match** — never blindly rebind to the first port 631 found on the LAN!

---

### 2.2 Stable Printer Identity Graph

Rather than storing a single fragile string (like `192.168.1.42` or `WSD-...`), OpenPrinterDriver persists a **Printer Identity Record** in local state containing a weighted set of immutable and semi-immutable identifiers:

| Priority | Identifier Field | Sources | Survives DHCP IP Change? | Survives Factory Reset? | Survives Wi-Fi ↔ Ethernet Switch? | Auto-Rebind Policy |
| :---: | :--- | :--- | :---: | :---: | :---: | :--- |
| **1 (Primary)** | `printer_uuid` (RFC 4122 lowercase) | IPP `printer-uuid` (strip `urn:uuid:`), mDNS `UUID` | **Yes** | Often no (re-generated on some models) | **Yes** | **Immediate auto-rebind** |
| **2 (Chassis)** | `hardware_serial` | SNMP `prtGeneralSerialNumber`, IEEE 1284 `SN:`, IPP `printer-serial-number` | **Yes** | **Yes** | **Yes** | **Immediate auto-rebind** (and updates `printer_uuid` if factory-reset) |
| **3 (Link-Layer)** | `mac_addresses[]` (set) | mDNS `mac`, SNMP `ifPhysAddress`, OS ARP `GetIpNetTable2` | **Yes** | **Yes** | Adds new MAC when linked via #1/#2 | **Immediate auto-rebind** (when model also matches) |
| **4 (Alias)** | `wsd_uuid` | WS-Discovery `wsa:Address` | **Yes** | Often no | **Yes** | **Auto-rebind** after verifying IPP model match |
| **5 (Crypto)** | `tls_spki_sha256` | IPPS TLS peer leaf cert SubjectPublicKeyInfo SHA-256 | **Yes** | No | **Yes** | **Auto-rebind** + detects MITM cert swaps (TOFU) |
| **6 (Heuristic)** | `soft_key` (`normalized_instance` + `make_and_model` + `usb_MDL`) | mDNS `ty`/`usb_MDL`, IPP `printer-make-and-model` | **Yes** | **Yes** | **Yes** | **Auto-rebind ONLY if 1 unique candidate exists on LAN**; if 2+ identical models exist, pause and prompt user to confirm |

**Endpoint Candidate Table per Printer Identity:**  
Each Printer Identity maintains a ranked list of observed endpoints (`scheme`, `ip`, `port`, `resource_path`, `last_verified_utc`, `avg_rtt_ms`, `consecutive_failures`). Preferred transport ranking:
1. `ipps://<ip>:<port>/<rp>` (encrypted, authenticated via TOFU SPKI pin)
2. `ipp://<ip>:<port>/<rp>` (plaintext IPP; allowed if printer lacks IPPS or IPPS handshake fails on broken firmware)
3. `socket://<ip>:9100` (Tier 3 RAW + PJL, only if printer supports PCL/PS)
4. `lpd://<ip>:515/<queue>` (Tier 4 LPR/LPD)

---

### 2.3 Rebinding & Resilient Job Delivery State Machine

Every print job is written to a **durable local spool directory** with an atomic JSON/SQLite **Write-Ahead Log (WAL) checkpoint** BEFORE returning success to the Windows application/spooler. Power loss, daemon restart, DHCP IP change, or printer Wi-Fi sleep **never silently drops a job**.

```mermaid
stateDiagram-v2
    [*] --> Spooled: Application submits job (atomic WAL commit)
    Spooled --> Preflight: Worker claims job
    Preflight --> Submitting: Endpoint reachable & printer ready/sleeping-woke
    Preflight --> BlockedWait: Printer reports blocking error (paper-out/jam/cover-open)
    Preflight --> Rebinding: Connect timeout / ECONNREFUSED / EHOSTUNREACH / UUID mismatch

    BlockedWait --> Preflight: Status clears or user clicks Retry (poll 5s-30s)
    BlockedWait --> Canceled: User cancels

    Rebinding --> Preflight: New IP/port/transport matched in Identity Graph
    Rebinding --> BackoffWait: Discovery sweep (mDNS + WSD + ARP + bounded /24) found no match
    BackoffWait --> Rebinding: Exponential backoff timer expires (2s -> 4s -> 8s -> 15s -> 30s -> 60s cap)
    BackoffWait --> Suspended: Max retry window exceeded (e.g. 24h) — kept in queue, never deleted
    Suspended --> Rebinding: mDNS/WSD Hello received OR user clicks Resume

    Submitting --> Streaming: IPP Create-Job succeeded (checkpoint remote job-id)
    Submitting --> StreamingLegacy: Printer lacks Create-Job -> Print-Job / RAW 9100
    Submitting --> Rebinding: Transport error before job-id created

    Streaming --> Monitoring: Send-Document (last-document=true) HTTP 200 OK
    Streaming --> Reconciling: Mid-stream TCP drop / timeout after job-id created
    StreamingLegacy --> Monitoring: Full payload written & ACKed
    StreamingLegacy --> NeedsUserConfirm: Mid-stream drop without job-id (avoid blind duplicate)

    Reconciling --> Rebinding: Endpoint lost — rebind first, then query Get-Job-Attributes
    Reconciling --> Monitoring: Remote job-state is processing/completed
    Reconciling --> ResumeOrRetry: Remote job-state is aborted/canceled/not-found -> safe retry from (impressions_completed + 1)
    ResumeOrRetry --> Submitting: Re-encode remaining pages & resubmit

    Monitoring --> Completed: job-state = completed (secure-delete spool)
    Monitoring --> BlockedWait: job-state = processing-stopped (paper-out/jam mid-job)
    Monitoring --> ResumeOrRetry: job-state = aborted (with impressions_completed checkpoint)
    Monitoring --> Canceled: job-state = canceled

    Completed --> [*]
    Canceled --> [*]
```

#### Key Resilience Guarantees:
1. **UUID-Pinned Pre-Flight Verification:** Before streaming a single page byte, run a fast IPP `Get-Printer-Attributes` (requesting only `printer-uuid`, `printer-state`, `printer-state-reasons`, `printer-is-accepting-jobs` — a ~200-byte payload). If DHCP reassigned the old IP to a *different* printer (different `printer-uuid`), we immediately abort before printing confidential documents to the wrong device and transition to `Rebinding`!
2. **Sleep-Aware Connect Timeouts:** Consumer Wi-Fi printers in deep sleep frequently need **3–8 seconds** to wake their SoC and complete TCP+TLS handshake. Use an initial TCP connect timeout of **6 seconds** (with 1 immediate retry at 8 seconds if `ETIMEDOUT` while ARP resolves) before declaring the endpoint dead and triggering `Rebinding`.
3. **Exponential Backoff with Full Jitter:** Rebind retry schedule: `2s, 4s, 8s, 15s, 30s, 60s` (capped at `60s`, +/-20% jitter), PLUS **instant zero-latency wakeup** whenever a passive mDNS `Hello` or WS-Discovery `Hello` arrives for that `printer_uuid` or `mac`!
4. **Duplicate-Print Prevention via `Create-Job` Checkpointing:**
   - Always prefer the two-step IPP workflow: **`Create-Job` (RFC 8011 §4.2.4)** → checkpoint `{remote_job_id, remote_job_uri, printer_endpoint, submitted_at}` to disk → **`Send-Document` (RFC 8011 §4.3.1, `last-document=true`)**.
   - If the Wi-Fi drops mid-transfer, upon rebinding we call **`Get-Job-Attributes` (RFC 8011 §4.3.4)** for `remote_job_id`:
     - If `job-state == completed (9)` → mark done, zero duplicate!
     - If `job-state == processing (5)` or `pending (3)` → keep monitoring!
     - If `job-state == aborted (8)` or `canceled (7)` or `client-error-not-found` → read `job-impressions-completed` (if `> 0`, resume safely from page `N + 1`, or prompt if duplex sheet boundary is ambiguous; if `0`, auto-retry cleanly from page 1!).
   - On Tier 3 RAW 9100 (where no `job-id` exists), if a drop occurs *before* the first byte is accepted (`connect` failure), auto-rebind and retry silently. If a drop occurs *mid-stream* after bytes have been flushed to the printer's buffer, pause in `NeedsUserConfirm` ("Connection lost after sending 64% of job — Resume/Reprint or Mark Done?") to prevent wasting paper with silent double-prints.

---

## 3. Truthful Health & Status Monitoring (Never Falsely Showing "Ready")

### 3.1 Six-State Truthful Status Model

Traditional OS spoolers collapse printer reality into a dishonest binary ("Ready" vs "Offline"). OpenPrinterDriver enforces a **strict 6-state machine** where **"Ready" can NEVER be shown from stale cache**:

| User-Facing State | Technical Trigger Conditions | Can Accept New Job? | UI Presentation |
| :--- | :--- | :---: | :--- |
| **1. `Ready`** | Verified within freshness TTL (`<= 30s` active / pre-flight ok): `printer-state = idle (3)`, `printer-is-accepting-jobs = true`, no `-error` reasons, not sleeping | **Yes (Immediate)** | Green — *"Ready (Letter loaded, Ink OK)"* |
| **2. `Sleeping (Wakeable)`** | Either: (a) IPP `printer-state = idle (3)` with `sleep`/`standby`/`power-saving` reason, OR (b) last verified `< 15 min` ago + mDNS record still live / ARP reachable, OR (c) TCP SYN succeeded with wake latency `> 500ms` | **Yes (Auto-wakes in 3–8s)** | Soft Blue/Teal — *"Sleeping — wakes automatically when you print"* |
| **3. `Busy / Printing`** | `printer-state = processing (4)` (or `queued-job-count > 0`, or SNMP `hrPrinterStatus = 4/5`) with no blocking `-error` | **Yes (Queued)** | Animated Blue — *"Printing (Page 3 of 10)"* or *"Warming up..."* |
| **4. `Needs Attention (Warning)`** | `printer-state = idle/processing`, `printer-state-reasons` contains `-warning` (e.g., `marker-supply-low-warning`, `media-low-warning`, `toner-low-warning`, `marker-waste-almost-full-warning`) | **Yes (With Warning)** | Amber — *"Ready — Yellow ink low (12%)"* |
| **5. `Blocked (Action Required)`** | `printer-state = stopped (5)` OR `printer-is-accepting-jobs = false` OR any blocking `-error` reason (`media-empty`, `media-needed`, `media-jam`, `door-open`, `cover-open`, `marker-supply-empty`, `output-area-full`, `paused`) | **Queued (Held until cleared)** | Red — *"Out of paper in Main Tray — load paper to resume"* (exact actionable message!) |
| **6. `Unreachable / Offline`** | Active probe failed AND fast rebind check (mDNS + WSD + ARP) failed — or mDNS `Goodbye` (`TTL=0`) received and TCP unreachable | **Queued (Auto-resumes on reconnect)** | Gray/Red — *"Offline (Last seen 14m ago at 192.168.1.42) — jobs will print automatically when powered on"* |

**Anti-Staleness Rule:** If the app wakes from PC sleep or opens after idle time (`last_verified > 60s`), display **`Checking...`** (not `Ready`) while executing a non-blocking verification probe (max 4s timeout).

---

### 3.2 Sleep-vs-Offline Detection Without Battery/Power-Wake Abuse

Constantly pinging a Wi-Fi inkjet every 5 seconds prevents it from entering sleep mode and can hang buggy embedded TCP stacks. Use an **adaptive polling cadence**:

| Operational Context | Probe Strategy |
| :--- | :--- |
| **Idle (UI closed, queue empty)** | **Zero active polling.** Passive mDNS/WSD listener only. Printer stays in deep sleep uninterrupted. |
| **UI Dashboard Open (queue empty)** | 1 immediate check on open, then every **45 seconds** (only lightweight TCP/IPP `Get-Printer-Attributes` with minimal requested-attributes list). Pause polling when window minimized/hidden. |
| **Job Active (`Submitting` / `Monitoring`)** | Poll IPP `Get-Job-Attributes` + `Get-Printer-Attributes` every **2 seconds** (backing off to **5 seconds** if job runs > 2 min). |
| **Blocked / Offline with Pending Jobs** | Passive instant wake on mDNS/WSD `Hello` + active probe every **5s → 15s → 30s** until cleared. |
| **Pre-Flight (Job Submission)** | Mandatory live `Get-Printer-Attributes` with **6s wake-tolerant TCP timeout**; distinguishes a slow-waking sleeping printer (takes 2–5s, then responds `idle`) from a powered-off printer (`EHOSTUNREACH` / ARP incomplete / timeout after retry). |

---

### 3.3 Authoritative IPP Status, Supply & Media Attribute Parsing

Request a **compact, explicit `requested-attributes` list** in `Get-Printer-Attributes` (RFC 8011 §4.2.5) to minimize firmware CPU/RAM overhead (requesting `"all"` on cheap consumer printers can take 1–3 seconds and return 40 KiB of XML/collections!):

**Health Poll Requested Attributes (Fast Path, ~1 KiB response):**
```
printer-state
printer-state-reasons
printer-state-message
printer-is-accepting-jobs
queued-job-count
printer-up-time
printer-uuid
printer-supply
printer-supply-description
marker-names
marker-colors
marker-levels
marker-low-levels
marker-high-levels
marker-types
media-ready
```

#### A. `printer-state-reasons` Severity & Reason Mapping (RFC 8011 §5.4.12, PWG 5100.9, PWG 5100.13)

Every keyword in `printer-state-reasons` has the grammar `<base-reason>[-report | -warning | -error]`. Per RFC 8011 §5.4.12:
- If no suffix is present and the keyword is NOT `none`, treat its severity as **`-error`** (except informational vendor tags like `sleep`/`standby`).
- `-report` = informational; `-warning` = `Needs Attention` (non-blocking); `-error` = `Blocked` (blocking).

| Base Keyword | Severity Class | Truthful User Message | Blocks Printing? |
| :--- | :--- | :--- | :---: |
| `none` | Info | Ready | No |
| `media-empty`, `media-needed` | Error | Out of paper (load requested media size) | **Yes** |
| `media-low` | Warning | Paper tray is running low | No |
| `media-jam` | Error | Paper jam detected — clear paper path | **Yes** |
| `door-open`, `cover-open`, `interlock-open` | Error | Printer cover or access door is open | **Yes** |
| `marker-supply-empty`, `toner-empty`, `developer-empty` | Error | Ink or toner cartridge is empty | **Yes** |
| `marker-supply-low`, `toner-low`, `developer-low` | Warning | Ink or toner is low | No |
| `marker-waste-full`, `marker-waste-almost-full` | Error / Warning | Waste ink pad / waste toner bin is full / nearly full | Yes (full) / No (almost) |
| `output-area-full`, `output-area-almost-full` | Error / Warning | Output tray is full / nearly full | Yes (full) / No (almost) |
| `input-tray-missing`, `output-tray-missing` | Error | Paper tray is removed or not seated | **Yes** |
| `paused`, `moving-to-paused` | Error | Printer is paused | **Yes** |
| `shutdown`, `offline`, `timed-out` | Error | Printer is shutting down or offline | **Yes** |
| `spool-area-full` | Warning / Busy | Printer memory/spool full — retrying shortly | Temporary |
| `connecting-to-device` | Info / Busy | Connecting to print engine / waking up | Temporary |
| `sleep`, `power-saving`, `standby` *(vendor/PWG)* | Info | Sleeping (ready to wake) | No |
| `fuser-over-temp`, `fuser-under-temp`, `opc-life-over` | Error | Hardware service/fuser condition | **Yes** |

#### B. Dual-Standard Supply Level Parsing (PWG 5100.13 + CUPS `marker-*` + SNMP)

Printers split between the formal PWG 5100.13 `printer-supply` format and the widely deployed CUPS/AirPrint `marker-*` parallel arrays. Parse in this priority order:

1. **CUPS/AirPrint Parallel Arrays** (`marker-names`, `marker-colors`, `marker-levels`, `marker-low-levels`, `marker-high-levels`, `marker-types`):
   - Supported by HP (including Smart Tank 660–670), Canon, Epson, Brother AirPrint devices.
   - `marker-colors` gives exact hex sRGB strings (e.g., `#000000`, `#00FFFF`, `#FF00FF`, `#FFFF00`, or multi-color `#00FFFF#FF00FF#FFFF00` for tri-color cartridges!).
   - Percentage = `clamp(round(level * 100 / high_level), 0, 100)` (default `high_level = 100` if omitted).
2. **PWG 5100.13 `printer-supply` + `printer-supply-description`:**
   - Each octetString contains semicolon-delimited `key=value;` pairs mapped from RFC 3805:
     `type=ink;maxcapacity=100;level=65;colorantname=black;unit=percent;`
   - Pair index `i` with `printer-supply-description[i]`.
3. **SNMP Fallback (`1.3.6.1.2.1.43.11.1.1.{6,8,9}`)** for Tier 3/4 printers.
4. **Special Negative Level Codes (RFC 3805 / PWG 5100.13 / CUPS):**
   - **`-1`**: Unavailable / sensor not supported → display `"N/A"`, never `"0%"`!
   - **`-2`**: Unknown → display `"Unknown"`, never `"Empty"`!
   - **`-3`**: Unknown exact percentage, **but supply is OK / not empty** (common on optical ink-tank sensors & waste bins) → display `"OK"` (unless `marker-supply-low` is also set, then `"Low"`).

#### C. Job Progress Tracking (`Get-Job-Attributes`, RFC 8011 §4.3.4)

Poll `job-state` (`3=pending`, `4=pending-held`, `5=processing`, `6=processing-stopped`, `7=canceled`, `8=aborted`, `9=completed`), `job-state-reasons`, `job-impressions-completed`, and `job-media-sheets-completed`. Note: some low-end inkjets leave `job-impressions-completed` at `0` until the entire job completes; handle monotonic progress cleanly without regressing the UI progress bar.

---

## 4. Universal Document Processing Pipeline

### 4.1 End-to-End Architecture

```mermaid
flowchart LR
    In["Incoming Stream\n(PDF / XPS / OXPS /\nPWG / URF / Img / Text)"] --> Parse["1. Decode & Page\nRange / Order Filter"]
    Parse --> Imp["2. Imposition Engine\n(N-up 1/2/4/6/9/16,\nScaling, Margins, Borders)"]
    Imp --> Raster["3. Page Rasterizer\n(Target DPI 300/600\nsRGB 8-bit Canvas)"]
    Raster --> Color["4. Color & Quantizer\n(sRGB / BT.709 Gray /\n1-bit Dither or Text)"]
    Color --> Dup["5. Duplex & Sheet-Back\n(HW Back Transform OR\nGuided Manual 2-Pass)"]
    Dup --> Enc["6. Target PDL Encoder\n(PWG Raster / URF /\nPCLm / PDF / PCL5e)"]
    Enc --> Spool["7. Durable WAL Spool\n& Resilient Transport"]
```

*(Note: When `application/pdf` vector pass-through is eligible and no raster-only transform is required, stages 3–6 are bypassed directly from stage 1/2 to stage 7.)*

---

### 4.2 Exact Wire Specification: `image/pwg-raster` (PWG 5102.4-2012)

**Format Overview:**
- **Byte Order:** **Strictly Big-Endian (Network Byte Order)** for ALL multi-byte integers (`uint32` / `int32`). *(Unlike legacy CUPS Raster v2, little-endian `"2SaR"` is FORBIDDEN in PWG 5102.4!)*
- **File Sync Word (4 bytes, once at start of stream):** `0x52 0x61 0x53 0x32` (ASCII `"RaS2"`).
- **Pages:** Immediately followed by 1 or more `[1796-byte Page Header][PackBits Compressed Bitmap Data]` blocks.

#### Complete 1796-Byte PWG Raster Page Header (PWG 5102.4 §4.3 Table 1)

All unused/reserved octets **MUST be zero (`0x00`)**. All `CString` fields are NUL-terminated ASCII padded with `0x00` to 64 bytes.

| Byte Offset | Size | Type | Field Name | Allowed Values / Formula & IPP Semantic Mapping |
| :---: | :---: | :--- | :--- | :--- |
| `0–63` | 64 | `CString` | `PwgRaster` | **MUST** be `"PwgRaster\0"` (padded to 64 bytes with `0x00`) |
| `64–127` | 64 | `CString` | `MediaColor` | PWG media color keyword (e.g., `"white"`, `""` = default) |
| `128–191` | 64 | `CString` | `MediaType` | PWG media type keyword (e.g., `"stationery"`, `"photographic-glossy"`, `""` = default) |
| `192–255` | 64 | `CString` | `PrintContentOptimize` | `"auto"`, `"photo"`, `"graphics"`, `"text"`, `"text-and-graphics"`, or `""` |
| `256–267` | 12 | Reserved | *(Advance/Collate)* | Must be `0` |
| `268–271` | 4 | `uint32` | `CutMedia` | `0`=Never, `1`=AfterFile, `2`=AfterJob, `3`=AfterSet, `4`=AfterPage |
| `272–275` | 4 | `uint32` | `Duplex` | `0`=false (one-sided), `1`=true (two-sided) |
| `276–283` | 8 | `uint32[2]` | `HWResolution` | `[CrossFeedDPI, FeedDPI]` — **MUST** match a value in `pwg-raster-document-resolution-supported` (e.g., `[300, 300]` or `[600, 600]`) |
| `284–299` | 16 | Reserved | *(ImagingBBox)* | Must be `0` |
| `300–303` | 4 | `uint32` | `InsertSheet` | `0`=false, `1`=true |
| `304–307` | 4 | `uint32` | `Jog` | `0`=Never, `1`=AfterFile, `2`=AfterJob, `3`=AfterSet |
| `308–311` | 4 | `uint32` | `LeadingEdge` | `0`=ShortEdgeFirst, `1`=LongEdgeFirst |
| `312–323` | 12 | Reserved | *(Margins/ManualFeed)* | Must be `0` |
| `324–327` | 4 | `uint32` | `MediaPosition` | Input tray enum (`0`=Auto, `1`=Main, `2`=Alternate, `3`=LargeCapacity, `4`=Manual, `5`=Envelope, `6`=Disc, `7`=Photo, `8`=Hagaki, `9`=MainRoll, `10`=AlternateRoll, `11`=Top, `12`=Middle, `13`=Bottom, `14`=Side, `15`=Left, `16`=Right, `17`=Center, `18`=Rear, `19`=ByPassTray, `20`=Tray1..`39`=Tray20) |
| `328–331` | 4 | `uint32` | `MediaWeightMetric` | Media weight in $\text{g/m}^2$ (`0`=unspecified) |
| `332–339` | 8 | Reserved | *(Mirror/Negative)* | Must be `0` |
| `340–343` | 4 | `uint32` | `NumCopies` | Copies of this page (`0` or `1` = 1 copy; prefer setting `1` and unrolling or IPP `copies`) |
| `344–347` | 4 | `uint32` | `Orientation` | `0`=0° (Portrait), `1`=90° CCW, `2`=180°, `3`=270° CCW |
| `348–351` | 4 | Reserved | *(OutputFaceUp)* | Must be `0` |
| `352–359` | 8 | `uint32[2]` | `PageSize` | `[WidthPt, HeightPt]` in integer PostScript points (1/72 in), e.g., Letter `[612, 792]`, A4 `[595, 842]` |
| `360–367` | 8 | Reserved | *(Separations/TraySwitch)* | Must be `0` |
| `368–371` | 4 | `uint32` | `Tumble` | `0`=false (long-edge duplex or simplex), `1`=true (short-edge duplex) |
| `372–375` | 4 | `uint32` | `Width` | Page bitmap width in pixels (e.g., `2550` for Letter @ 300 DPI; `2480` for A4 @ 300 DPI) |
| `376–379` | 4 | `uint32` | `Height` | Page bitmap height in pixels (e.g., `3300` for Letter @ 300 DPI; `3508` for A4 @ 300 DPI) |
| `380–383` | 4 | Reserved | *(cupsMediaType)* | Must be `0` |
| `384–387` | 4 | `uint32` | `BitsPerColor` | Bits per color component: **`1`**, **`8`**, or `16` |
| `388–391` | 4 | `uint32` | `BitsPerPixel` | Total bits per pixel: `BitsPerColor * NumColors` (**`1`**, **`8`**, **`24`**, `32`, `48`) |
| `392–395` | 4 | `uint32` | `BytesPerLine` | Exact uncompressed row bytes: $\lfloor (\text{BitsPerPixel} \times \text{Width} + 7) / 8 \rfloor$ |
| `396–399` | 4 | `uint32` | `ColorOrder` | **MUST** be `0` (`Chunky` / pixel-interleaved) |
| `400–403` | 4 | `uint32` | `ColorSpace` | `1`=Rgb, **`3`=Black**, `6`=Cmyk, **`18`=Sgray**, **`19`=Srgb**, `20`=AdobeRgb, `48–62`=Device1..Device15 |
| `404–419` | 16 | Reserved | *(Compression/Row\*)* | Must be `0` |
| `420–423` | 4 | `uint32` | `NumColors` | Color channels per pixel: `1` (`Black`/`Sgray`), `3` (`Srgb`/`AdobeRgb`), `4` (`Cmyk`) |
| `424–451` | 28 | Reserved | *(Float compat fields)* | Must be `0` |
| `452–455` | 4 | `uint32` | `TotalPageCount` | Total pages in document (`0` if streaming/unknown; set exact count when spooled!) |
| `456–459` | 4 | `int32` | `CrossFeedTransform` | Signed `+1` (`0x00000001`) normal or `-1` (`0xFFFFFFFF`) X-flipped back side |
| `460–463` | 4 | `int32` | `FeedTransform` | Signed `+1` (`0x00000001`) normal or `-1` (`0xFFFFFFFF`) Y-flipped back side |
| `464–467` | 4 | `uint32` | `ImageBoxLeft` | Optional bounding box of non-white content in pixels (`0` if unspecified) |
| `468–471` | 4 | `uint32` | `ImageBoxTop` | Top edge of image box (`0` if unspecified) |
| `472–475` | 4 | `uint32` | `ImageBoxRight` | Right edge of image box (`0` if unspecified) |
| `476–479` | 4 | `uint32` | `ImageBoxBottom` | Bottom edge of image box (`0` if unspecified) |
| `480–483` | 4 | `uint32` | `AlternatePrimary` | `0x00RRGGBB` sRGB alternate color for bi-level, or `0xFFFFFFFF` (none / default) |
| `484–487` | 4 | `uint32` | `PrintQuality` | `0`=Default, `3`=Draft, `4`=Normal, `5`=High |
| `488–507` | 20 | Reserved | *(cupsInteger[9..13])* | Must be `0` |
| `508–511` | 4 | `uint32` | `VendorIdentifier` | USB-IF Vendor ID (`0` if unused) |
| `512–515` | 4 | `uint32` | `VendorLength` | Byte count of `VendorData` (`0..1088`; `0` if unused) |
| `516–1603` | 1088 | `byte[1088]` | `VendorData` | Vendor-specific opaque bytes (zero-filled if unused) |
| `1604–1667` | 64 | Reserved | *(cupsMarkerType)* | Must be `0` |
| `1668–1731` | 64 | `CString` | `RenderingIntent` | `"auto"`, `"perceptual"`, `"relative"`, `"relative-bpc"`, `"saturation"`, `"absolute"`, or `""` |
| `1732–1795` | 64 | `CString` | `PageSizeName` | PWG 5101.1 standardized media name, e.g., `"na_letter_8.5x11in"`, `"iso_a4_210x297mm"` |

#### Critical Color-Polarity Warning (Common Bug!)

| Mode (`pwg-raster-document-type-supported`) | `ColorSpace` | `BitsPerColor` | `BitsPerPixel` | `NumColors` | White Pixel Value | Black Pixel Value | Photometric Model |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`srgb_8`** | `19` (`Srgb`) | `8` | `24` | `3` | `0xFF, 0xFF, 0xFF` | `0x00, 0x00, 0x00` | **Additive** (0=black, 255=white) |
| **`sgray_8`** | `18` (`Sgray`) | `8` | `8` | `1` | `0xFF` (255) | `0x00` (0) | **Additive** (0=black, 255=white) |
| **`black_1`** | `3` (`Black`) | `1` | `1` | `1` | **Bit `0`** (no ink!) | **Bit `1`** (black ink!) | **Subtractive** (0=white, 1=black) |

> **Pitfall:** Inverting `black_1` bit polarity prints solid black pages and drains an entire ink tank! Also note: many consumer inkjets (including some HP Smart Tank & Canon models) advertise only `sgray_8` and `srgb_8` in `pwg-raster-document-type-supported` and **reject** `black_1`. When 1-bit B&W dithering is requested by the user on a printer that does not advertise `black_1`, perform the 1-bit dithering/thresholding in software and emit the resulting pure `0x00`/`0xFF` pixels inside **`sgray_8`**!

#### Two-Level Modified PackBits Compression (PWG 5102.4 §4.4)

Let `unit_bytes = max(1, BitsPerPixel / 8)` (`1` byte for `black_1` [8 horizontal pixels MSB-first, right-padded with 0 bits] and `sgray_8`; `3` bytes for `srgb_8`; `4` bytes for `cmyk_8`).

For each unique scanline (top-to-bottom):
1. **Line-Repeat Octet (1 byte):** Count `R` consecutive identical scanlines (`1 <= R <= 256`). Emit single byte **`R - 1`** (`0x00`..`0xFF`).
2. **Whole-Unit PackBits Packets** spanning exact `BytesPerLine` bytes (packets **never** cross scanline boundaries):
   - **Repeat Run (`1 <= count <= 128` identical units):**
     - Control byte = **`count - 1`** (`0x00`..`0x7F`).
     - Payload = `1` unit (`unit_bytes` bytes), repeated `count` times by decoder.
     - *(Note: A single isolated unit can be encoded as `0x00` + 1 unit; prefer merging 2+ non-repeating units into a literal run.)*
   - **Literal (Non-Repeating) Run (`2 <= count <= 128` distinct units):**
     - Control byte = **`257 - count`** (`0xFF` for 2 units down to **`0x81`** for 128 units).
     - Payload = `count * unit_bytes` literal bytes verbatim.
   - **Byte `0x80` (128):** **NEVER emit `0x80` in PWG Raster!** PWG 5102.4 caps literal runs at 128 (`0x81`). (In contrast, Apple URF uses `0x80` for white-fill-to-EOL.)

---

### 4.3 Exact Wire Specification: `image/urf` (Apple Raster / UNIRAST)

Essential for AirPrint printers (especially 2013–2016 Canon PIXMA, Epson XP/EcoTank, and legacy Samsung Xpress) that do not support `image/pwg-raster`.

#### File Header (12 bytes, once at stream start)
| Offset | Size | Type | Value |
| :---: | :---: | :--- | :--- |
| `0x00–0x07` | 8 | ASCII + NUL | `"UNIRAST\0"` (`55 4E 49 52 41 53 54 00`) |
| `0x08–0x0B` | 4 | `uint32` BE | Total page count (`0` allowed if streaming, but prefer exact count; some older firmware treats `0` as `1`!) |

#### Page Header (32 bytes per page, Big-Endian)
| Page Offset | File Offset (Pg 1) | Size | Type | Field & Verified Values |
| :---: | :---: | :---: | :--- | :--- |
| `+0` | `0x0C` | 1 | `uint8` | **BitsPerPixel:** `8` (8-bit gray), `24` (sRGB/AdobeRGB 8bpc), `32` (CMYK 8bpc), `48` (RGB 16bpc). *(Note: URF has NO 1-bit mode — use `8`-bit `sGray` for B&W!)* |
| `+1` | `0x0D` | 1 | `uint8` | **ColorSpace:** `0` = `sGray` (W8), `1` = `sRGB` (SRGB24), `2` = `CIELAB`, `3` = `AdobeRGB`, `4` = `DeviceGray` (DEVW8), `5` = `DeviceRGB`, `6` = `DeviceCMYK` |
| `+2` | `0x0E` | 1 | `uint8` | **Duplex:** `0` = No duplex (one-sided), `1` = Duplex short-edge (tumble), `2` = Duplex long-edge (no-tumble) *(Note: always ALSO send IPP `sides` attribute — printer firmware primarily obeys IPP `sides` while checking header consistency)* |
| `+3` | `0x0F` | 1 | `uint8` | **PrintQuality:** `0` = Default, `3` = Draft, `4` = Normal, `5` = High |
| `+4` | `0x10` | 1 | `uint8` | **MediaType:** `0` = Auto/Default (maps to `MT` codes in `urf-supported`) |
| `+5` | `0x11` | 1 | `uint8` | **InputSlot / MediaPosition:** `0` = Auto/Default (maps to `IS` codes in `urf-supported`) |
| `+6..+11` | `0x12–0x17` | 6 | Reserved | Zero-filled (`0x00`) |
| `+12..+15` | `0x18–0x1B` | 4 | `uint32` BE | **Width** in pixels |
| `+16..+19` | `0x1C–0x1F` | 4 | `uint32` BE | **Height** in pixels |
| `+20..+23` | `0x20–0x23` | 4 | `uint32` BE | **Resolution** in DPI (symmetric X=Y, e.g., `300` or `600`; must match `RS` in `urf-supported`) |
| `+24..+31` | `0x24–0x2B` | 8 | Reserved | Zero-filled (`0x00`) |

#### URF Raster Compression & Capability Tokens
- **Compression:** Identical to PWG 5102.4 two-level PackBits **with one useful extension:** control byte **`0x80`** fills the remainder of the current scanline with **white** (`0xFF` bytes for sGray/sRGB), cutting trailing-whitespace overhead dramatically. (Standard encoders can emit either `0x80` or explicit white repeat runs `0x00..0x7F`; using explicit white runs keeps the core PackBits encoder 99% shared with PWG Raster!)
- **Key `urf-supported` Tokens (IPP attribute & mDNS `URF` TXT key):**
  - `V1.2` / `V1.3` / `V1.4` / `V2.0`: URF version
  - `W8` (`sGray` 8-bit), `SRGB24` (`sRGB` 24-bit), `ADOBERGB24`, `DEVW8`, `DEVRGB24`, `DEVCMYK32`
  - `RS300` / `RS300-600` / `RS600`: Supported symmetric DPIs
  - `PQ3-4-5`: Supported qualities (`3`=draft, `4`=normal, `5`=high)
  - `CP1` / `CP99` / `CP255`: Max hardware copies (`CP1` means host MUST unroll copies!)
  - **`DM1` / `DM2` / `DM3` / `DM4`**: Duplex back-side transform (critical! see §4.6 below):
    - `DM1` → `normal` (no transform)
    - `DM2` → `flipped` (mirror axis)
    - `DM3` → `rotated` (180° rotation)
    - `DM4` → `manual-tumble` (short-edge 180° rotation)

---

### 4.4 Exact Wire Specification: `application/PCLm` (Wi-Fi Direct / Mopria)

`application/PCLm` is a **strict, streamable PDF 1.7 subset** designed for low-RAM Mopria printers (including budget HP LaserJet M15w/M110w and HP Smart Tank 660–670).

- **IPP Capability Negotiation:**
  - `pclm-source-resolution-supported` (`1setOf resolution`, e.g., `300dpi`, `600dpi`) & `pclm-source-resolution-default`
  - `pclm-strip-height-supported` (`1setOf integer`, powers of 2 >= 16, e.g., `16`, `32`, `64`, `128`) & `pclm-strip-height-preferred`
  - `pclm-compression-method-preferred` (`flate`, `jpeg`, `rle`)
  - `pclm-raster-back-side` (`normal`, `rotated`, `flipped`, `manual-tumble`)
- **Required Wire Structure:**
  1. Header: `%PDF-1.7\n%PCLm 1.0\n`
  2. Each page is sliced horizontally top-to-bottom into strips of `strip_height` lines (final strip truncated to remaining lines).
  3. Each strip is an independent PDF **Image XObject** (`/Type /XObject /Subtype /Image /Width W /Height H_strip /ColorSpace /DeviceRGB` or `/DeviceGray` `/BitsPerComponent 8` `/Filter /FlateDecode` or `/DCTDecode` or `/RunLengthDecode`).
     - Use **`/FlateDecode`** (lossless zlib) for text/line-art/grayscale/B&W (crisp edges, tiny size).
     - Use **`/DCTDecode`** (baseline JPEG, quality 85–92) for color photography when `jpeg` is supported (5–10× smaller over Wi-Fi than PWG Raster!).
  4. Page Content Stream places strips sequentially using `q W 0 0 H_strip 0 Y_offset cm /ImageK Do Q` (with global coordinate scaling `72 / DPI` to map pixels to PDF points inside `/MediaBox [0 0 W_pt H_pt]`).
  5. Strict object ordering (page + strips emitted sequentially before `/Catalog` & `xref` trailer) allows RAM-constrained printers to decode strips on-the-fly without seeking backward.

---

### 4.5 `application/pdf` Pass-Through & Legacy PCL 5e/5c / PS Fallback (RAW 9100 & LPR 515)

#### A. Safe `application/pdf` Pass-Through Criteria
Only bypass rasterization when:
- Printer explicitly advertises `application/pdf` AND is NOT on the known broken-PDF firmware list.
- No raster-only feature is requested (no 1-bit dithering, no software-forced grayscale unless printer honors `print-color-mode=monochrome`, no guided manual duplex, no software N-up unless performed cleanly via PDF Form XObject imposition).

#### B. Minimal Universal Legacy PCL 5e/5c Wrapper (Tier 3 RAW 9100 & Tier 4 LPR 515)
For legacy laser printers lacking IPP (detected via IEEE 1284 `CMD:PCL` / `PCL5` / `PCL6` / `PCLXL`):
- **PJL Envelope:**
  ```text
  \x1B%-12345X@PJL JOB NAME="OpenPrinterDriver"
  @PJL SET RESOLUTION=300
  @PJL SET DUPLEX=ON          (or OFF)
  @PJL SET BINDING=LONGEDGE   (or SHORTEDGE)
  @PJL ENTER LANGUAGE=PCL
  ```
- **PCL 5e Raster Page (1-bit mono @ 300 DPI — universally understood by every PCL 5e/5c/6 laser since 1992):**
  - `\x1BE` (Printer Reset)
  - `\x1B&l2A` (Letter) or `\x1B&l26A` (A4), `\x1B&l0O` (Portrait), `\x1B&l0S` / `1S` / `2S` (Simplex / Long-Edge / Short-Edge Duplex)
  - `\x1B*t300R` (300 DPI raster resolution)
  - `\x1B*p0x0Y` (Move cursor to `(0, 0)`)
  - `\x1B*r1A` (Start raster graphics at current X)
  - `\x1B*b2M` (Compression Mode 2 = TIFF PackBits!)
  - Per scanline: `\x1B*b<N>W<N compressed bytes>`
  - `\x1B*rC` (End raster graphics), `\x0C` (Form Feed)
  - End of job: `\x1BE\x1B%-12345X@PJL EOJ\r\n\x1B%-12345X`
- **RFC 1179 (LPR/LPD Port 515) Framing:**
  1. Connect TCP `515` (RFC 1179 historically specified privileged source ports 721–731, but virtually all consumer printer LPD servers since 2005 accept unprivileged ephemeral source ports!).
  2. Send `\x02<queue>\n` (`AUTO`, `PASSTHRU`, `BINARY_P1`, or `lp`) → expect `0x00` ACK.
  3. Send Control File: `\x02<len> cfA<job3><host>\n` → ACK → `H<host>\nP<user>\nl<dfName>\nU<dfName>\nN<title>\n` + `\x00` → ACK.
  4. Send Data File: `\x03<len> dfA<job3><host>\n` → ACK → `<PDL payload>` + `\x00` → ACK.

---

### 4.6 Software-Side Imposition, Color Management & Duplex Algorithms

#### A. N-Up Imposition (`1, 2, 4, 6, 9, 16` Pages per Sheet)

Performing N-up in software guarantees uniform behavior across all printers (most consumer IPP printers report `number-up-supported = 1` ONLY!).

| N-Up | Portrait Input Grid (`cols × rows`) | Auto Sheet Orientation | Effective Cell Scale (approx.) | Notes |
| :---: | :---: | :--- | :---: | :--- |
| **1** | `1 × 1` | Match page | 100% | Standard single page |
| **2** | `2 × 1` | **Rotate sheet 90° (Landscape)** | ~70.7% (exact $\frac{1}{\sqrt{2}}$ on ISO A-series!) | Preserves portrait aspect ratio & maximizes readable area |
| **4** | `2 × 2` | Portrait (same as input) | 50% | Standard 4-up handout |
| **6** | `3 × 2` | **Rotate sheet 90° (Landscape)** | ~40.8% | Matches 2-up landscape aspect ratio |
| **9** | `3 × 3` | Portrait | 33.3% | Compact slide deck |
| **16** | `4 × 4` | Portrait | 25% | Thumbnail contact sheet |

*(For Landscape input pages, invert sheet rotation: 2-up becomes `1 × 2` on Portrait sheet; 6-up becomes `2 × 3` on Portrait sheet.)*

**Exact Imposition Geometry:**
1. **Printable Area Box:** Query IPP `media-col-database` / `media-left-margin`, `media-right-margin`, `media-top-margin`, `media-bottom-margin` (units: 1/100 mm; default safe fallback = `423` = 4.23 mm ≈ 12 pt = 1/6 in on all 4 sides when unspecified). Define `printable = [marginL, marginT, sheetW - marginL - marginR, sheetH - marginT - marginB]`.
2. **Gutter & Cell Size:** `gutter = round(0.08 * DPI)` (~2 mm).
   $$\text{cellW} = \frac{\text{printableW} - (\text{cols}-1)\cdot\text{gutter}}{\text{cols}}, \quad \text{cellH} = \frac{\text{printableH} - (\text{rows}-1)\cdot\text{gutter}}{\text{rows}}$$
3. **Reading Order Mapping** (IPP `number-up-layout`, PWG 5100.3):
   - `lrtb` (default Western): `col = i % cols`, `row = i / cols`
   - `rltb` (RTL languages): `col = (cols - 1) - (i % cols)`, `row = i / cols`
   - `tblr` (column-major): `row = i % rows`, `col = i / rows`
   - `tbrl`: `row = i % rows`, `col = (cols - 1) - (i / rows)`
4. **Uniform Aspect-Preserving Fit + Centering:** `scale = min(cellW / srcW, cellH / srcH)` (never stretch!). Center inside cell.
5. **Optional Cell Border (`page-border`):** Stroke a `0.5 pt` (`max(1, round(DPI / 144))` px) medium-gray (`#888888`) rectangle around each populated cell (omit border on empty trailing cells of the last sheet).

---

#### B. Color → Grayscale → 1-Bit B&W Pipeline

| User Mode | Internal Pixel Transform | Target Raster ColorSpace | Mandatory IPP Job Attribute | Why This Matters |
| :--- | :--- | :--- | :--- | :--- |
| **Color** | Preserve sRGB 8-bit (`R,G,B`) | `srgb_8` (PWG CS=19) / `SRGB24` (URF CS=1) / `DeviceRGB` (PCLm) | `print-color-mode = color` | Accurate color reproduction |
| **Grayscale** | **ITU-R BT.709 Luminance:** $Y = \text{round}(0.2126 R + 0.7152 G + 0.0722 B)$ (fast integer: `(54*R + 183*G + 19*B + 128) >> 8`; or linear-light BT.709 with sRGB EOTF/OETF for photo fidelity) | `sgray_8` (PWG CS=18) / `sGray` (URF CS=0) / `DeviceGray` (PCLm) | **`print-color-mode = monochrome`** | **CRITICAL:** Forces color inkjets (HP Smart Tank, Canon, Epson) to use **true pigment black (K) ink** instead of mixing C+M+Y dye ink! |
| **1-Bit B&W (Sharp Text / Line Art)** | BT.709 luminance → crisp threshold (`Y < 168` → black, or local Otsu/Sauvola adaptive threshold for scanned docs with gray backgrounds) | `black_1` (PWG CS=3, **bit 1=black, 0=white**) if advertised; else `0x00`/`0xFF` packed in `sgray_8` / `sGray` | `print-color-mode = bi-level` (if supported) else `monochrome` | Razor-sharp text without gray halftone fuzz |
| **1-Bit B&W (Photos / Mixed Graphics)** | BT.709 luminance → **Serpentine Floyd-Steinberg error diffusion** (weights `7/16, 3/16, 5/16, 1/16`, alternating L→R / R→L per scanline to eliminate diagonal worm artifacts) OR **4×4 / 8×8 Bayer ordered matrix** (faster, zero dot-gain clumping on lasers) | `black_1` (if supported) else `0x00`/`0xFF` in `sgray_8` / `sGray` | `print-color-mode = bi-level` or `monochrome` | Clean tonal gradients in pure 1-bit B&W |

---

#### C. Hardware Duplex (Sheet-Back Transforms) vs Guided Manual Duplex

##### 1. Hardware Duplex (Printers where `sides-supported` includes `two-sided-long-edge` / `two-sided-short-edge`)

- **IPP Job Attribute:** Send `sides = two-sided-long-edge` (book binding) or `sides = two-sided-short-edge` (notepad/calendar flip).
- **Odd Page Count Padding Rule:** When sending raster streams (`pwg-raster`, `urf`, `PCLm`) in duplex mode with an **odd** number of total logical pages $P$, **append 1 blank white page** ($P+1$ total pages) so every physical sheet has an explicit front and back! *(Several HP, Brother, and Canon firmwares stall waiting for the back-side bitmap or fail to eject the final sheet cleanly without trailing blank-page padding.)*
- **Exact Back-Side Coordinate Transform Matrix** (Applied ONLY to even-numbered pages: 2, 4, 6, ...):

Query `pwg-raster-document-sheet-back` (for PWG Raster), `urf-supported` `DM1–DM4` (for URF), or `pclm-raster-back-side` (for PCLm). Default if omitted: `normal`.

| Printer Capability Value | Binding: `two-sided-long-edge` (`Tumble=0`) | Binding: `two-sided-short-edge` (`Tumble=1`) | PWG Header `CrossFeedTransform` / `FeedTransform` (Back Page) |
| :--- | :--- | :--- | :--- |
| **`normal`** / **`DM1`** | No transform | No transform | `+1` / `+1` |
| **`rotated`** / **`DM3`** | **Rotate 180°** (reverse X & reverse Y) | No transform | Long-edge: `-1` / `-1` ; Short-edge: `+1` / `+1` |
| **`flipped`** / **`DM2`** | **Flip Y vertically** (top↔bottom scanlines) | **Flip X horizontally** (left↔right pixels) | Long-edge: `+1` / `-1` ; Short-edge: `-1` / `+1` |
| **`manual-tumble`** / **`DM4`** | No transform | **Rotate 180°** (reverse X & reverse Y) | Long-edge: `+1` / `+1` ; Short-edge: `-1` / `-1` |

*(Note: Verify Portrait vs Landscape coordinate axis convention carefully: `CrossFeed` is always the horizontal scanline X-axis of the raster bitmap, and `Feed` is always the vertical Y-axis along the paper feed path!)*

##### 2. Guided Manual Duplex (Simplex-Only Printers)

When `sides-supported` contains only `one-sided` (or user selects Manual Duplex), run a deterministic **Two-Pass Wizard** stored in the WAL checkpoint:

Let total logical pages after N-up be $N$.
- **Case A: Face-Down Output Tray (90%+ of lasers & modern front-loading inkjets like HP Smart Tank / Canon / Epson):**
  - **Pass 1:** Print **odd pages in forward order**: `1, 3, 5, ..., 2k-1` (`sides = one-sided`).
  - **Pause & Interactive Prompt:**
    - If $N$ is **odd**: Instruct user *"Remove the last printed sheet (Page $N$) and set it aside — it is already complete."*
    - Show exact flip illustration for **Long-Edge** (flip stack like a book page, keeping top edge at top) vs **Short-Edge** (flip stack top-to-bottom), and re-insert into input tray.
    - User clicks **"Continue Pass 2"** → runs fresh pre-flight health check (ensures paper is actually loaded!).
  - **Pass 2:** Print **even pages** in order matching tray pickup (for standard bottom-cassette U-turn feed: **forward order** `2, 4, 6, ...`; for rear straight-path feed: **reverse order** `2m, ..., 4, 2` — expose a 1-time printer tray-path test sheet so users never guess!).
- **Case B: Face-Up Output Tray:** Reverse Pass 1 order (`odd` descending) so the stack naturally sits in order for Pass 2 without manual reshuffling.

---

### 4.7 Incoming Print Streams (Minimal-Dependency Handling)

| Incoming Format | Source on Windows 11 / CLI / Local IPP | Strategy (Zero External Ghostscript/Poppler Install!) |
| :--- | :--- | :--- |
| **`application/pdf`** | Chrome/Edge/Acrobat, CLI, direct file drop | Render pages natively via Windows WinRT `Windows.Data.Pdf` (or embedded single-binary PDF engine); pass-through directly only when eligible (§4.5A) |
| **`application/oxps` / `application/vnd.ms-xpsdocument`** | **Native Windows Print Spooler (v4 / XPSDrv)** | Native Windows `XpsPrint` / `IXpsOMObjectFactory` + Direct2D/WIC rasterization into sRGB page bitmaps (built into Windows 11, zero external DLLs!) |
| **`image/pwg-raster` / `image/urf`** | **Microsoft IPP Class Driver** targeting our local loopback IPP server! | **Direct decode/re-encode or pass-through!** Trivial ~200-line PackBits decoder/encoder; zero external dependencies. Allows applying our N-up / Grayscale / Duplex transforms even to streams produced by Windows' built-in IPP Class Driver! |
| **`image/png`, `image/jpeg`, `image/bmp`, `image/tiff`** | Direct image print / Photo apps | Standard library / WIC image decoder → Imposition Engine |
| **`text/plain` (UTF-8)** | CLI / quick notes | Built-in lightweight monospace/proportional page layout (margin, word-wrap, pagination) → Raster/PDF |
| **`application/postscript`** | Legacy PS-only apps (rare on Win11) | Detect `%!PS-Adobe` magic: pass through if printer supports `application/postscript`; otherwise cleanly report requirement or delegate to optional user-installed Ghostscript if present |

---

## 5. Real-World Firmware Quirks & Edge-Case Compendium

Production IPP clients fail on consumer hardware because firmware teams cut corners on HTTP/1.1, TLS, and RFC 8011 edge cases. OpenPrinterDriver builds these mitigations directly into its HTTP/IPP transport layer:

| # | Quirk / Failure Mode | Affected Printers | Exact Root Cause | Mandatory Mitigation |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **HTTP `Transfer-Encoding: chunked` Stalls & Byte Re-Chunking** | HP (Smart Tank, ENVY, OfficeJet, LaserJet), Brother | Embedded HTTP parsers hang on small/empty chunks, fail to detect `0\r\n\r\n` EOF cleanly, or reject chunked `Send-Document` bodies | Because we spool rendered raster output to disk first, **always send a fixed `Content-Length` header** instead of `Transfer-Encoding: chunked`! Only fall back to chunked if streaming > 256 MiB, with 32–64 KiB aligned chunks. |
| **2** | **`Expect: 100-continue` Deadlock** | HP, Canon, Epson, Pantum | HTTP libraries auto-inject `Expect: 100-continue` on large POST bodies; printer ignores it or replies `200 OK` / `417 Expectation Failed`, causing client to wait indefinitely | **Disable `Expect: 100-continue`** on IPP POST requests (or cap wait strictly at 1000 ms before streaming body). |
| **3** | **HTTP Keep-Alive Desynchronization** | HP (especially over Wi-Fi / ipp-usb), Canon | Printer silently closes idle keep-alive socket without FIN, or leaves trailing bytes in receive buffer across consecutive `Create-Job` → `Send-Document` calls | Send **`Connection: close`** on job submission POSTs (tiny overhead of 1 LAN TCP handshake ~1 ms vs eliminating an entire class of mid-job hangs!). |
| **4** | **`Create-Job` Unsupported (`0x0501`)** | Early IPP 1.1 / older AirPrint printers (2012–2015) | Firmware only implements `Print-Job` (0x0002), returning `server-error-operation-not-supported` for `Create-Job` (0x0005) | Check `operations-supported` in `Get-Printer-Attributes` (look for `0x0005` + `0x0006`); if absent or rejected with `0x0501`, seamlessly downgrade to single-request **`Print-Job`**. |
| **5** | **`document-format-supported` Traps & Strict Capability Checks** | All vendors (especially HP, Canon, Brother) | (a) Printer advertises `application/octet-stream` as auto-sense, causing naive clients to omit explicit MIME type and fail.<br>(b) Printer rejects `pwg-raster` with `client-error-document-format-error` if `HWResolution` or `ColorSpace` (`black_1`) is not an **exact** match to `pwg-raster-document-resolution-supported` / `pwg-raster-document-type-supported`. | Always send the **exact** concrete MIME type (`image/pwg-raster`, `image/urf`, `application/PCLm`) in `document-format`, NEVER `application/octet-stream` for IPP raster. Strictly intersect DPI, ColorSpace, and strip height against the printer's advertised arrays before encoding. |
| **6** | **IPPS Self-Signed Certs, CN/SAN Mismatch & Expired Factory Certs** | Nearly ALL consumer printers (HP, Canon, Epson, Brother) | Factory certs are self-signed, often issued to `HPxxxxxx.local` or `NPIxxxxxx` without the dynamic DHCP IP in SAN, and sometimes pre-dated or expired (e.g., valid 2018–2023) | Implement **TOFU (Trust-On-First-Use) SPKI SHA-256 pinning** tied to `printer_uuid` (ignoring CA chain & IP-literal SAN mismatch on RFC1918 LAN, while **alerting/blocking** if the pinned SPKI unexpectedly changes on a known printer!). Allow TLS 1.2 without Extended Master Secret (EMS) for older firmware; if TLS handshake fails with protocol/cipher alert (`alert 40/70`), offer explicit user-visible fallback to `ipp://` on the same LAN. |
| **7** | **IPP Wire Encoding & Version Negotiation** | Older IPP 1.1 vs IPP 2.0 devices | Sending IPP version `2.0` (`0x02 0x00`) to a legacy IPP 1.1 printer returns `server-error-version-not-supported` (`0x0503`) | Probe `Get-Printer-Attributes` with **`2.0`** first; on `0x0503` immediately retry with **`1.1`** (`0x01 0x01`) and cache `ipp_version` from `ipp-versions-supported`. Always encode `attributes-charset` (`utf-8`) FIRST, `attributes-natural-language` (`en`) SECOND, and `printer-uri` THIRD (strict RFC 8011 §4.1.4 ordering — many printers reject out-of-order operation attributes!). |
| **8** | **Wrong `printer-uri` Scheme inside IPP Body** | Canon, Epson, Brother, Xerox | Sending `http://...` inside the IPP binary `printer-uri` attribute over an `ipp://` or `ipps://` transport triggers `client-error-bad-request` on strict parsers | Always format the IPP operation attribute `printer-uri` with scheme **`ipps://`** (for TLS) or **`ipp://`** (for plaintext), matching the transport, using the exact `rp` path from mDNS (e.g., `ipps://192.168.1.42:443/ipp/print`). |
| **9** | **Multiple IPP Resource Paths** | Brother, HP, Canon, Lexmark | Printers without mDNS (found via WSD/subnet probe) don't reveal `rp` automatically | Probe well-known resource paths in exact order: `/ipp/print` → `/ipp/port1` → `/ipp` → `/printer` → `/printers/lp` → `/` (stop on first HTTP 200 valid IPP response). |
| **10** | **Duplex Back-Side Upside Down / Missing Last Sheet** | Epson, Canon, Brother, HP | Ignoring `pwg-raster-document-sheet-back` (`rotated`/`flipped`) or omitting trailing blank page on odd-page duplex raster jobs | Always apply the §4.6C transform matrix on even pages AND pad odd-page duplex raster jobs with 1 blank white page. |
| **11** | **Color Inkjet Printing Grayscale with C+M+Y Dye** | HP Smart Tank, Canon PIXMA, Epson EcoTank | Sending `srgb_8` with `R=G=B` gray pixels without `print-color-mode=monochrome` causes firmware to mix expensive C+M+Y dye ink | Emit `sgray_8` (`sGray`) AND explicitly include IPP job attribute `print-color-mode = monochrome` (verified against `print-color-mode-supported`). |
| **12** | **Duplicate `copies` Multiplication** | AirPrint / IPP Everywhere printers | Setting BOTH IPP `copies = 3` AND raster header `NumCopies = 3` (or pre-duplicating pages) causes $3 \times 3 = 9$ copies! | Check `copies-supported` (and `CP` in `urf-supported`). If `copies-supported` upper bound `< requested` (e.g., `1-1` / `CP1`) OR when `collation` is unsupported, unroll copies in software and set IPP `copies = 1` + raster `NumCopies = 1`. Otherwise send IPP `copies = N` and set raster `NumCopies = 1`. |

---

## 6. Verification Checklist for In-Process Mock Printer Harness

To test every protocol path, wire byte, and resilience transition deterministically without touching physical LAN printers, the implementation test suite should include an **in-process Mock Network Printer Simulator** verifying:

1. **Wire-Format Conformance Tests:**
   - **PWG Raster (`image/pwg-raster`):** Validate magic `"RaS2"`, exact 1796-byte header offsets (especially `Duplex@272`, `HWResolution@276`, `Tumble@368`, `Width@372`, `Height@376`, `BitsPerColor@384`, `BitsPerPixel@388`, `BytesPerLine@392`, `ColorOrder@396==0`, `ColorSpace@400`, `NumColors@420`, `TotalPageCount@452`, `CrossFeedTransform@456`, `FeedTransform@460`, `PrintQuality@484`, `PageSizeName@1732`), round-trip PackBits decode for `srgb_8`, `sgray_8`, and `black_1` (verifying `black_1` bit polarity `0=white, 1=black` and zero emission of `0x80`).
   - **Apple Raster (`image/urf`):** Validate `"UNIRAST\0"` + page count + 32-byte header offsets (`+0..+31`) + round-trip PackBits decode (including `0x80` handling).
   - **PCLm (`application/PCLm`):** Validate `%PDF-1.7\n%PCLm 1.0\n`, strip heights matching `pclm-strip-height-supported`, valid PDF `xref`, and lossless `FlateDecode` / `DCTDecode` extraction.
   - **Legacy PCL 5e + PJL:** Validate PJL envelope, Mode 2 TIFF PackBits raster rows, and RFC 1179 LPR control/data ACK sequence.
2. **Document Pipeline Tests:**
   - N-up `1/2/4/6/9/16` pixel geometry, auto-rotation, margins, and border alignment.
   - Color → BT.709 Grayscale (`print-color-mode=monochrome`) → 1-bit B&W (text threshold vs serpentine Floyd-Steinberg vs Bayer).
   - Duplex sheet-back pixel verification for all 4 modes (`normal`, `rotated`, `flipped`, `manual-tumble`) across both `two-sided-long-edge` and `two-sided-short-edge`, plus odd-page blank padding and Guided Manual Duplex 2-pass sequence.
3. **Resilience & Rebinding Chaos Tests:**
   - Simulate **DHCP IP change + port shift (`631 → 443`)** mid-idle and mid-queue → verify zero-loss rebind via `printer-uuid` / `MAC` / `serial`.
   - Simulate **IP collision** (different `printer-uuid` at old IP) → verify pre-flight aborts safely and never leaks pages to wrong printer.
   - Simulate **Wi-Fi Deep Sleep** (4.5s delayed TCP accept + `sleep` reason) → verify `Sleeping (Wakeable)` state and automatic wake without false `Offline`.
   - Simulate **mid-stream TCP drop during `Send-Document`** → verify `Get-Job-Attributes` reconciliation prevents duplicate prints and resumes accurately.
   - Simulate **HP Firmware Quirks** (reject chunked transfer, drop `Expect: 100-continue`, self-signed IPPS cert with mismatched CN, `Create-Job` returning `0x0501`, `printer-state=stopped` + `media-empty-error` → recovery).

---

## References & Authoritative Specifications

- **RFC 8010 / RFC 8011:** Internet Printing Protocol/1.1 — Encoding and Transport / Model and Semantics (obsoletes RFC 2910/2911)
- **RFC 7472:** Internet Printing Protocol (IPP) over HTTPS Transport Binding and the `'ipps'` URI Scheme
- **PWG 5100.12:** IPP Version 2.0, 2.1, and 2.2
- **PWG 5100.13:** IPP Driver Replacement Extensions v2.0 / Job and Printer Extensions – Set 3 (`printer-supply`, `media-col-ready`, `printer-state-reasons`)
- **PWG 5100.14:** IPP Everywhere v1.0 / v1.1 (mDNS TXT keys, mandatory formats, self-certification baseline)
- **PWG 5102.4-2012:** PWG Raster Format (1796-byte page header, color spaces, PackBits RLE, `pwg-raster-document-sheet-back`)
- **PWG 5101.1:** Media Standardized Names v2.0 (`na_letter_8.5x11in`, `iso_a4_210x297mm`)
- **Wi-Fi Alliance / Mopria PCLm Specification:** `application/PCLm` PDF-1.7 strip raster subset & IPP `pclm-*` attributes
- **Apple Bonjour Printing Specification & AirPrint / UNIRAST (`image/urf`):** DNS-SD TXT keys (`UUID`, `pdl`, `rp`, `ty`, `URF`, `mac`, `usb_MDL`) & 32-byte URF page header
- **RFC 6762 / RFC 6763:** Multicast DNS (mDNS) and DNS-Based Service Discovery (DNS-SD)
- **OASIS WS-Discovery 1.1 & DPWS:** UDP 3702 SOAP `Probe` / `ProbeMatches` (`wprt:PrintDeviceType`, `wsdp:Device`)
- **RFC 3805 (Printer-MIB v2) & RFC 2790 (Host-Resources-MIB):** SNMP status, serial, supplies, and alert OIDs
- **RFC 1179:** Line Printer Daemon Protocol (LPR/LPD, TCP port 515)
