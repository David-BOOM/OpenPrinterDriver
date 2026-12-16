# OpenPrinterDriver

A fault-tolerant, zero-trouble universal network printer driver for Windows 10 and Windows 11.

## Why OpenPrinterDriver Exists (The Problem)

> "Recently I have encountered a very frustrating printer driver problem: Windows and the HP Printer Driver show the printer is ready, but nothing can be printed. Current printer drivers available to the general public for home and non-professional printers are fragile and not fault-tolerant. OpenPrinterDriver is designed to be a universal printer driver that is fault-tolerant, resilient to IP and port changes, always available when connected to the network, works with most consumer printers, supports colour/grayscale/B&W, single/double-sided printing, and multiple pages per sheet, and will never create trouble for the user."

### Why Windows and Vendor Drivers Falsely Show "Ready"

Most consumer Wi-Fi printers on Windows get installed onto a `WSD-<uuid>` port (`APMon.dll`) paired with a vendor V4 driver. That port stores a UUID instead of a direct address and depends on multicast WS-Discovery (`fdPHost` / `FDResPub`) to find the printer's current IP. When your router rotates DHCP leases, drops multicast across Wi-Fi bands, switches the network profile to Public, or the printer enters deep sleep, WSD loses contact and the vendor driver's Bidi event subscription expires silently. Windows keeps displaying the last cached status ("Ready"), while new print jobs stall in the spooler or vanish without printing.

OpenPrinterDriver removes WSD and brittle vendor drivers from the printing path.

## Project Goals & Print Features

OpenPrinterDriver works from any Windows app (`Ctrl+P` in browsers, Word, PDF readers, Notepad, Photos) as well as a local tray and Web UI:

- **Color Modes:** Full color, grayscale, and crisp 1-bit black & white (dithered).
- **Duplex Printing:** Simplex (single-sided), hardware duplex (flip on long edge / short edge), and guided manual duplex for single-sided printers.
- **Multi-Page per Sheet (N-up):** 1, 2, 4, 6, 9, and 16 pages per sheet with double-imposition guards so neither Windows nor the printer shrinks pages twice.
- **Layout & Job Control:** Fit/fill/none scaling, page ranges, copies, collation, paper sizes, and draft/normal/high quality.
- **Resilient Discovery & Delivery:** Tracks printers by hardware identity (UUID, serial, MAC, mDNS instance), not by ephemeral IP. Automatically recovers from DHCP IP changes, port changes, and Wi-Fi sleep without recreating Windows queues.
- **Truthful Live Status:** Maps real device health directly into Windows Print Spooler states (Ready, Offline, Out of Paper, Paper Jam, Door Open, Low Ink/Toner). If a printer is unreachable, Windows truthfully shows it as Offline instead of pretending it is Ready.
- **Broad Consumer Printer Coverage:** Targets IPP Everywhere / Mopria / AirPrint printers first (PDF, PWG Raster, Apple URF, PCLm), with clean fallback paths for older RAW 9100 network printers.

## Zero-Trouble Guarantee

- **Zero unsigned kernel drivers:** No `.sys` binaries, no `.inf` driver packages, no custom spooler DLLs.
- **No security compromises:** Never asks you to disable Secure Boot or Driver Signature Enforcement (DSE).
- **Windows Protected Print Mode (WPP) compatible:** Uses Microsoft's inbox signed `Microsoft IPP Class Driver`, staying compatible with both Windows Ready Print (default in 2026) and strict Windows Protected Print Mode.
- **Non-destructive by default:** Never modifies, disables, or removes your existing Windows printers, ports, or vendor drivers. OpenPrinterDriver queues install side-by-side and include a read-only WSD diagnostic check.
- **Clean one-click uninstall:** Removes only the printer queues created by OpenPrinterDriver, stops its service, and wipes temporary spool files with zero DriverStore leftovers.

## Architecture Overview

OpenPrinterDriver runs as a single static **Go 1.27** (`CGO_ENABLED=0`) user-mode binary with minimal dependencies and no external runtime installs (no Ghostscript, Poppler, or Python required):

```text
Any Windows App (Ctrl+P)
        |
        v
Windows Print Spooler + Inbox Signed "Microsoft IPP Class Driver"
(Native PDFRenderFilter.dll / PWGRRenderFilter.dll)
        |
        |  Fixed loopback URL: http://127.0.0.1:<port>/ipp/printers/<stable-id>
        v
+-------------------------------------------------------------------+
| OpenPrinterDriver Daemon (Go 1.27, NT AUTHORITY\LocalService)     |
|                                                                   |
|  [IPP Loopback Port]  <-- Isolated from -->  [Local Web UI Port]  |
|   - Rejects browser headers                   - Host allowlist    |
|   - Requires application/ipp                  - CSRF / zero CORS  |
|   - Per-printer dynamic PDL                   - Token auth        |
|                                                                   |
|  [Encrypted Ephemeral Spool]  (AES-256-GCM, restricted DACL)      |
|  [Transform Pipeline]         (Color/Gray/B&W, N-up, Duplex)      |
|  [Identity Discovery Engine]  (mDNS, Windows dnsapi, ARP/MAC)     |
|  [Health & Retry Scheduler]   (Wake retries, truthful IPP state)  |
+-------------------------------------------------------------------+
        |
        |  IPP / IPPS (TOFU cert pinning) / RAW 9100
        v
Physical Consumer Network Printer (HP, Canon, Epson, Brother, ...)
```

Key design choices:

- **Local IPP Everywhere Loopback Proxy:** Each physical printer gets a permanent loopback IPP URL registered via `Add-Printer -IppURL`. Windows talks only to `127.0.0.1`, while the daemon handles Wi-Fi flakiness, IP rotation, wake retries, and PDL translation.
- **Native Windows Rendering:** Uses Windows' built-in `PDFRenderFilter.dll` (for PDF-capable printers) and `PWGRRenderFilter.dll` (for raster-only and legacy printers) so documents render with native Windows font fidelity and zero heavy third-party render dependencies.
- **Identity-Based Multi-Signal Discovery:** Combines mDNS/DNS-SD, Windows `dnsapi.dll` service browsing, and MAC/UUID/SNMP checks to re-bind printers automatically when DHCP assigns a new IP.
- **Hardened Localhost & Spool Security:**
  - Dual-port `127.0.0.1`-only isolation separates the IPP endpoint from the local Web UI/API, blocking DNS rebinding, CSRF, and SSRF attacks.
  - Print jobs on disk are encrypted with per-job ephemeral AES-256-GCM keys inside a restricted-DACL spool directory, giving immediate cryptographic erasure upon job completion or cancellation.
  - Runs as least-privilege `NT AUTHORITY\LocalService` (never `LocalSystem`).

## Project Status

**Current phase:** Architecture and technical research complete. Core implementation is next.

Quick Start instructions, prebuilt releases, and CLI commands (`service`, `tray`, `run`, `diagnose`, `install`, `uninstall`) will be added here as implementation milestones land.

## Research & Architecture Documentation

- [01 - Windows Printing Architecture](docs/research/01-windows-architecture.md): Windows 10/11 V3/V4 deprecation and WPP timeline, WSD + HP V4 root-cause analysis, evaluation of integration paths A through E, exact `Microsoft IPP Class Driver` contract, and install/uninstall/status design.
- [02 - Protocols & Fault-Tolerant Resilience](docs/research/02-protocols-resilience.md): Multi-signal printer discovery, identity tracking across DHCP IP/port changes, downstream IPP/PDL/RAW 9100 delivery, and retry/recovery mechanics.
- [03 - Tech Stack, Landscape & Security (CSO)](docs/research/03-stack-landscape-security.md): Prior-art audit, Go vs. Rust vs. .NET stack evaluation, native Windows API reuse, and localhost/spool/LAN security threat model.
