# OpenPrinterDriver

A fault-tolerant, zero-trouble universal network printer driver for Windows 10/11, macOS, and Linux (`amd64` and `arm64`).

## Why OpenPrinterDriver Exists (The Problem)

> "Recently I have encountered a very frustrating printer driver problem: Windows and the HP Printer Driver show the printer is ready, but nothing can be printed. Current printer drivers available to the general public for home and non-professional printers are fragile and not fault-tolerant. OpenPrinterDriver is designed to be a universal printer driver that is fault-tolerant, resilient to IP and port changes, always available when connected to the network, works with most consumer printers, supports colour/grayscale/B&W, single/double-sided printing, and multiple pages per sheet, and will never create trouble for the user."

### Why Windows and Vendor Drivers Falsely Show "Ready"

Most consumer Wi-Fi printers on Windows get installed onto a `WSD-<uuid>` port (`APMon.dll`) paired with a vendor V4 driver. That port stores a UUID instead of a direct address and depends on multicast WS-Discovery (`fdPHost` / `FDResPub`) to find the printer's current IP. When your router rotates DHCP leases, drops multicast across Wi-Fi bands, switches the network profile to Public, or the printer enters deep sleep, WSD loses contact and the vendor driver's Bidi event subscription expires silently. Windows keeps displaying the last cached status ("Ready"), while new print jobs stall in the spooler or vanish without printing.

OpenPrinterDriver removes WSD and brittle vendor drivers from the printing path.

## Project Goals & Print Features

OpenPrinterDriver works from any desktop app (`Ctrl+P` / `Cmd+P` in browsers, Word, PDF readers, Notepad, Photos) as well as a local tray and Web UI:

- **Color Modes:** Full color, grayscale, and crisp 1-bit black & white (dithered).
- **Duplex Printing:** Simplex (single-sided), hardware duplex (flip on long edge / short edge), and guided manual duplex for single-sided printers.
- **Multi-Page per Sheet (N-up):** 1, 2, 4, 6, 9, and 16 pages per sheet with double-imposition guards so neither the OS nor the printer shrinks pages twice.
- **Layout & Job Control:** Fit/fill/none scaling, page ranges, copies, collation, paper sizes, and draft/normal/high quality.
- **Resilient Discovery & Delivery:** Tracks printers by hardware identity (UUID, serial, MAC, mDNS instance), not by ephemeral IP. Automatically recovers from DHCP IP changes, port changes, and Wi-Fi sleep without recreating OS print queues.
- **Truthful Live Status:** Maps real device health directly into OS print spooler states (Ready, Offline, Out of Paper, Paper Jam, Door Open, Low Ink/Toner). If a printer is unreachable, the OS truthfully shows it as Offline instead of pretending it is Ready.
- **Broad Consumer Printer Coverage:** Targets IPP Everywhere / Mopria / AirPrint printers first (PDF, PWG Raster, Apple URF, PCLm), with clean fallback paths for older RAW 9100 and LPR/LPD (TCP 515) network printers.

## Multi-Platform Support

OpenPrinterDriver compiles as a single static `CGO_ENABLED=0` Go 1.27 binary across all major desktop operating systems and architectures:

| Platform | Architectures | Native OS Queue Integration | Background Service | Spool Protection |
| :--- | :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | `amd64`, `arm64` | Inbox signed `Microsoft IPP Class Driver` (`Add-Printer -IppURL`) + read-only WSD diagnostic | Windows Service (`NT AUTHORITY\LocalService`) / Startup | Explicit-SID DACLs + AES-256-GCM |
| **macOS** | `amd64`, `arm64` | Native CUPS driverless (`lpadmin -m everywhere`) | `launchd` user LaunchAgent | `0700` / `0600` POSIX perms + AES-256-GCM |
| **Linux** | `amd64`, `arm64` | Native CUPS driverless (`lpadmin -m everywhere`) | `systemd --user` unit | `0700` / `0600` POSIX perms + AES-256-GCM |

## Easy Install & Zero-Install Portable Mode

- **Zero-Install Portable Mode (No Admin Required):** Run `openprinterd run --open-ui` on Windows, macOS, or Linux to discover LAN printers, check real printer health, diagnose broken WSD queues, and print directly from the local Web UI with zero system changes and zero elevation.
- **One-Command Native OS Queue Setup:** Run `openprinterd install` (or `scripts/install.ps1` on Windows / `scripts/install.sh` on macOS and Linux) to register the background service and native OS IPP queues idempotently.
- **Zero-Friction Uninstall:** Run `openprinterd uninstall` (or `scripts/uninstall.ps1` / `scripts/uninstall.sh`) to remove only the queues and service created by OpenPrinterDriver, wiping temporary spool data and leaving zero system leftovers.

## Zero-Trouble Guarantee

- **Zero unsigned kernel drivers:** No `.sys` binaries, no `.inf` driver packages, no custom spooler DLLs, no external Ghostscript or Poppler installs.
- **No security compromises:** Never asks you to disable Secure Boot or Driver Signature Enforcement (DSE).
- **Windows Protected Print Mode (WPP) compatible:** Uses Microsoft's inbox signed `Microsoft IPP Class Driver`, staying compatible with both Windows Ready Print (default in 2026) and strict Windows Protected Print Mode.
- **Non-destructive by default:** Never modifies, disables, or removes your existing OS printers, ports, or vendor drivers. OpenPrinterDriver queues install side-by-side and include a read-only WSD diagnostic check.
- **Clean uninstall:** Tracks only OpenPrinterDriver-owned queues and removes them cleanly with zero DriverStore or CUPS residue.

## Architecture Overview

OpenPrinterDriver runs as a single static **Go 1.27** (`CGO_ENABLED=0`) user-mode binary with minimal dependencies:

```text
Any Desktop App (Ctrl+P / Cmd+P)
        |
        v
OS Print Spooler + Native Inbox Driverless IPP Stack
(Windows: Microsoft IPP Class Driver | macOS & Linux: CUPS everywhere)
        |
        |  Fixed loopback URL: http://127.0.0.1:16310/ipp/printers/<stable-id>
        v
+-------------------------------------------------------------------+
| OpenPrinterDriver Daemon (Go 1.27, Least-Privilege User/Service)  |
|                                                                   |
|  [IPP Loopback Port]  <-- Isolated from -->  [Local Web UI Port]  |
|   - Rejects browser headers                   - Host allowlist    |
|   - Requires application/ipp                  - CSRF / zero CORS  |
|   - Per-printer dynamic PDL                   - Token auth        |
|                                                                   |
|  [Encrypted Ephemeral Spool]  (AES-256-GCM, restricted ACLs)      |
|  [Transform Pipeline]         (Color/Gray/B&W, N-up, Duplex)      |
|  [Identity Discovery Engine]  (mDNS, WS-Discovery, SNMP, ARP)     |
|  [Health & Retry Scheduler]   (Wake retries, truthful IPP state)  |
+-------------------------------------------------------------------+
        |
        |  IPPS (TOFU cert pinning) / IPP / RAW 9100 / LPR 515
        v
Physical Consumer Network Printer (HP, Canon, Epson, Brother, ...)
```

Key design choices:

- **Local IPP Everywhere Loopback Proxy:** Each physical printer gets a permanent loopback IPP URL (`127.0.0.1:16310`). The OS talks only to localhost, while the daemon handles Wi-Fi drops, IP rotation, wake retries, and PDL translation.
- **Native OS Rendering:** Uses the OS's built-in IPP raster/PDF rendering (on Windows, inbox `PWGRRenderFilter.dll` and `PDFRenderFilter.dll`) for native font fidelity without shipping heavy third-party render engines.
- **Identity-Based Multi-Signal Discovery:** Combines mDNS/DNS-SD, WS-Discovery, SNMP Printer-MIB, and OS ARP tables to re-bind printers automatically when DHCP assigns a new IP.
- **Hardened Localhost & Spool Security:**
  - Dual-port `127.0.0.1`-only isolation separates the IPP endpoint from the local Web UI/API, blocking DNS rebinding, CSRF, and SSRF attacks.
  - Print jobs on disk are encrypted with per-job ephemeral AES-256-GCM keys inside a restricted-ACL spool directory, giving immediate cryptographic erasure upon job completion or cancellation.
  - OS helper commands use direct argv execution with strict allowlist validation (zero shell or PowerShell string interpolation).

## Project Status

**Current phase:** Architecture and technical research complete. Core implementation is next.

Quick Start instructions, prebuilt release binaries, and full CLI commands (`run`, `discover`, `status`, `print`, `install`, `uninstall`, `diagnose`, `service`) will be added here as implementation milestones land.

## Research & Architecture Documentation

- [01 - Windows Printing Architecture](docs/research/01-windows-architecture.md): Windows 10/11 V3/V4 deprecation and WPP timeline, WSD + HP V4 root-cause analysis, evaluation of integration paths A through E, exact `Microsoft IPP Class Driver` contract, and install/uninstall/status design.
- [02 - Protocols & Fault-Tolerant Resilience](docs/research/02-protocols-resilience.md): Multi-signal printer discovery, identity tracking across DHCP IP/port changes, downstream IPP/PDL/RAW 9100/LPR delivery, and retry/recovery mechanics.
- [03 - Tech Stack, Landscape & Security (CSO)](docs/research/03-stack-landscape-security.md): Prior-art audit, Go vs. Rust vs. .NET stack evaluation, native OS API reuse, and localhost/spool/LAN security threat model.

## Risk Statement, Disclaimer & Trademark Notice

### Warranty Disclaimer & Limitation of Liability ("AS IS")

OpenPrinterDriver is provided strictly **"AS IS"**, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF TITLE, NON-INFRINGEMENT, MERCHANTABILITY, OR FITNESS FOR A PARTICULAR PURPOSE, in accordance with Sections 7 and 8 of the [Apache License, Version 2.0](LICENSE).

In no event shall the authors, copyright holders, or contributors be liable for any direct, indirect, incidental, special, exemplary, or consequential damages arising from the use or inability to use this software, including but not limited to printer or hardware damage, unintended paper, ink, or toner consumption, missed or delayed print jobs, data loss, local network or security misconfiguration, or third-party service interruptions.

### User Responsibility

You are solely responsible for:
- Verifying compatibility with your specific printer model and firmware before deploying in daily or critical workflows.
- Checking physical printer state (loaded paper, ink/toner levels, jams, output tray capacity) prior to unattended or multi-page printing.
- Securing your local network, firewall rules, and host access permissions.

### Clean-Room Open-Standards Notice

OpenPrinterDriver is an independent, clean-room open-source implementation built exclusively from publicly published open standards, including RFC 8010/8011 (IPP), RFC 3995/3996 (IPP Notifications), PWG 5100.14 (IPP Everywhere), PWG 5102.4 (PWG Raster), RFC 6762/6763 (mDNS/DNS-SD), RFC 1179 (LPR/LPD), and standard TCP Port 9100 network printing. It interacts with host operating systems strictly through standard public OS APIs and inbox components. It contains **zero** proprietary vendor code, **zero** reverse-engineered printer firmware, and **zero** redistributed third-party vendor drivers.

### Non-Affiliation & Trademark Disclaimer

HP, Canon, Epson, Brother, Xerox, Lexmark, Samsung, Kyocera, Pantum, Microsoft, Windows, Apple, macOS, AirPrint, Mopria, Linux, CUPS, and PWG are trademarks or registered trademarks of their respective owners. All third-party company, product, operating system, and protocol names are referenced solely for factual identification and interoperability description. OpenPrinterDriver is an independent open-source project and is not affiliated with, endorsed by, sponsored by, or officially supported by any of these organizations.

### Note on Legal Advice

The disclaimers and notices above provide standard open-source risk disclosures and attribution information; they do not constitute formal legal advice. Consult qualified legal counsel if you require formal legal guidance for commercial, regulated, or enterprise deployment.

## AI Usage Disclosure

AI coding assistants were used under human direction (`David-BOOM`) during the development of OpenPrinterDriver to assist with technical research, architecture planning, implementation, automated testing, security review, and documentation.

All code and documentation in this repository are produced clean-room against publicly published open standards (RFC and PWG specifications) and distributed under the [Apache License, Version 2.0](LICENSE). Consistent with the "AS IS" risk statement above, users should review, test, and verify behavior with their own printers and network environment before relying on it for daily or critical printing.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) for the full license text and [NOTICE](NOTICE) for attribution and third-party trademark notices.
