# OpenPrinterDriver

A fault-tolerant, zero-trouble universal network printer driver for Windows 10/11, macOS, and Linux (`amd64` and `arm64`).

## Why OpenPrinterDriver Exists (The Problem)

> "Recently I have encountered a very frustrating printer driver problem: Windows and the HP Printer Driver show the printer is ready, but nothing can be printed. Current printer drivers available to the general public for home and non-professional printers are fragile and not fault-tolerant. OpenPrinterDriver is designed to be a universal printer driver that is fault-tolerant, resilient to IP and port changes, always available when connected to the network, works with most consumer printers, supports colour/grayscale/B&W, single/double-sided printing, and multiple pages per sheet, and will never create trouble for the user."

### Why Windows and Vendor Drivers Falsely Show "Ready"

Most consumer Wi-Fi printers on Windows get installed onto a `WSD-<uuid>` port (`APMon.dll`) paired with a vendor V4 driver. That port stores a UUID instead of a direct address and depends on multicast WS-Discovery (`fdPHost` / `FDResPub`) to find the printer's current IP. When your router rotates DHCP leases, drops multicast across Wi-Fi bands, switches the network profile to Public, or the printer enters deep sleep, WSD loses contact and the vendor driver's Bidi event subscription expires silently. Windows keeps displaying the last cached status ("Ready"), while new print jobs stall in the spooler or vanish without printing.

OpenPrinterDriver removes WSD and brittle vendor drivers from the printing path.

## Project Status

**Current release: v0.1.0 Implemented & Verified** (verified on commit `39bd11f`, `go1.27.0`).

| Metric | Verified Result |
| :--- | :--- |
| **Go packages** | 14 packages (`cmd/openprinterd` + 13 `internal/*` packages) |
| **Automated tests** | **254 PASS**, 0 FAIL, 0 SKIP (126 top-level + 128 subtests) |
| **Native Go fuzzing** | 5 fuzz targets, **8,257,654 cumulative execs** (>8.25M), 0 failures |
| **Static binaries (`CGO_ENABLED=0`)** | 6 targets (`windows`/`darwin`/`linux` x `amd64`/`arm64`), **9.69-11.10 MB** |
| **External dependencies** | 3 direct BSD modules (`goipp`, `gosnmp`, `golang.org/x/sys`), zero `// indirect` |
| **CSO security audit & recheck** | `CSO-01`..`06` (6/6) and `DiD #1`..`#10` (10/10) CLOSED, **0 open findings** |

## Quick Start (Zero-Install Portable Mode & Native UI Default)

OpenPrinterDriver ships as a single static `CGO_ENABLED=0` binary. Launching `openprinterd` with no arguments opens the **Native Desktop UI** directly with zero admin elevation, zero browser window, and **port `16311` closed by default**.

### Option A: Download a Prebuilt Release (Fastest, No Go Needed)

Download the archive for your OS and CPU architecture from [GitHub Releases](https://github.com/David-BOOM/OpenPrinterDriver/releases/latest):

| OS / Architecture | Release Archive |
| :--- | :--- |
| **Windows 10 / 11 (x64)** | `openprinterd-v0.1.0-windows-amd64.zip` |
| **Windows 11 (ARM64)** | `openprinterd-v0.1.0-windows-arm64.zip` |
| **macOS (Apple Silicon / M-series)** | `openprinterd-v0.1.0-darwin-arm64.tar.gz` |
| **macOS (Intel)** | `openprinterd-v0.1.0-darwin-amd64.tar.gz` |
| **Linux (x64)** | `openprinterd-v0.1.0-linux-amd64.tar.gz` |
| **Linux (ARM64)** | `openprinterd-v0.1.0-linux-arm64.tar.gz` |
| **Checksums** | `SHA256SUMS.txt` |

Verify the download checksum (optional, recommended):

```powershell
# Windows (PowerShell)
Get-FileHash .\openprinterd-v0.1.0-windows-amd64.zip -Algorithm SHA256
```

```sh
# macOS / Linux
sha256sum -c --ignore-missing SHA256SUMS.txt
# (or on macOS without coreutils: shasum -a 256 -c SHA256SUMS.txt)
```

Unpack and run immediately (zero admin needed for portable mode):

```powershell
# Windows (PowerShell)
Expand-Archive .\openprinterd-v0.1.0-windows-amd64.zip -DestinationPath .
cd .\openprinterd-v0.1.0-windows-amd64
.\openprinterd.exe
# Optional: install background service (elevated PowerShell)
.\install.ps1
```

```sh
# macOS / Linux
tar -xzf openprinterd-v0.1.0-<os>-<arch>.tar.gz
cd openprinterd-v0.1.0-<os>-<arch>
./openprinterd
# Optional: install user LaunchAgent (macOS) or systemd --user unit (Linux)
./install.sh
```

> **Note on unsigned open-source binaries:** Prebuilt binaries are not yet commercially code-signed. On Windows SmartScreen, click **More info** -> **Run anyway** after checking `SHA256SUMS.txt`. On macOS Gatekeeper, clear the quarantine attribute with `xattr -dr com.apple.quarantine ./openprinterd` after verifying the checksum.

### Option B: Build from Source

Prerequisites: **Go 1.27+** (no C compiler or CGO needed).

```sh
git clone https://github.com/David-BOOM/OpenPrinterDriver.git
cd OpenPrinterDriver
```

Windows (PowerShell):

```powershell
$env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o openprinterd.exe ./cmd/openprinterd
```

macOS / Linux:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o openprinterd ./cmd/openprinterd
```

### 2. Launch the Native Desktop UI (Default)

No installation, no Administrator/root rights, and no Web UI port opened:

```powershell
# Windows: launch Native Desktop UI directly (Win32 / tray / TUI fallback)
.\openprinterd.exe

# Test end-to-end without a physical printer (in-process HP Smart Tank mock)
.\openprinterd.exe --mock-printer
```

```sh
# macOS / Linux: launch Native Desktop UI (Cocoa JXA on macOS, dialogs + TUI on Linux)
./openprinterd

# Test end-to-end without a physical printer
./openprinterd --mock-printer
```

### 3. Optional Opt-In Web UI

TCP port `127.0.0.1:16311` is **disabled by default** so default desktop runs expose zero localhost HTTP UI surface. Enable it explicitly only when you want a browser UI:

```sh
openprinterd run --web-ui --open-ui
```

When enabled, the Web UI requires a 256-bit Bearer token (stored in an ACL-protected `api.token` file) or a single-use 60-second `/auth/redeem` URL that sets an `HttpOnly; SameSite=Strict` cookie.

## Project Goals & Print Features

OpenPrinterDriver works from any desktop app (`Ctrl+P` / `Cmd+P` in browsers, Word, PDF readers, Notepad, Photos), the Native Desktop UI/tray, the CLI, or the opt-in Web UI:

- **Color Modes:** Full color, grayscale (forces `print-color-mode=monochrome` so pigment black is used instead of C+M+Y dye), and 1-bit black & white (text threshold, Floyd-Steinberg photo dithering, or ordered Bayer dithering).
- **Duplex Printing:** Simplex (single-sided), hardware duplex (long-edge / short-edge with back-side rotation handling), and guided manual duplex for single-sided printers.
- **Multi-Page per Sheet (N-up):** 1, 2, 4, 6, 9, and 16 pages per sheet with optional borders and double-imposition guards so neither the OS nor the printer shrinks pages twice.
- **Layout & Job Control:** Scaling, page ranges, copies (with software unrolling when firmware caps `copies-supported`), collation, paper sizes, and draft/normal/high quality.
- **Resilient Discovery & Delivery:** Tracks printers through a 6-tier Identity Graph (UUID, serial, MAC, WSD UUID, TLS SPKI pin, unambiguous soft key), not ephemeral IPs. Automatically recovers from DHCP IP drift, port changes, and Wi-Fi sleep without recreating OS print queues.
- **Truthful Live Status:** Maps real device health directly into OS print spooler states (Ready, Sleeping, Busy, Attention/Paper/Jam/Door/Ink, Offline, Security-Paused). If a printer is unreachable, the OS shows it as Offline instead of pretending it is Ready.
- **Broad Consumer Printer Coverage:** Targets IPP Everywhere / Mopria / AirPrint printers first (PDF, PWG Raster, Apple URF, PCLm), with clean fallback paths for older PCL5e, RAW 9100, and LPR/LPD (TCP 515) network printers.

## Multi-Platform Support

All 6 targets compile with `CGO_ENABLED=0 -trimpath -ldflags="-s -w"`:

| Platform | Target | Binary Size | Native OS Queue Integration | Background Service | Local IPC & Spool Protection |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Windows 10 / 11** | `amd64` / `arm64` | 11.10 MB / 10.00 MB | Inbox signed `Microsoft IPP Class Driver` (`Add-Printer -IppURL`) + read-only WSD diagnostic | Windows Service (`NT AUTHORITY\LocalService`) | SID-scoped Named Pipe DACL + explicit-SID file DACLs + AES-256-GCM |
| **macOS** | `amd64` / `arm64` | 10.74 MB / 9.87 MB | Native CUPS driverless (`lpadmin -m everywhere`) | `launchd` user LaunchAgent | Unix socket (`0700`/`0600`, `LOCAL_PEERCRED`) + AES-256-GCM |
| **Linux** | `amd64` / `arm64` | 10.58 MB / 9.69 MB | Native CUPS driverless (`lpadmin -m everywhere`) | `systemd --user` unit | Unix socket (`0700`/`0600`, `SO_PEERCRED`) + AES-256-GCM |

## Easy Install & Clean Uninstall

Preview everything safely before touching the OS:

```sh
# Read-only check of existing OS queues (highlights brittle WSD queues without changing them)
openprinterd diagnose

# Preview service and queue setup with zero OS modifications
openprinterd install --dry-run
```

Install the background service and manage OpenPrinterDriver-owned OS queues:

```powershell
# Windows (run in an elevated PowerShell prompt)
.\scripts\install.ps1
# Or preview without changes:
.\scripts\install.ps1 -DryRun
# Or launch zero-admin portable mode:
.\scripts\install.ps1 -Portable
```

```sh
# macOS / Linux
./scripts/install.sh
# Or preview without changes:
./scripts/install.sh --dry-run
# Or launch zero-admin portable mode:
./scripts/install.sh --portable
```

Add or remove an OS queue for an individual paired printer:

```sh
openprinterd install-queue <slug>
openprinterd uninstall-queue <slug>
```

Cleanly uninstall only OpenPrinterDriver-owned queues and the background service:

```powershell
# Windows
.\scripts\uninstall.ps1
# Or directly:
openprinterd uninstall
```

```sh
# macOS / Linux
./scripts/uninstall.sh
# Or directly:
openprinterd uninstall
```

## Zero-Trouble Guarantee

- **Zero unsigned kernel drivers:** No `.sys` binaries, no `.inf` driver packages, no custom spooler DLLs, and no external Ghostscript or Poppler installs.
- **No security compromises:** Never asks you to disable Secure Boot or Driver Signature Enforcement (DSE).
- **Windows Protected Print Mode (WPP) compatible:** Uses Microsoft's inbox signed `Microsoft IPP Class Driver`, staying compatible with both Windows Ready Print and strict WPP mode.
- **Non-destructive by default:** Never modifies, disables, or removes your pre-existing OS printers, ports, or vendor drivers. OpenPrinterDriver queues install side-by-side and include a read-only WSD diagnostic check.
- **Clean uninstall:** Tracks only OpenPrinterDriver-owned queues in `owned_queues.json` with ownership tags and removes only those queues with zero DriverStore or CUPS residue.

## CLI Reference

| Command | Purpose & Key Flags |
| :--- | :--- |
| `openprinterd [flags]` | Default zero-args launcher: opens Native Desktop UI directly (accepts UI flags such as `--mock-printer`, `--tui`, `--minimized`) |
| `ui` | Launch Native Desktop UI; attaches to a running daemon over local IPC or starts one (`--ipp-port`, `--ui-port`, `--state-dir`, `--ipc-addr`, `--web-ui`, `--open-ui`, `--mock-printer`, `--tui`, `--minimized`) |
| `run` | Run daemon (`--headless`, `--mock-printer`, `--web-ui`, `--open-ui`, `--tui`, `--minimized`, `--ipp-port`, `--ui-port`, `--state-dir`, `--ipc-addr`) |
| `discover` | Discover LAN printers via mDNS, WS-Discovery, and optional `/24` scan (`--timeout 4s`, `--subnet`, `--json`) |
| `status` | Show daemon status, paired printers, truthful 6-state health, and jobs (`--json`) |
| `print <slug> <file>` | Direct-print a file (`--color auto\|color\|gray\|bw-text\|bw-photo\|bw-bayer`, `--duplex off\|long\|short\|manual`, `--nup 1\|2\|4\|6\|9\|16`, `--nup-border`, `--pages 1-3,5`, `--copies <n>`, `--collate`, `--media <size>`, `--quality draft\|normal\|high`, `--dry-run`, `--json`) |
| `test-page <slug>` | Print a built-in diagnostic calibration test page (`--json`) |
| `install` | Install background service and sync owned OS queues (`--dry-run`, `--portable`, `--json`, `--ipp-port`, `--ui-port`, `--state-dir`) |
| `uninstall` | Remove only OpenPrinterDriver-owned queues and service (`--dry-run`, `--json`, `--state-dir`) |
| `install-queue <slug>` | Install a non-destructive OS print queue for a paired printer (`--name <display>`, `--dry-run`, `--json`, `--ipp-port`) |
| `uninstall-queue <slug>` | Remove an OpenPrinterDriver-owned OS print queue (`--dry-run`, `--json`) |
| `diagnose` | Read-only OS print queue and WSD/CUPS diagnostics (`--bundle <file.json>`, `--json`) |
| `service` | Run strictly headless background service (Windows SCM Session 0; never opens GUI/tray) |
| `tray` | Launch interactive Session 1 Native UI minimized to the system tray |
| `version` | Show version, Go toolchain, platform, and Apache-2.0 license (`--json`) |

### Deterministic Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Runtime or I/O error |
| `2` | Invalid arguments, flags, or SSRF-blocked target address |
| `3` | Elevated privileges required |
| `4` | Printer offline, blocked, or unsupported proprietary GDI protocol |
| `5` | IPPS TLS certificate fingerprint mismatch (hard-paused for security) |

## Architecture Overview

OpenPrinterDriver puts **Native UI First** over OS-authenticated local IPC while isolating loopback IPP printing and keeping the optional Web UI off by default:

```text
User Desktop Session                         Any Desktop App (Ctrl+P / Cmd+P)
  [Native UI: Win32 / Cocoa JXA /                 |
   Linux Dialogs + Built-in TUI]                  v
  (internal/nativeui)                    OS Print Spooler + Inbox IPP Stack
         |                               (Win: Microsoft IPP Class Driver |
         | OS-ACL Local IPC               macOS/Linux: CUPS everywhere)
         | (Win: Named Pipe DACL                  |
         |  Unix: 0600 socket + peercred)         | http://127.0.0.1:16310/ipp/printers/<slug>
         v                                        v
+-----------------------------------------------------------------------------+
| openprinterd (Go 1.27, CGO_ENABLED=0, 3 direct BSD dependencies)            |
|                                                                             |
|  [internal/ipc]  <-- Default control plane   [internal/ipp]  :16310 only    |
|  [internal/webui] :16311 (OFF by default)    - Rejects browser headers      |
|                                              - Requires application/ipp     |
|  [internal/discovery] (mDNS, WSD, SNMP, ARP, bounded /24)                   |
|  [internal/identity]  (6-tier Identity Graph: UUID/Serial/MAC/WSD/SPKI/Key) |
|  [internal/raster]    (Pure-Go PWG, URF, PCLm, PCL5e, N-up, color, duplex)  |
|  [internal/spool]     (AES-256-GCM encrypted WAL spool + crypto wipe)       |
|  [internal/health]    (Truthful 6-state watchdog + wake/sleep distinction)  |
|  [internal/transport] (IPPS TOFU pinning, IPP, RAW 9100, LPR 515)           |
+-----------------------------------------------------------------------------+
         |
         |  IPPS (SPKI TOFU pinned) / IPP / RAW 9100 / LPR 515
         v
Physical Consumer Network Printer (HP, Canon, Epson, Brother, ...)
```

Key design choices:

- **Native UI First (`internal/nativeui` + `internal/ipc`):** Double-clicking `openprinterd` opens a native desktop UI (Win32 + tray on Windows, static JXA Cocoa on macOS, `zenity`/`kdialog` + pure-Go TUI on Linux) connected over a user-scoped Named Pipe DACL or Unix domain socket with kernel peer-credential verification (`SO_PEERCRED` / `LOCAL_PEERCRED`). No browser tab or Web UI TCP port is opened by default.
- **Loopback IPP Everywhere Server (`internal/ipp`):** Each paired printer receives a stable `127.0.0.1:16310/ipp/printers/<slug>` URL. The daemon isolates this port from browsers by rejecting `Origin`, `Sec-Fetch-*`, and `Referer` headers and requiring `Content-Type: application/ipp`.
- **4-Signal Discovery & 6-Tier Identity Graph (`internal/discovery` + `internal/identity`):** Combines mDNS/DNS-SD (plus native `dnsapi` on Windows), WS-Discovery (UDP 3702), SNMP Printer-MIB, and OS ARP/subnet probing to match devices by hardware identity (`printer-uuid` -> serial -> MAC -> `wsd_uuid` -> TLS SPKI -> soft key) and survive DHCP lease changes.
- **Pure-Go Raster Pipeline (`internal/raster`):** Encodes PWG Raster (`image/pwg-raster`), Apple URF (`image/urf`), PCLm (`application/PCLm`), and PCL5e with zero Ghostscript/Poppler dependencies, handling N-up imposition, BT.709 grayscale, 1-bit dithering (`black_1` or `sgray_8`), and hardware/manual duplex transforms.
- **Encrypted WAL Spool (`internal/spool` + `internal/security`):** Encrypts queued payloads with per-job 256-bit AES-256-GCM keys inside ACL-protected directories, tracks job state in an atomic WAL, and cryptographically wipes `.enc`/`.key` files before exposing terminal completion or cancellation state.

## Development & Verification

Run the full test suite, cross-OS static checks, native Go fuzz targets, and 6-target static builds:

```sh
# Full test suite (14 packages, zero writes to real OS printers)
go test -count=1 ./...

# Cross-OS vet
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go vet ./...
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go vet ./...

# Native Go fuzz targets
go test -fuzz=FuzzHostAndSSRFGuard -fuzztime=10s ./internal/security/...
go test -fuzz=FuzzParsePWGRaster   -fuzztime=10s ./internal/raster/...
go test -fuzz=FuzzParseMDNS        -fuzztime=10s ./internal/discovery/...
go test -fuzz=FuzzParseWSDiscovery -fuzztime=10s ./internal/discovery/...
go test -fuzz=FuzzParseIPP         -fuzztime=10s ./internal/ipp/...
```

Cross-compile any target with `CGO_ENABLED=0`:

```sh
for target in windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 linux/amd64 linux/arm64; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 \
    go build -trimpath -ldflags="-s -w" -o "dist/openprinterd-${target/\//-}" ./cmd/openprinterd
done
```

Package all 6 release archives and `SHA256SUMS.txt`:

```sh
go run scripts/package_release.go --version 0.1.0 --out dist/release
```

## Documentation

- [docs/PLAN.md](docs/PLAN.md): Autoplan-reviewed architecture, package layout, and implementation specification.
- [docs/SECURITY.md](docs/SECURITY.md): Threat model (`S1`-`S11`), default-closed port posture, CSO audit and Phase 14 recheck closure matrix, fuzzing coverage, and vulnerability reporting.
- [docs/LEARNINGS.md](docs/LEARNINGS.md): Durable engineering learnings from Windows WPP, HP Smart Tank quirks, PWG `black_1` polarity, IPPS pinning, Windows handle-race ordering, and `CGO_ENABLED=0` patterns.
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
