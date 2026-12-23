# Security Architecture & Audit Record

This document summarizes OpenPrinterDriver's security model, default-closed port posture, threat boundaries (`S1`-`S11`), CSO audit closure status on commit `39bd11f`, fuzzing evidence, and vulnerability reporting process.

## Default-Closed Port Posture

- **Native Desktop UI first (no Web UI port):** Running `openprinterd` or `openprinterd ui` talks to the daemon over an OS-ACL local IPC channel:
  - **Windows:** User-SID-scoped Named Pipe (`\\.\pipe\OpenPrinterDriver-<sidHash>`) created with a protected explicit-SID DACL, `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_FIRST_PIPE_INSTANCE`.
  - **macOS / Linux:** Unix domain socket inside a `0700` owner-verified directory with `0600` mode, `verifyOwnerUID`, and kernel peer-credential verification (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS, fail-closed on unsupported targets) on both `Accept()` and `Dial()`.
- **Web UI (`127.0.0.1:16311`) is OFF by default:** Port `16311` is not bound unless the user explicitly passes `--web-ui` or `--open-ui`.
- **Loopback IPP (`127.0.0.1:16310`) only:** Binds strictly to loopback, never `0.0.0.0` or `[::]`, serves only `/ipp/printers/<slug>`, rejects requests carrying browser headers (`Origin`, `Sec-Fetch-*`, `Referer`), and requires `POST` with exact `Content-Type: application/ipp`.

## Threat Model & Verified Boundaries (`S1`-`S11`)

The independent CSO audit inspected 8 security boundaries covering all 11 mandatory controls from [docs/PLAN.md](PLAN.md):

| Audit Boundary | Controls | Key Enforcement |
| :--- | :--- | :--- |
| **1. Loopback IPP** | `S1`, `S2`, `S3`, `S7` | Loopback-only bind; exact `Host` allowlist (`421`); browser-header rejection (`403`) + `application/ipp` check; `io.LimitReader(body, max+1)` (256 MiB cap rejects oversized jobs cleanly instead of truncating); `compression-supported=["none"]`; IPP frame/attr/depth/string bounds; `GetNotifications` `subIDs` dedup. |
| **2. Local OS IPC** | `S6`, `S10` | Windows Named Pipe explicit-SID protected DACL + `PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE`; Unix `0700`/`0600` + `verifyOwnerUID` + `SO_PEERCRED`/`LOCAL_PEERCRED` fail-closed peer check. |
| **3. Opt-In Web UI** | `S1`, `S2`, `S4`, `S7` | Closed unless `--web-ui`/`--open-ui`; `Host` allowlist; Go 1.27 `http.CrossOriginProtection`; zero CORS; 256-bit Bearer token (`subtle.ConstantTimeCompare`) or single-use 60s `/auth/redeem` setting `HttpOnly; SameSite=Strict` cookie (`Referrer-Policy: no-referrer`); strict CSP without `unsafe-inline`; multipart part cap (32); buffer zeroization. |
| **4. SSRF & Egress** | `S5`, `S8` | Post-DNS `addr.Unmap()` validation blocking loopback, unspecified, link-local/cloud metadata (`169.254/16`, `fd00:ec2::254`, `100.100.100.200`), multicast TCP, routed WAN IPs, and non-printing ports; 3xx redirects blocked; `AllowLoopbackForTests` strictly restricted to explicit `--mock-printer`; WSD `XAddrs` bound to UDP source IP; `adminurl` restricted to single-label LAN or `.local` hosts; mDNS/WSD 2,000-packet scan cap. |
| **5. IPPS TLS TOFU** | `S9` | TLS >= 1.2; leaf SPKI SHA-256 pinning tied to `printer_uuid`; mismatch triggers hard pause requiring explicit user re-trust; IPPS-only enforcement across all 5 layers whenever `PinnedSPKI != ""` (zero silent downgrade to plaintext IPP or RAW 9100); omitted `printer-uuid` fails closed (except explicit `ForceIPP11` + IPP/1.1). |
| **6. Encrypted Spool, Secrets & ACLs** | `S6`, `S7` | Per-job 256-bit AES-256-GCM DEK (DPAPI-wrapped on Windows for queued retries); atomic private file writes (`WritePrivateFileAtomic`/`ReplaceFileAtomic`) rejecting reparse points; Windows `OpenPrivateFile` validates `SE_DACL_PRESENT`, `SE_DACL_PROTECTED`, and rejects `Everyone`/`Users`/`Authenticated Users` allow ACEs; atomic in-flight quota reservation; WAL finalize + `WipeJob` guaranteed before exposing terminal state; zero plaintext or tokens in logs/bundles. |
| **7. Command Injection, Path Traversal & Safe Uninstall** | `S10`, `S11` | Argv-only execution (`exec.CommandContext`), zero shell or PowerShell string interpolation; absolute `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` lookup; static JXA/PowerShell scripts with env/stdin data passing; HTML escaping on `kdialog` bodies; strict regex allowlists on slugs, queue names, and job IDs; double-gated ownership check prevents touching non-OPD queues. |
| **8. Supply Chain & Dependencies** | Hygiene | `go.mod` lists exact 3 direct BSD modules (`github.com/OpenPrinting/goipp v1.2.0`, `github.com/gosnmp/gosnmp v1.47.0`, `golang.org/x/sys v0.51.0`) with zero `// indirect` comments and zero compiled GPL/copyleft dependencies. |

## CSO Audit & Phase 14 Recheck (`39bd11f`)

Read-only Phase 14 current-source recheck verified commit `39bd11f99199ec29c6a7ee3b81e2967c2cf2f393`:

- **Supported Findings (`CSO-01`-`CSO-06`):** **6/6 CLOSED**
- **Defense-in-Depth Items (`DiD #1`-`DiD #10`):** **10/10 CLOSED**
- **New/Modified Security Code Regressions:** **0 supported findings**

### Supported Findings Closure Matrix

| ID | Orig Sev | Status | Closure Summary (`39bd11f`) |
| :--- | :---: | :---: | :--- |
| **CSO-01** | High | **CLOSED** | IPPS-only enforcement verified whenever `PinnedSPKI != ""` across all 5 layers: `internal/identity/graph.go`, `internal/health/watchdog.go`, `internal/spool/worker.go`, `cmd/openprinterd/backend.go`, and `cmd/openprinterd/cmd_cli.go`. |
| **CSO-02** | Medium | **CLOSED** | `MaxPagesPerJob=1000`, `MaxCopiesPerJob=999`, `DefaultPerPageTimeout=30s`, cumulative `MaxTotalDecodedBytes`, overflow-safe copy validation, row-level `ctx.Err()` checks across raster codecs, worker `defer recover()`, `MaxActiveJobs=16`, and `pendingLocal` cap (`64`) with `10m` TTL. |
| **CSO-03** | Medium | **CLOSED** | Unix `verifyOwnerUID` in `EnsurePrivateDir` and `OpenPrivateFile` plus `verifyPeerConnUID` on both `Accept()` and `Dial()` backed by `SO_PEERCRED` (Linux), `LOCAL_PEERCRED` (macOS), and fail-closed fallback (`peercred_other.go`). |
| **CSO-04** | Low | **CLOSED** | `internal/ipp/codec.go` sanitizes `goipp.Binary` values with `security.StripControlAndBidi`. |
| **CSO-05** | Low | **CLOSED** | `internal/security/sanitize.go` (`validateAdminHost`) allows only single-label LAN hostnames (no obfuscation, no trailing dot) or `.local` mDNS domains (`labels[0] != "localhost"`). |
| **CSO-06** | Low | **CLOSED** | `internal/ipp/server.go` reads via `io.LimitReader(docBody, s.maxDocumentBytes()+1)` so oversized 256-257 MiB jobs return `ErrJobTooLarge` instead of silently truncating. |

### Defense-in-Depth Items (`DiD #1`-`DiD #10`)

All 10 items verified **CLOSED** on `39bd11f`:

1. **DiD #1 (Private Atomic File I/O):** `security.WritePrivateFileAtomic` / `ReplaceFileAtomic` wired across identity store, OS queue manifest, token file, diagnostic bundle export, and WAL compaction.
2. **DiD #2 (Windows `OpenPrivateFile` DACL Check):** Verifies `SE_DACL_PRESENT`, `SE_DACL_PROTECTED`, non-NULL DACL, reparse-point rejection, and no allow ACEs for `Everyone`, `Users`, or `Authenticated Users`.
3. **DiD #3 (Absolute `powershell.exe` Path):** Resolves `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` instead of searching `PATH`.
4. **DiD #4 (Linux `kdialog` HTML Escaping):** Escapes dialog body text with `html.EscapeString`.
5. **DiD #5 (IPP `GetNotifications` `subIDs` Dedup):** Deduplicates subscription IDs via a `seen` map.
6. **DiD #6 (Spool Concurrent Quota Reservation):** Reserves wrapped-key and ciphertext bytes atomically under `s.mu` and excludes in-flight jobs from disk sums and GC.
7. **DiD #7 (mDNS/WSD 2,000-Packet Scan Cap):** Enforces `MaxScanPackets = 2000` in mDNS, Windows `dnsapi`, and WSD scanners.
8. **DiD #8 (Web UI Buffer Zeroize & Multipart Cap):** Zeroizes buffered uploads via `defer security.Zeroize` and enforces `maxMultipartParts = 32`.
9. **DiD #9 (Omitted `printer-uuid` Fail-Closed):** Fails closed when a previously observed `Identity.UUID` is omitted (exempting only explicit `ForceIPP11` + IPP/1.1).
10. **DiD #10 (`go.mod` Tidy Hygiene):** Exact 3 direct BSD modules with zero `// indirect` comments.

*(Non-blocking note from Phase 14 recheck: `transport.Sender.Send` relies on callers' IPPS-only guards; every production caller enforces them.)*

## Fuzzing Coverage

All 5 Go native fuzz targets ran across two clean verification passes (**8,257,654 cumulative execs**, 0 crashes/failures, 0 `testdata/fuzz` failure artifacts):

| Fuzz Target | Package | Pass 1 (`810d46f`, 15s) | Pass 2 (`39bd11f`, 10s) | Cumulative Execs | Failures |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `FuzzHostAndSSRFGuard` | `./internal/security/...` | 1,119,526 | 569,477 | 1,689,003 | 0 |
| `FuzzParsePWGRaster` | `./internal/raster/...` | 9,602 | 116,333 | 125,935 | 0 |
| `FuzzParseMDNS` | `./internal/discovery/...` | 2,196,018 | 861,985 | 3,058,003 | 0 |
| `FuzzParseWSDiscovery` | `./internal/discovery/...` | 424,508 | 781,152 | 1,205,660 | 0 |
| `FuzzParseIPP` | `./internal/ipp/...` | 1,503,423 | 675,630 | 2,179,053 | 0 |
| **Total** | | **5,253,077** | **3,004,577** | **8,257,654** | **0** |

## Reporting a Vulnerability

Do not open a public GitHub issue for unpatched security vulnerabilities. Instead, report privately via **GitHub Security Advisories** on the repository (or contact the repository maintainer directly through GitHub).

Include:

- Affected commit/version, OS/architecture, and command flags (for example, default Native UI vs `--web-ui`).
- Clear reproduction steps or a minimal proof of concept.
- Expected vs actual security boundary behavior.

Do **not** attach real print documents, `api.token`, `.enc`/`.key` spool files, or unredacted LAN device identifiers. Run `openprinterd diagnose --bundle <path.json>` if diagnostic queue context helps; review the JSON before sharing.
