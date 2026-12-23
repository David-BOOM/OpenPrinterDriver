# Engineering Learnings

Durable technical and operational learnings captured while researching, building, auditing, and verifying OpenPrinterDriver v0.1.0.

## 1. Windows 11 WPP & Inbox IPP Ground Truth (Build 26300)

- **Read the OS policy files instead of trusting blog summaries.** Live inspection of `C:\Windows\PolicyDefinitions\Printing.admx` and `en-US\Printing.adml` on Windows 11 Pro Build 26300 disproved the common claim that Windows Protected Print Mode (WPP) unconditionally blocks `http://` IPP or self-signed TLS certs:
  - `RequireIpps` is **off by default** (plain loopback `http://127.0.0.1:16310/...` works out of the box even under WPP unless enterprise policy sets `RequireIpps=1`).
  - `IppTlsCertificatePolicy` defaults to ignoring certificate errors for self-signed printer certs.
- **Native PDF ingress is already in the inbox driver.** Inspecting `MSIPP-manifest.ini` for `Microsoft IPP Class Driver` confirmed it can deliver `application/pdf` (alongside `image/pwg-raster`, `application/PCLm`, and `image/tiff`), avoiding third-party rendering engines on Windows ingress.
- **Why WSD falsely shows "Ready":** `WSD-<uuid>` (`APMon.dll`) depends on multicast WS-Discovery (`fdPHost`/`FDResPub`). When DHCP leases rotate, multicast drops, or printers sleep, the Bidi event channel expires silently while Windows displays the cached "Ready" state.

## 2. Consumer Printer Wire Quirks (HP Smart Tank 660-670 & Similar)

- **Never rely on `Transfer-Encoding: chunked` or `Expect: 100-continue`.** Embedded HTTP stacks on HP (Smart Tank, ENVY, OfficeJet, LaserJet), Canon, Epson, Brother, and Pantum stall on chunked `Send-Document` bodies or deadlock waiting for `100 Continue`. Render/spool first so every IPP POST sends an exact `Content-Length`, disable `Expect: 100-continue`, and send `Connection: close` to eliminate keep-alive desync hangs.
- **Do not assume IPP Everywhere inkjets accept raw `application/pdf`.** Consumer models such as the HP Smart Tank 660-670 series generally do **not** interpret raw `application/pdf`; they require `image/pwg-raster`, `application/PCLm`, or `image/urf`. Always intersect against `document-format-supported` and send the concrete MIME type (never `application/octet-stream` for raster).
- **Monochrome ink trap:** Sending grayscale pixels as `srgb_8` without IPP `print-color-mode=monochrome` causes inkjets to mix C+M+Y dye ink instead of pigment black. Always emit `sgray_8` paired with `print-color-mode=monochrome`.
- **Copy multiplication trap:** Never set both IPP `copies=N` and raster `NumCopies=N`. Unroll copies in software when `copies-supported` caps below the requested count or collation is unsupported.

## 3. PWG Raster `black_1` Subtractive Polarity

- In PWG 5102.4, `srgb_8` and `sgray_8` are **additive** (`0xFF` = white, `0x00` = black), whereas `black_1` is **subtractive** (bit `0` = white / no ink, bit `1` = black ink). Inverting `black_1` polarity prints solid black pages.
- Many consumer inkjets omit `black_1` from `pwg-raster-document-type-supported` and reject it. When 1-bit B&W dithering is requested on such printers, apply thresholding/dithering in software and pack pure `0x00`/`0xFF` pixels into `sgray_8`.

## 4. IPPS-Only Pinning Must Span Every Layer (`CSO-01`)

- Checking a pinned SPKI SHA-256 fingerprint inside TLS `VerifyPeerCertificate` is **not** enough against passive downgrade attacks. If mDNS announces a plaintext `ipp://` endpoint for the same printer and any layer falls back to it, a network attacker can bypass TLS pinning silently.
- Enforce IPPS-only filtering whenever `PinnedSPKI != ""` at every boundary: identity graph merge, health watchdog active probes and passive hellos, spool preflight/reconcile/cancel/relocate/transmit, pairing, and CLI one-shot sends.
- Pair that with fail-closed UUID validation: if `Identity.UUID` was previously observed, reject preflight responses that omit `printer-uuid` (except explicit `ForceIPP11` + IPP/1.1).

## 5. Windows Cryptographic Wipe & Sharing-Violation Ordering

- Two interacting races surfaced under parallel `go test ./...` load in `internal/spool`:
  1. Exposing `j.State = StateCompleted` before `wal.Append` (fsync) and `payloads.WipeJob` allowed callers observing terminal state to see leftover `.enc`/`.key` files. Fix: guard transitions with a `finalizing` flag so WAL finalization + wipe complete strictly before terminal state becomes visible.
  2. In `OpenJobReader`, calling `pw.CloseWithError` before `defer ef.Close()` allowed `WipeJob` on Windows NTFS to race an open file handle (`ERROR_SHARING_VIOLATION`). Fix: close `ef` strictly before closing the pipe, wrap the reader so `Close()` waits on the decrypt goroutine (`ef.Close()` + `Zeroize(dek)` guaranteed), and retry transient sharing violations briefly in `WipeJob`.

## 6. Pure-Go `CGO_ENABLED=0` Win32, DACLs & Unix Peer Credentials

- **Windows file DACLs:** Opening private state files needs `READ_CONTROL|FILE_FLAG_OPEN_REPARSE_POINT`, checking `SE_DACL_PRESENT`, `SE_DACL_PROTECTED`, non-NULL DACL, rejecting `ACCESS_ALLOWED_ACE` for `Everyone`/`Users`/`Authenticated Users`, and calling `runtime.KeepAlive(sd)`. When setting SDDL DACLs, use explicit SIDs (`SY`, `BA`, current user or service SID) and avoid the `OW` SDDL pitfall.
- **Windows Named Pipes:** Scope pipe names by SHA-256 of the user SID, and create with `PIPE_REJECT_REMOTE_CLIENTS` and `FILE_FLAG_FIRST_PIPE_INSTANCE` so another local process cannot hijack the pipe name.
- **Unix domain sockets:** Pair `0700`/`0600` + `O_NOFOLLOW` + owner-UID verification with kernel peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS, fail-closed on other Unix targets) on both `Accept()` and `Dial()`.
- **Absolute `powershell.exe`:** Always resolve `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` rather than relying on `PATH`, and pass dynamic values solely via environment variables to a compile-time constant script.

## 7. Unanchored `.gitignore` `spool/` Trap

- An unanchored `spool/` entry in `.gitignore` matches not only a runtime directory at the repo root, but also source directories such as `internal/spool/`, silently hiding Go files from `git status`.
- Always anchor runtime state directories at the repository root (`/spool/`, `.spool/`, `local-spool/`).

## 8. Ponytail Stdlib-First Dependency Discipline

- Replacing heavyweight third-party mDNS/DNS/GUI/IPC frameworks with Go stdlib plus OS-native APIs kept `go.mod` to exactly **3 direct BSD modules** (`github.com/OpenPrinting/goipp`, `github.com/gosnmp/gosnmp`, `golang.org/x/sys`), zero `// indirect` comments, and **9.69-11.10 MB** static `CGO_ENABLED=0` binaries across all 6 targets.
- High-value deduplication wins during remediation:
  - One shared `security.WritePrivateFileAtomic` / `ReplaceFileAtomic` (eliminated 4 copies and fixed a non-atomic pre-rename `os.Remove`).
  - One shared `raster.DetectFormat` and `security.ValidateJobID`.
  - Direct `EventHub.Subscribe()` instead of routing in-process events through an `io.Pipe` + fake SSE HTTP framing.
  - Builtins `min`/`max`, `slices.SortFunc`, `slices.Equal`, `slices.ContainsFunc`, and `math/rand/v2` for non-crypto backoff jitter.

## 9. Concurrency & Test Hygiene

- **Buffered input channel + separate `eof` channel races:** In `internal/nativeui/tui.go`, sending the final `"q"` onto a buffered `lines` channel and immediately closing a separate `eof` channel caused `select` to drop `"q"` ~50% of runs. Fix: delete `eof` and `defer close(lines)` so receivers drain buffered items before observing EOF.
- **Avoid tight timing thresholds in parallel tests:** Under full parallel `go test ./...`, a cold TLS+IPP probe exceeded an `80ms` `SleepLatencyThreshold` and falsely classified a Ready mock printer as sleeping. Widening the test threshold (`250ms` vs `300ms` simulated sleep delay) removed the flake without weakening the assertion.
