<#
.SYNOPSIS
    Idempotent, non-destructive Windows installer wrapper for OpenPrinterDriver.
.DESCRIPTION
    Thin wrapper around `openprinterd install` (or `openprinterd ui` with -Portable).
    Never alters pre-existing Windows printers, ports, or vendor drivers.
.PARAMETER BinaryPath
    Optional explicit path to openprinterd.exe.
.PARAMETER DryRun
    Preview exact service/queue actions without modifying the system.
.PARAMETER Portable
    Launch zero-admin portable mode (`openprinterd ui`, Native Desktop UI with port 16311 closed) instead of installing a Windows Service.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [switch]$DryRun,
    [switch]$Portable
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-OpenPrinterd {
    param([string]$Explicit)
    if ($Explicit) {
        if (-not (Test-Path -LiteralPath $Explicit -PathType Leaf)) {
            throw "openprinterd binary not found at: $Explicit"
        }
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    $scriptDir = Split-Path -Parent $PSCommandPath
    $repoRoot = Split-Path -Parent $scriptDir
    $candidates = @(
        (Join-Path $scriptDir "openprinterd.exe"),
        (Join-Path $repoRoot "openprinterd.exe"),
        (Join-Path $repoRoot "bin\openprinterd.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    $cmd = Get-Command openprinterd.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "openprinterd.exe not found. Build it first with: go build -o openprinterd.exe ./cmd/openprinterd"
}

try {
    $bin = Resolve-OpenPrinterd -Explicit $BinaryPath
} catch {
    Write-Error $_.Exception.Message
    exit 1
}

if ($Portable) {
    Write-Host "Starting OpenPrinterDriver in zero-admin portable mode..."
    & $bin ui
    exit $LASTEXITCODE
}

$argsList = @("install")
if ($DryRun) {
    $argsList += "--dry-run"
}

Write-Host "Running: $bin $($argsList -join ' ')"
& $bin @argsList
$code = $LASTEXITCODE
if ($code -eq 3) {
    Write-Host ""
    Write-Host "Tip: Run PowerShell as Administrator to install the background service, OR run:" -ForegroundColor Yellow
    Write-Host "  .\scripts\install.ps1 -Portable" -ForegroundColor Cyan
}
exit $code
