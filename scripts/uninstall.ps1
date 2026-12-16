<#
.SYNOPSIS
    Safe, non-destructive Windows uninstaller wrapper for OpenPrinterDriver.
.DESCRIPTION
    Thin wrapper around `openprinterd uninstall`. Removes ONLY OpenPrinterDriver-owned
    queues (verified against owned_queues.json + ownership comment) and the
    OpenPrinterDriver Windows Service. Pre-existing user printers are never touched.
.PARAMETER BinaryPath
    Optional explicit path to openprinterd.exe.
.PARAMETER DryRun
    Preview exact removal actions without modifying the system.
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [switch]$DryRun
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
    throw "openprinterd.exe not found. Specify -BinaryPath <path-to-openprinterd.exe>."
}

try {
    $bin = Resolve-OpenPrinterd -Explicit $BinaryPath
} catch {
    Write-Error $_.Exception.Message
    exit 1
}

$argsList = @("uninstall")
if ($DryRun) {
    $argsList += "--dry-run"
}

Write-Host "Running: $bin $($argsList -join ' ')"
& $bin @argsList
$code = $LASTEXITCODE
if ($code -eq 3) {
    Write-Host ""
    Write-Host "Tip: Run PowerShell as Administrator to remove the OpenPrinterDriver service and owned queues." -ForegroundColor Yellow
}
exit $code
