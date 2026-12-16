#!/usr/bin/env sh
# Safe, non-destructive macOS/Linux uninstaller wrapper for OpenPrinterDriver.
# Thin wrapper around `openprinterd uninstall`. Removes ONLY OpenPrinterDriver-owned
# CUPS queues (verified via owned_queues.json + ownership tag) and the user
# LaunchAgent / systemd --user unit. Never touches pre-existing OS printers.

set -eu

DRY_RUN=0
BIN_PATH=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --binary)
            if [ "$#" -lt 2 ]; then
                printf 'Error: --binary requires a file path\n' >&2
                exit 2
            fi
            BIN_PATH="$2"
            shift 2
            ;;
        -h|--help)
            printf 'Usage: %s [--dry-run] [--binary <path>]\n' "$0"
            exit 0
            ;;
        *)
            printf 'Error: unknown option: %s\n' "$1" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)

resolve_binary() {
    if [ -n "$BIN_PATH" ]; then
        if [ ! -x "$BIN_PATH" ]; then
            printf 'Error: openprinterd binary is not executable: %s\n' "$BIN_PATH" >&2
            exit 1
        fi
        printf '%s' "$BIN_PATH"
        return
    fi
    for cand in "$SCRIPT_DIR/openprinterd" "$REPO_ROOT/openprinterd" "$REPO_ROOT/bin/openprinterd"; do
        if [ -x "$cand" ]; then
            printf '%s' "$cand"
            return
        fi
    done
    if command -v openprinterd >/dev/null 2>&1; then
        command -v openprinterd
        return
    fi
    printf 'Error: openprinterd binary not found. Pass --binary <path-to-openprinterd>.\n' >&2
    exit 1
}

BIN=$(resolve_binary)

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'Running: %s uninstall --dry-run\n' "$BIN"
    exec "$BIN" uninstall --dry-run
fi

printf 'Running: %s uninstall\n' "$BIN"
exec "$BIN" uninstall
