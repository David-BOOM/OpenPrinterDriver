#!/usr/bin/env sh
# Idempotent, non-destructive macOS/Linux installer wrapper for OpenPrinterDriver.
# Thin wrapper around `openprinterd install` (or `openprinterd run --open-ui` with --portable).
# Never modifies pre-existing CUPS queues or drivers.

set -eu

DRY_RUN=0
PORTABLE=0
BIN_PATH=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --portable)
            PORTABLE=1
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
            printf 'Usage: %s [--dry-run] [--portable] [--binary <path>]\n' "$0"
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
    printf 'Error: openprinterd binary not found. Build it first with:\n  go build -o openprinterd ./cmd/openprinterd\n' >&2
    exit 1
}

BIN=$(resolve_binary)

if [ "$PORTABLE" -eq 1 ]; then
    printf 'Starting OpenPrinterDriver in portable mode...\n'
    exec "$BIN" run --open-ui
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'Running: %s install --dry-run\n' "$BIN"
    exec "$BIN" install --dry-run
fi

printf 'Running: %s install\n' "$BIN"
set +e
"$BIN" install
CODE=$?
set -e
if [ "$CODE" -eq 3 ]; then
    printf '\nTip: Add your user to the lpadmin group or run with sudo for CUPS queues, OR run zero-admin portable mode:\n  ./scripts/install.sh --portable\n' >&2
fi
exit "$CODE"
