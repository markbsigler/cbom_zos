#!/usr/bin/env bash
# Extract z/OS PDS libraries via Zowe CLI (or read local z/OS USS directories)
# and run a full polyglot cbom-zos CycloneDX 1.6 CBOM scan.
#
# Usage:
#   ./ci/zos-uss-zowe.sh PAYROLL-ZOS "PAY.PROD.ASM,PAY.PROD.COBOL,PAY.PROD.JCL,PAY.PROD.PARMLIB"

set -euo pipefail

APP_NAME="${1:-ZOS-APP}"
PDS_LIST="${2:-}"
STAGE_DIR="${STAGE_DIR:-./pds-stage}"
OUT_DIR="${OUT_DIR:-./cbom-out}"
ZOS_ENCODING="${ZOS_ENCODING:-utf-8}"

mkdir -p "$STAGE_DIR" "$OUT_DIR"

if [ -n "$PDS_LIST" ]; then
  if ! command -v zowe >/dev/null 2>&1; then
    echo "ERROR: zowe CLI not found in PATH. Install @zowe/cli or pass a local directory." >&2
    exit 2
  fi
  IFS=',' read -r -a DATASETS <<< "$PDS_LIST"
  for DS in "${DATASETS[@]}"; do
    DS_TRIM="${DS// /}"
    TARGET="${STAGE_DIR}/${DS_TRIM}"
    mkdir -p "$TARGET"
    echo "Downloading PDS members from ${DS_TRIM} -> ${TARGET} ..."
    zowe files download all-members "$DS_TRIM" --directory "$TARGET" --extension ""
  done
fi

echo "Running cbom-zos polyglot scan (with extensionless PDS content sniffing)..."
cbom-zos "$STAGE_DIR" \
  --app-name "$APP_NAME" \
  --encoding "$ZOS_ENCODING" \
  --include-extensionless \
  --unit-hierarchy \
  --deterministic \
  --validate \
  --output-dir "$OUT_DIR" \
  --emit cyclonedx,sarif,markdown,junit \
  --fail-on-expired-suppressions
