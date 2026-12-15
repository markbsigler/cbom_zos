#!/usr/bin/env bash
# Install the built wheels into a fresh virtualenv outside the workspace and
# verify that every scanner plugin processes the payroll sample.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

shopt -s nullglob
wheels=("$root"/dist/*.whl)
[ "${#wheels[@]}" -gt 0 ] || { echo "No wheels in dist/; run 'make build' first." >&2; exit 1; }

uv venv -q "$work/venv"
uv pip install -q --python "$work/venv/bin/python" "${wheels[@]}" 'cbom-zos[validate]'

cd "$work"
"$work/venv/bin/cbom-zos" --list-scanners > scanners.txt
"$work/venv/bin/cbom-zos" "$root/samples/payroll-zos" \
  --config "$root/samples/payroll-zos/cbom-zos.toml" \
  --validate --fail-on none -o payroll.cbom.json

"$work/venv/bin/python" -I - <<'PY'
import json
from importlib.metadata import distribution
from pathlib import Path

core = distribution("cbom-core")
notice = next(f for f in core.files if f.name == "THIRD-PARTY-LICENSES.md")
assert "Apache License" in notice.read_text()
expected = set("attls cics cobol db2 hlasm ims jcl pli rexx".split())
listed = Path("scanners.txt").read_text().splitlines()
assert {line.split()[0] for line in listed} == expected, listed
cbom = json.loads(Path("payroll.cbom.json").read_text())
counts = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
for name in expected:
    assert int(counts[f"cbom:zos:scanner:{name}:files"]) > 0, name
print("wheel smoke test passed:", ", ".join(sorted(expected)))
PY
