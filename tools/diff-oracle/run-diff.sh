#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CORPUS="${1:-${SCRIPT_DIR}/corpus.tsv}"
COREXML_CSHARP_ROOT="${COREXML_CSHARP_ROOT:-/home/chase/Coding/CSharp/Personal/Libraries/CoreXml}"

if [ ! -f "${CORPUS}" ]; then
  echo "ERROR: corpus file not found: ${CORPUS}" >&2
  exit 1
fi

if [ ! -f "${COREXML_CSHARP_ROOT}/src/CoreXml/bin/Debug/net10.0/CoreXml.dll" ]; then
  echo "ERROR: prebuilt C# CoreXml.dll not found under ${COREXML_CSHARP_ROOT}/src/CoreXml/bin/Debug/net10.0/" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

RUST_OUT="${TMP_DIR}/rust.tsv"
CSHARP_OUT="${TMP_DIR}/csharp.tsv"

(
  cd "${REPO_ROOT}"
  cargo run --quiet -p corexml-fuzz --bin corexml_diff_oracle -- "${CORPUS}" > "${RUST_OUT}"
)

dotnet build --nologo -v quiet "${SCRIPT_DIR}/csharp/CoreXmlDiffOracle.csproj" \
  -p:CoreXmlRoot="${COREXML_CSHARP_ROOT}" >&2

dotnet run --no-build --project "${SCRIPT_DIR}/csharp/CoreXmlDiffOracle.csproj" \
  -p:CoreXmlRoot="${COREXML_CSHARP_ROOT}" \
  -- "${CORPUS}" > "${CSHARP_OUT}"

python3 - "${RUST_OUT}" "${CSHARP_OUT}" <<'PY'
import base64
import sys

rust_path, cs_path = sys.argv[1], sys.argv[2]

def load(path):
    rows = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 3:
                parts.append("")
            rows.append((parts[0], parts[1], parts[2]))
    return rows

rust_rows = load(rust_path)
cs_rows = load(cs_path)

if len(rust_rows) != len(cs_rows):
    print(f"ERROR: row count mismatch: rust={len(rust_rows)} csharp={len(cs_rows)}", file=sys.stderr)
    sys.exit(1)

divergences = 0
for (rid, rstat, rpay), (cid, cstat, cpay) in zip(rust_rows, cs_rows):
    if rid != cid:
        print(f"ERROR: case ID ordering mismatch: rust={rid} csharp={cid}", file=sys.stderr)
        sys.exit(1)
    if rstat != cstat or rpay != cpay:
        divergences += 1
        rdec = base64.b64decode(rpay).decode("utf-8", errors="replace") if rpay else ""
        cdec = base64.b64decode(cpay).decode("utf-8", errors="replace") if cpay else ""
        print(
            f"DIVERGENCE [{rid}]: rust=({rstat}, {rdec!r}) vs csharp=({cstat}, {cdec!r})",
            file=sys.stderr,
        )

if divergences > 0:
    print(f"DIFF_ORACLE_FAILED ({divergences} divergences across {len(rust_rows)} cases)", file=sys.stderr)
    sys.exit(1)

print(f"DIFF_ORACLE_ALL_OK ({len(rust_rows)}/{len(rust_rows)} cases matched, 0 divergences)")
PY
