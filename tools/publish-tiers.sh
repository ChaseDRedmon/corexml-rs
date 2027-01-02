#!/usr/bin/env bash
set -euo pipefail

# Resumable, rate-limit-aware topological tier publisher for corexml-rs (52 crates, Tiers 0–6).
#
# Designed for GitHub Actions OIDC Trusted Publishing (split across sequential jobs/steps so
# each short-lived OIDC token stays well under crates.io's 30-minute lifetime) as well as
# local dry-run verification.
#
# Usage:
#   ./tools/publish-tiers.sh --tiers 0,1,2 [--dry-run] [--tier-delay SEC] \
#                            [--retry-delay SEC] [--max-retries N] [--wait-after-last]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Override .cargo/config.toml's 7-day min-publish-age cooldown during multi-tier
# publishing so Tiers 1–6 can verify against freshly published Tier 0–5 crates.
export CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow

TIERS_ARG=""
DRY_RUN=false
TIER_DELAY=25
RETRY_DELAY=65
MAX_RETRIES=20
WAIT_AFTER_LAST=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tiers) TIERS_ARG="$2"; shift 2 ;;
    --dry-run) DRY_RUN=true; shift ;;
    --tier-delay) TIER_DELAY="$2"; shift 2 ;;
    --retry-delay) RETRY_DELAY="$2"; shift 2 ;;
    --max-retries) MAX_RETRIES="$2"; shift 2 ;;
    --wait-after-last) WAIT_AFTER_LAST=true; shift ;;
    -h|--help)
      sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$TIERS_ARG" ]]; then
  echo "ERROR: --tiers <comma-separated tier indices 0..6> is required." >&2
  exit 2
fi

VERSION="$(python3 -I -B -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"

TIERS=(
  "corexml-core corexml-derive corexml-lint"
  "corexml-broadcast corexml-dom corexml-gpx corexml-json corexml-serialization corexml-timedtext corexml-trivia"
  "corexml-buildtools corexml-c14n corexml-catalogs corexml-compression corexml-http corexml-legaldocml corexml-linking corexml-localization corexml-rm corexml-svg-sanitizer corexml-xpath corexml-zip"
  "corexml-crypto corexml-dash corexml-dtd-infoset corexml-gml corexml-kml corexml-manufacturing corexml-schema corexml-schematron corexml-taxfiling"
  "corexml-as4 corexml-crypto-legacy corexml-epub corexml-imf corexml-iso20022 corexml-niem corexml-relaxng corexml-saml2 corexml-wsdl corexml-xades corexml-xpath2"
  "corexml-asic corexml-codelists corexml-fpml corexml-geo-metadata corexml-publishing corexml-s1000d corexml-soap corexml-xbrl"
  "corexml-axum corexml-einvoicing"
)

IFS=',' read -r -a SELECTED_TIERS <<< "$TIERS_ARG"
for idx in "${SELECTED_TIERS[@]}"; do
  if ! [[ "$idx" =~ ^[0-6]$ ]]; then
    echo "ERROR: invalid tier index '$idx' (expected integer 0..6)." >&2
    exit 2
  fi
done

sparse_index_url() {
  local name="$1"
  local lower="${name,,}"
  local len="${#lower}"
  if (( len == 1 )); then
    printf 'https://index.crates.io/1/%s' "$lower"
  elif (( len == 2 )); then
    printf 'https://index.crates.io/2/%s' "$lower"
  elif (( len == 3 )); then
    printf 'https://index.crates.io/3/%s/%s' "${lower:0:1}" "$lower"
  else
    printf 'https://index.crates.io/%s/%s/%s' "${lower:0:2}" "${lower:2:2}" "$lower"
  fi
}

is_already_published() {
  local crate="$1"
  local target_ver="$2"
  local url
  url="$(sparse_index_url "$crate")"
  local body
  if ! body="$(curl -fsSL -H 'User-Agent: corexml-rs-publish-tiers (https://github.com/ChaseDRedmon/corexml-rs)' "$url" 2>/dev/null)"; then
    return 1
  fi
  python3 -I -B - "$target_ver" "$body" <<'PY'
import json, sys
target = sys.argv[1]
for line in sys.argv[2].splitlines():
    line = line.strip()
    if not line:
        continue
    if json.loads(line).get("vers") == target:
        sys.exit(0)
sys.exit(1)
PY
}

compute_retry_sleep_seconds() {
  local log_file="$1"
  local fallback="$2"
  python3 -I -B - "$log_file" "$fallback" <<'PY'
import datetime
import email.utils
import math
import pathlib
import re
import sys

text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
fallback = int(sys.argv[2])
match = re.search(r"Please try again after\s+([^\r\n\"`]+)", text, re.IGNORECASE)
if not match:
    print(fallback)
    sys.exit(0)

raw = match.group(1).strip().rstrip(".,;)")
try:
    retry_at = email.utils.parsedate_to_datetime(raw)
except Exception:
    print(fallback)
    sys.exit(0)

if retry_at.tzinfo is None:
    retry_at = retry_at.replace(tzinfo=datetime.timezone.utc)
now = datetime.datetime.now(datetime.timezone.utc)
delta = math.ceil((retry_at - now).total_seconds()) + 5
clamped = max(15, min(900, delta))
print(clamped)
PY
}

publish_with_retry() {
  local crate="$1"
  local attempt=0
  while true; do
    attempt=$((attempt + 1))
    local log
    log="$(mktemp)"
    if cargo publish -p "$crate" 2>&1 | tee "$log"; then
      rm -f "$log"
      return 0
    fi
    if grep -qiE 'already exists|already uploaded' "$log"; then
      echo "SKIP: $crate $VERSION is already on crates.io."
      rm -f "$log"
      return 0
    fi
    if grep -qiE '429|Too Many Requests|Please try again after' "$log"; then
      if (( attempt > MAX_RETRIES )); then
        echo "ERROR: $crate hit crates.io rate limit more than $MAX_RETRIES times." >&2
        rm -f "$log"
        return 1
      fi
      local sleep_secs
      sleep_secs="$(compute_retry_sleep_seconds "$log" "$RETRY_DELAY")"
      local msg
      msg="$(grep -iE '429|Too Many Requests|Please try again after' "$log" | tail -n 3 || true)"
      echo "RATE_LIMIT (attempt $attempt/$MAX_RETRIES) on $crate: $msg"
      echo "Sleeping ${sleep_secs}s before retrying $crate..."
      rm -f "$log"
      sleep "$sleep_secs"
      continue
    fi
    rm -f "$log"
    echo "ERROR: cargo publish failed for $crate with non-retryable error." >&2
    return 1
  done
}

echo "=== corexml-rs tier publisher (version=$VERSION, tiers=$TIERS_ARG, dry_run=$DRY_RUN) ==="

if [[ "$DRY_RUN" == "true" ]]; then
  count=0
  for idx in "${SELECTED_TIERS[@]}"; do
    echo "--- Dry-run Tier ${idx}: ${TIERS[$idx]} ---"
    if [[ "$idx" == "0" ]]; then
      for crate in ${TIERS[0]}; do
        cargo publish --dry-run -p "$crate"
      done
    fi
    for crate in ${TIERS[$idx]}; do
      cargo package --list -p "$crate" > /dev/null
      count=$((count + 1))
    done
  done
  echo "DRY_RUN_TIERS_OK (tiers=$TIERS_ARG, crates=$count, version=$VERSION)"
  exit 0
fi

total_selected="${#SELECTED_TIERS[@]}"
pos=0
published_count=0
skipped_count=0

for idx in "${SELECTED_TIERS[@]}"; do
  pos=$((pos + 1))
  echo "=== Publishing Tier ${idx}: ${TIERS[$idx]} ==="
  published_any_in_tier=false
  for crate in ${TIERS[$idx]}; do
    if is_already_published "$crate" "$VERSION"; then
      echo "SKIP: $crate $VERSION already present in crates.io sparse index."
      skipped_count=$((skipped_count + 1))
      continue
    fi
    publish_with_retry "$crate"
    published_any_in_tier=true
    published_count=$((published_count + 1))
  done
  if [[ "$published_any_in_tier" == "true" ]]; then
    if (( pos < total_selected )) || [[ "$WAIT_AFTER_LAST" == "true" ]]; then
      echo "Waiting ${TIER_DELAY}s for crates.io index propagation..."
      sleep "$TIER_DELAY"
    fi
  fi
done

echo "LIVE_TIERS_OK (tiers=$TIERS_ARG, published=$published_count, skipped=$skipped_count, version=$VERSION)"
