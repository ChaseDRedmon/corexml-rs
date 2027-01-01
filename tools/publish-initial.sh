#!/usr/bin/env bash
set -euo pipefail

# Resumable initial crates.io bootstrap publisher for corexml-rs (52 crates, Tier 0-6).
#
# Crates.io OIDC Trusted Publishing only works for crates that already exist,
# and brand-new crate publishes are rate-limited (burst of 5, then 1 every 10 minutes
# unless support grants a temporary exception via help@crates.io).
#
# Usage:
#   ./tools/publish-initial.sh [--dry-run] [--tier-delay SEC] [--retry-delay SEC] [--max-retries N]
#
# Authentication (live mode only):
#   Pass a temporary scoped crates.io token via CARGO_REGISTRY_TOKEN or `cargo login`.
#   Revoke the token immediately after all 52 crates are published and Trusted Publishing
#   is configured for each crate on crates.io.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Override .cargo/config.toml's 7-day min-publish-age cooldown during multi-tier
# publishing so Tiers 1-6 can verify against freshly published Tier 0-5 crates.
export CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow

DRY_RUN=false
TIER_DELAY=25
RETRY_DELAY=615
MAX_RETRIES=12

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --tier-delay) TIER_DELAY="$2"; shift 2 ;;
    --retry-delay) RETRY_DELAY="$2"; shift 2 ;;
    --max-retries) MAX_RETRIES="$2"; shift 2 ;;
    -h|--help)
      sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"

TIERS=(
  "corexml-core corexml-derive corexml-lint"
  "corexml-broadcast corexml-dom corexml-gpx corexml-json corexml-serialization corexml-timedtext corexml-trivia"
  "corexml-buildtools corexml-c14n corexml-catalogs corexml-compression corexml-http corexml-legaldocml corexml-linking corexml-localization corexml-rm corexml-svg-sanitizer corexml-xpath corexml-zip"
  "corexml-axum corexml-crypto corexml-dash corexml-dtd-infoset corexml-gml corexml-kml corexml-manufacturing corexml-schema corexml-schematron corexml-taxfiling"
  "corexml-as4 corexml-crypto-legacy corexml-epub corexml-imf corexml-iso20022 corexml-niem corexml-relaxng corexml-saml2 corexml-wsdl corexml-xades corexml-xpath2"
  "corexml-asic corexml-codelists corexml-fpml corexml-geo-metadata corexml-publishing corexml-s1000d corexml-soap corexml-xbrl"
  "corexml-einvoicing"
)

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
  if ! body="$(curl -fsSL -H 'User-Agent: corexml-rs-publish-initial (https://github.com/ChaseDRedmon/corexml-rs)' "$url" 2>/dev/null)"; then
    return 1
  fi
  python3 - "$target_ver" "$body" <<'PY'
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
      local msg
      msg="$(grep -iE '429|Too Many Requests|Please try again after' "$log" | tail -n 3 || true)"
      echo "RATE_LIMIT (attempt $attempt/$MAX_RETRIES) on $crate: $msg"
      echo "Sleeping ${RETRY_DELAY}s before retrying $crate..."
      rm -f "$log"
      sleep "$RETRY_DELAY"
      continue
    fi
    rm -f "$log"
    echo "ERROR: cargo publish failed for $crate with non-retryable error." >&2
    return 1
  done
}

echo "=== corexml-rs initial crates.io publisher (version=$VERSION, dry_run=$DRY_RUN) ==="

if [[ "$DRY_RUN" == "true" ]]; then
  echo "--- Dry-run: cargo publish --dry-run on Tier 0 ---"
  for crate in ${TIERS[0]}; do
    cargo publish --dry-run -p "$crate"
  done
  echo "--- Dry-run: cargo package --list on Tiers 0-6 (all 52 crates) ---"
  count=0
  for tier in "${TIERS[@]}"; do
    for crate in $tier; do
      cargo package --list -p "$crate" > /dev/null
      count=$((count + 1))
    done
  done
  echo "DRY_RUN_INITIAL_PUBLISH_OK (crates=$count, version=$VERSION)"
  exit 0
fi

published_any_in_tier=false
for idx in "${!TIERS[@]}"; do
  echo "=== Tier ${idx}: ${TIERS[$idx]} ==="
  published_any_in_tier=false
  for crate in ${TIERS[$idx]}; do
    if is_already_published "$crate" "$VERSION"; then
      echo "SKIP: $crate $VERSION already present in crates.io sparse index."
      continue
    fi
    publish_with_retry "$crate"
    published_any_in_tier=true
  done
  if [[ "$published_any_in_tier" == "true" && "$idx" -lt "$(( ${#TIERS[@]} - 1 ))" ]]; then
    echo "Waiting ${TIER_DELAY}s for crates.io index propagation..."
    sleep "$TIER_DELAY"
  fi
done

echo "LIVE_INITIAL_PUBLISH_ALL_52_CRATES_OK (version=$VERSION)"
