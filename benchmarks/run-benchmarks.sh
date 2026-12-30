#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${SCRIPT_DIR}/data"
RESULTS_DIR="${SCRIPT_DIR}/results"
PUBMED_XML="${DATA_DIR}/pubmed26n0653.xml"
PUBMED_GZ="${DATA_DIR}/pubmed26n0653.xml.gz"
PUBMED_SHA256="9b51e60e471073bf268f8636a00bb6e161fbb249a77d40d346b4b3c42802b091"
ATTR_XML="${DATA_DIR}/attr-heavy-10mb.xml"

RUN_VERIFY=0
RUN_MICRO=0
RUN_CRYPTO=0
RUN_COMPANIONS=0
RUN_PUBMED=0
RUN_ATTR=0

if [ "$#" -eq 0 ]; then
  RUN_VERIFY=1
fi

while [ "$#" -gt 0 ]; do
  case "$1" in
    --verify) RUN_VERIFY=1 ;;
    --micro) RUN_MICRO=1 ;;
    --crypto) RUN_CRYPTO=1 ;;
    --companions) RUN_COMPANIONS=1 ;;
    --pubmed) RUN_PUBMED=1 ;;
    --attr-heavy) RUN_ATTR=1 ;;
    --all)
      RUN_VERIFY=1
      RUN_MICRO=1
      RUN_CRYPTO=1
      RUN_COMPANIONS=1
      RUN_PUBMED=1
      RUN_ATTR=1
      ;;
    *)
      echo "Usage: $0 [--verify] [--micro] [--crypto] [--companions] [--pubmed] [--attr-heavy] [--all]" >&2
      exit 2
      ;;
  esac
  shift
done

mkdir -p "${DATA_DIR}" "${RESULTS_DIR}"

echo "=== Building corexml-benchmarks (RUSTFLAGS='-C target-cpu=native', --release) ==="
(cd "${SCRIPT_DIR}" && RUSTFLAGS="-C target-cpu=native" cargo build --release)
BIN="${SCRIPT_DIR}/target/release/corexml-benchmarks"

pin_run() {
  local cpus="$1"
  shift
  if command -v taskset >/dev/null 2>&1; then
    taskset -c "${cpus}" "$@"
  else
    "$@"
  fi
}

if [ "${RUN_VERIFY}" -eq 1 ]; then
  echo "=== Running correctness verification (--verify) ==="
  "${BIN}" verify
fi

if [ "${RUN_MICRO}" -eq 1 ]; then
  echo "=== Running Core Serializer & DOM microbenchmarks (1T pinned CPU 0) ==="
  pin_run 0 "${BIN}" micro | tee "${RESULTS_DIR}/micro.jsonl"
fi

if [ "${RUN_CRYPTO}" -eq 1 ]; then
  echo "=== Running Cryptography & Post-Quantum microbenchmarks (1T pinned CPU 0) ==="
  pin_run 0 "${BIN}" crypto | tee "${RESULTS_DIR}/crypto.jsonl"
fi

if [ "${RUN_COMPANIONS}" -eq 1 ]; then
  echo "=== Running Companion & Vertical benchmarks (1T pinned CPU 0) ==="
  pin_run 0 "${BIN}" companions | tee "${RESULTS_DIR}/companions.jsonl"
fi

if [ "${RUN_PUBMED}" -eq 1 ]; then
  if [ ! -f "${PUBMED_XML}" ]; then
    echo "=== Fetching pinned NIH PubMed 2026 baseline (pubmed26n0653.xml.gz) into gitignored benchmarks/data/ ==="
    curl -fsSL "https://ftp.ncbi.nlm.nih.gov/pubmed/baseline/pubmed26n0653.xml.gz" -o "${PUBMED_GZ}"
    gzip -dkf "${PUBMED_GZ}"
  fi
  echo "${PUBMED_SHA256}  ${PUBMED_XML}" | sha256sum -c -
  echo "=== Running PubMed 198.79 MB Tier 1, Tier 2 & Tier 3 benchmarks ==="
  : > "${RESULTS_DIR}/pubmed.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${PUBMED_XML}" --tier 1 --warmup 3 --iters 15 | tee -a "${RESULTS_DIR}/pubmed.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${PUBMED_XML}" --tier 1 --zero-off --warmup 3 --iters 15 | tee -a "${RESULTS_DIR}/pubmed.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${PUBMED_XML}" --tier 1 --owned-reader --warmup 3 --iters 10 | tee -a "${RESULTS_DIR}/pubmed.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${PUBMED_XML}" --tier 2 --workload all --warmup 3 --iters 15 | tee -a "${RESULTS_DIR}/pubmed.jsonl"
  NCPUS="$(nproc 2>/dev/null || echo 1)"
  for spec in "1:0" "4:0-3" "6:0-5" "12:0-11" "24:0-23"; do
    t="${spec%%:*}"
    pin="${spec##*:}"
    if [ "${t}" -le "${NCPUS}" ]; then
      pin_run "${pin}" "${BIN}" pubmed --file "${PUBMED_XML}" --tier 3 --threads "${t}" --warmup 3 --iters 15 | tee -a "${RESULTS_DIR}/pubmed.jsonl"
    fi
  done
fi

if [ "${RUN_ATTR}" -eq 1 ]; then
  if [ ! -f "${ATTR_XML}" ]; then
    echo "=== Generating deterministic attr-heavy-10mb.xml into gitignored benchmarks/data/ ==="
    "${BIN}" generate-attr-heavy "${ATTR_XML}" 10
  fi
  echo "=== Running Attribute-Dense 10 MB Tier 1 & Tier 2 benchmarks ==="
  : > "${RESULTS_DIR}/attr_heavy.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${ATTR_XML}" --tier 1 --warmup 5 --iters 20 | tee -a "${RESULTS_DIR}/attr_heavy.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${ATTR_XML}" --tier 1 --zero-off --warmup 5 --iters 20 | tee -a "${RESULTS_DIR}/attr_heavy.jsonl"
  pin_run 0 "${BIN}" pubmed --file "${ATTR_XML}" --tier 2 --workload all --warmup 5 --iters 20 | tee -a "${RESULTS_DIR}/attr_heavy.jsonl"
fi

echo "BENCHMARKS_DONE"
