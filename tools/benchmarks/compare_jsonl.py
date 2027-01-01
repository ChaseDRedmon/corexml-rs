#!/usr/bin/env python3
"""Compare baseline and candidate corexml-benchmarks JSONL results for regressions.

Pure Python 3 standard library. Exit codes:
  0 - All matched benchmarks are within threshold.
  1 - One or more matched benchmarks regressed past both percentage and noise-floor bounds.
  2 - Fail-closed error (invalid input or zero matched benchmarks).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import pathlib
import sys
from typing import Iterable


@dataclasses.dataclass(frozen=True)
class BenchmarkKey:
    bench: str = ""
    suite: str = ""
    crate: str = ""
    op: str = ""
    mode: str = ""
    alg: str = ""
    workload: str = ""

    def label(self) -> str:
        parts = [
            p
            for p in (
                self.bench,
                self.suite,
                self.crate,
                self.op,
                self.mode,
                self.alg,
                self.workload,
            )
            if p
        ]
        return " / ".join(parts)


@dataclasses.dataclass(frozen=True)
class BenchmarkSample:
    key: BenchmarkKey
    median_ns: float
    p95_ns: float | None = None


@dataclasses.dataclass(frozen=True)
class ComparisonRow:
    key: BenchmarkKey
    baseline_ns: float
    candidate_ns: float
    delta_ns: float
    pct_change: float
    status: str  # "PASS", "REGRESSED", "IMPROVED"


@dataclasses.dataclass(frozen=True)
class ComparisonReport:
    rows: list[ComparisonRow]
    regressed: list[ComparisonRow]
    baseline_only: list[BenchmarkKey]
    candidate_only: list[BenchmarkKey]
    max_regression_pct: float
    min_abs_ns: float


def load_jsonl_files(paths: Iterable[pathlib.Path]) -> dict[BenchmarkKey, BenchmarkSample]:
    samples: dict[BenchmarkKey, BenchmarkSample] = {}
    for path in paths:
        if not path.is_file():
            raise ValueError(f"Benchmark JSONL file not found: {path}")
        for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{lineno}: expected JSON object")
            bench = str(obj.get("bench", ""))
            suite = str(obj.get("suite", ""))
            crate = str(obj.get("crate", ""))
            if not (bench or suite or crate):
                continue
            if "median_ns" in obj:
                median_ns = float(obj["median_ns"])
                p95_raw = obj.get("p95_ns")
                p95_ns = float(p95_raw) if p95_raw is not None else None
            elif "median_us" in obj:
                median_ns = float(obj["median_us"]) * 1000.0
                p95_raw = obj.get("p95_us")
                p95_ns = float(p95_raw) * 1000.0 if p95_raw is not None else None
            else:
                continue
            if not math.isfinite(median_ns) or median_ns < 0.0:
                raise ValueError(f"{path}:{lineno}: invalid median_ns={median_ns!r}")
            if p95_ns is not None and (not math.isfinite(p95_ns) or p95_ns < 0.0):
                raise ValueError(f"{path}:{lineno}: invalid p95_ns={p95_ns!r}")
            key = BenchmarkKey(
                bench=bench,
                suite=suite,
                crate=crate,
                op=str(obj.get("op", "")),
                mode=str(obj.get("mode", "")),
                alg=str(obj.get("alg", "")),
                workload=str(obj.get("workload", "")),
            )
            samples[key] = BenchmarkSample(key=key, median_ns=median_ns, p95_ns=p95_ns)
    return samples


def compare_samples(
    baseline: dict[BenchmarkKey, BenchmarkSample],
    candidate: dict[BenchmarkKey, BenchmarkSample],
    *,
    max_regression_pct: float = 15.0,
    min_abs_ns: float = 25.0,
) -> ComparisonReport:
    if max_regression_pct < 0.0 or not math.isfinite(max_regression_pct):
        raise ValueError("max_regression_pct must be finite and >= 0")
    if min_abs_ns < 0.0 or not math.isfinite(min_abs_ns):
        raise ValueError("min_abs_ns must be finite and >= 0")

    common_keys = sorted(
        set(baseline.keys()) & set(candidate.keys()),
        key=lambda k: k.label(),
    )
    baseline_only = sorted(
        set(baseline.keys()) - set(candidate.keys()),
        key=lambda k: k.label(),
    )
    candidate_only = sorted(
        set(candidate.keys()) - set(baseline.keys()),
        key=lambda k: k.label(),
    )

    rows: list[ComparisonRow] = []
    regressed: list[ComparisonRow] = []
    for key in common_keys:
        b_ns = baseline[key].median_ns
        c_ns = candidate[key].median_ns
        delta_ns = c_ns - b_ns
        if b_ns == 0.0:
            pct = 0.0 if c_ns == 0.0 else float("inf")
        else:
            pct = (delta_ns / b_ns) * 100.0

        if delta_ns >= min_abs_ns and pct > max_regression_pct:
            status = "REGRESSED"
        elif delta_ns <= -min_abs_ns and pct < -max_regression_pct:
            status = "IMPROVED"
        else:
            status = "PASS"

        row = ComparisonRow(
            key=key,
            baseline_ns=b_ns,
            candidate_ns=c_ns,
            delta_ns=delta_ns,
            pct_change=pct,
            status=status,
        )
        rows.append(row)
        if status == "REGRESSED":
            regressed.append(row)

    return ComparisonReport(
        rows=rows,
        regressed=regressed,
        baseline_only=baseline_only,
        candidate_only=candidate_only,
        max_regression_pct=max_regression_pct,
        min_abs_ns=min_abs_ns,
    )


def format_ns(value: float) -> str:
    abs_v = abs(value)
    if abs_v >= 1_000_000.0:
        return f"{value / 1_000_000.0:,.2f} ms"
    if abs_v >= 1_000.0:
        return f"{value / 1_000.0:,.2f} us"
    return f"{value:,.2f} ns"


def render_markdown(report: ComparisonReport) -> str:
    lines: list[str] = [
        "# Nightly Benchmark Comparison",
        "",
        f"- **Matched benchmarks:** {len(report.rows)}",
        f"- **Regressions:** {len(report.regressed)} (threshold: > {report.max_regression_pct:.1f}% AND >= {report.min_abs_ns:.1f} ns)",
        f"- **Baseline-only:** {len(report.baseline_only)} | **Candidate-only:** {len(report.candidate_only)}",
        "",
        "| Benchmark | Baseline Median | Candidate Median | Delta | Change | Status |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in report.rows:
        pct_str = "+inf%" if math.isinf(row.pct_change) else f"{row.pct_change:+.2f}%"
        delta_sign = "+" if row.delta_ns > 0 else ""
        lines.append(
            f"| `{row.key.label()}` | {format_ns(row.baseline_ns)} | {format_ns(row.candidate_ns)} "
            f"| {delta_sign}{format_ns(row.delta_ns)} | {pct_str} | **{row.status}** |"
        )
    if report.baseline_only:
        lines.extend(["", "### Baseline-Only Benchmarks"])
        for k in report.baseline_only:
            lines.append(f"- `{k.label()}`")
    if report.candidate_only:
        lines.extend(["", "### Candidate-Only Benchmarks"])
        for k in report.candidate_only:
            lines.append(f"- `{k.label()}`")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare corexml-benchmarks JSONL baseline vs candidate files."
    )
    parser.add_argument(
        "--baseline",
        nargs="+",
        required=True,
        type=pathlib.Path,
        help="Baseline JSONL file(s).",
    )
    parser.add_argument(
        "--candidate",
        nargs="+",
        required=True,
        type=pathlib.Path,
        help="Candidate JSONL file(s).",
    )
    parser.add_argument(
        "--max-regression-pct",
        type=float,
        default=15.0,
        help="Maximum allowed median latency regression percentage (default: 15.0).",
    )
    parser.add_argument(
        "--min-abs-ns",
        type=float,
        default=25.0,
        help="Minimum absolute nanosecond regression floor to ignore noise (default: 25.0).",
    )
    parser.add_argument(
        "--markdown-out",
        type=pathlib.Path,
        default=None,
        help="Optional output path for the Markdown comparison table.",
    )
    args = parser.parse_args(argv)

    try:
        baseline = load_jsonl_files(args.baseline)
        candidate = load_jsonl_files(args.candidate)
        report = compare_samples(
            baseline,
            candidate,
            max_regression_pct=args.max_regression_pct,
            min_abs_ns=args.min_abs_ns,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not report.rows:
        print("ERROR: zero matched benchmarks between baseline and candidate", file=sys.stderr)
        return 2

    md = render_markdown(report)
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md, encoding="utf-8")
    else:
        print(md)

    if report.regressed:
        print(
            f"BENCHMARK_REGRESSION_DETECTED ({len(report.regressed)} regression(s))",
            file=sys.stderr,
        )
        return 1
    print(f"BENCHMARK_COMPARE_OK ({len(report.rows)} matched, 0 regressions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
