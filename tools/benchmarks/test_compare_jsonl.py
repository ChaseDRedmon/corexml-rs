#!/usr/bin/env python3
"""Unit tests for tools/benchmarks/compare_jsonl.py."""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import compare_jsonl  # noqa: E402


def write_jsonl(path: pathlib.Path, rows: list[dict[str, object]]) -> None:
    content = "\n".join(json.dumps(r) for r in rows) + "\n"
    path.write_text(content, encoding="utf-8")


class CompareJsonlTests(unittest.TestCase):
    def test_pass_regression_noise_floor_and_improvement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            base = root / "base.jsonl"
            cand = root / "cand.jsonl"
            md_out = root / "report.md"

            write_jsonl(
                base,
                [
                    {"bench": "Flat", "op": "Read", "mode": "derive", "median_ns": 160.0},
                    {"bench": "Flat", "op": "Write", "mode": "derive", "median_ns": 60.0},
                    {"bench": "Nested", "op": "Read", "mode": "derive", "median_ns": 1000.0},
                    {"bench": "OldOnly", "op": "Read", "mode": "derive", "median_ns": 500.0},
                ],
            )
            write_jsonl(
                cand,
                [
                    # +10 ns on 160 ns (+6.25%) -> PASS
                    {"bench": "Flat", "op": "Read", "mode": "derive", "median_ns": 170.0},
                    # +15 ns on 60 ns (+25%) but below min_abs_ns=25 -> PASS (noise floor)
                    {"bench": "Flat", "op": "Write", "mode": "derive", "median_ns": 75.0},
                    # -250 ns on 1000 ns (-25%) -> IMPROVED
                    {"bench": "Nested", "op": "Read", "mode": "derive", "median_ns": 750.0},
                    {"bench": "NewOnly", "op": "Read", "mode": "derive", "median_ns": 200.0},
                ],
            )

            rc = compare_jsonl.main(
                [
                    "--baseline",
                    str(base),
                    "--candidate",
                    str(cand),
                    "--max-regression-pct",
                    "15.0",
                    "--min-abs-ns",
                    "25.0",
                    "--markdown-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 0)
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("IMPROVED", md)
            self.assertIn("Flat / Read / derive", md)
            self.assertIn("Flat / Write / derive", md)
            self.assertIn("OldOnly / Read / derive", md)
            self.assertIn("NewOnly / Read / derive", md)

    def test_detects_regression_and_returns_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            base = root / "base.jsonl"
            cand = root / "cand.jsonl"
            md_out = root / "report.md"

            write_jsonl(
                base,
                [
                    {"bench": "Flat", "op": "Read", "mode": "derive", "median_ns": 200.0},
                    {"bench": "Flat", "op": "Read", "mode": "serde_bridge", "median_ns": 500.0},
                ],
            )
            write_jsonl(
                cand,
                [
                    {"bench": "Flat", "op": "Read", "mode": "derive", "median_ns": 210.0},
                    # +150 ns (+30%) -> REGRESSED
                    {"bench": "Flat", "op": "Read", "mode": "serde_bridge", "median_ns": 650.0},
                ],
            )

            rc = compare_jsonl.main(
                [
                    "--baseline",
                    str(base),
                    "--candidate",
                    str(cand),
                    "--max-regression-pct",
                    "15.0",
                    "--min-abs-ns",
                    "25.0",
                    "--markdown-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 1)
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("REGRESSED", md)
            self.assertIn("Flat / Read / serde_bridge", md)

    def test_zero_matched_benchmarks_fails_closed_with_exit_code_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            base = root / "base.jsonl"
            cand = root / "cand.jsonl"

            write_jsonl(base, [{"bench": "A", "op": "Read", "mode": "derive", "median_ns": 100.0}])
            write_jsonl(cand, [{"bench": "B", "op": "Read", "mode": "derive", "median_ns": 100.0}])

            rc = compare_jsonl.main(["--baseline", str(base), "--candidate", str(cand)])
            self.assertEqual(rc, 2)

    def test_supports_micro_crypto_and_companions_schemas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            base_micro = root / "base_micro.jsonl"
            base_crypto = root / "base_crypto.jsonl"
            base_comp = root / "base_comp.jsonl"
            cand_micro = root / "cand_micro.jsonl"
            cand_crypto = root / "cand_crypto.jsonl"
            cand_comp = root / "cand_comp.jsonl"
            md_out = root / "report.md"

            write_jsonl(
                base_micro,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "bench": "Flat",
                        "op": "Read",
                        "mode": "derive",
                        "median_ns": 150.0,
                        "p95_ns": 165.0,
                    }
                ],
            )
            write_jsonl(
                base_crypto,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "suite": "clinical-4k",
                        "op": "sign",
                        "alg": "ECDSA-P256",
                        "median_us": 40.0,
                        "p95_us": 45.0,
                    }
                ],
            )
            write_jsonl(
                base_comp,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "crate": "corexml-xpath",
                        "workload": "sum-500-orders",
                        "median_us": 120.0,
                        "p95_us": 130.0,
                    }
                ],
            )

            write_jsonl(
                cand_micro,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "bench": "Flat",
                        "op": "Read",
                        "mode": "derive",
                        "median_ns": 155.0,
                        "p95_ns": 170.0,
                    }
                ],
            )
            write_jsonl(
                cand_crypto,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "suite": "clinical-4k",
                        "op": "sign",
                        "alg": "ECDSA-P256",
                        "median_us": 52.0,
                        "p95_us": 56.0,
                    }
                ],
            )
            write_jsonl(
                cand_comp,
                [
                    {
                        "lang": "rust",
                        "engine": "corexml-rs",
                        "crate": "corexml-xpath",
                        "workload": "sum-500-orders",
                        "median_us": 90.0,
                        "p95_us": 98.0,
                    }
                ],
            )

            rc = compare_jsonl.main(
                [
                    "--baseline",
                    str(base_micro),
                    str(base_crypto),
                    str(base_comp),
                    "--candidate",
                    str(cand_micro),
                    str(cand_crypto),
                    str(cand_comp),
                    "--max-regression-pct",
                    "20.0",
                    "--min-abs-ns",
                    "25.0",
                    "--markdown-out",
                    str(md_out),
                ]
            )
            # crypto regressed +30% (40us -> 52us = 40000ns -> 52000ns)
            self.assertEqual(rc, 1)
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("Flat / Read / derive", md)
            self.assertIn("clinical-4k / sign / ECDSA-P256", md)
            self.assertIn("corexml-xpath / sum-500-orders", md)
            self.assertIn("REGRESSED", md)
            self.assertIn("IMPROVED", md)


if __name__ == "__main__":
    unittest.main()
