#!/usr/bin/env python3
"""Repository hygiene, documentation link, zero-unsafe, and package verifier for corexml-rs.

Uses only the Python 3 standard library. Run with:
    python3 -I -B tools/verify-repo.py [--check-packages]
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
import tomllib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

CORE_TIER = {
    "corexml-core",
    "corexml-dom",
    "corexml-derive",
    "corexml-serialization",
    "corexml-lint",
    "corexml-c14n",
    "corexml-crypto",
    "corexml-http",
    "corexml-axum",
    "corexml-soap",
    "corexml-json",
    "corexml-schema",
    "corexml-xpath2",
}

PREVIEW_COMPANION = {
    "corexml-xpath",
    "corexml-schematron",
    "corexml-relaxng",
    "corexml-dtd-infoset",
    "corexml-catalogs",
    "corexml-linking",
    "corexml-trivia",
    "corexml-svg-sanitizer",
    "corexml-zip",
    "corexml-asic",
    "corexml-compression",
    "corexml-crypto-legacy",
    "corexml-xades",
    "corexml-saml2",
    "corexml-as4",
    "corexml-wsdl",
    "corexml-rm",
}

DOMAIN_COMPANION = {
    "corexml-iso20022",
    "corexml-xbrl",
    "corexml-fpml",
    "corexml-einvoicing",
    "corexml-taxfiling",
    "corexml-legaldocml",
    "corexml-niem",
    "corexml-codelists",
    "corexml-epub",
    "corexml-publishing",
    "corexml-s1000d",
    "corexml-manufacturing",
    "corexml-gpx",
    "corexml-kml",
    "corexml-gml",
    "corexml-geo-metadata",
    "corexml-timedtext",
    "corexml-dash",
    "corexml-imf",
    "corexml-broadcast",
    "corexml-buildtools",
    "corexml-localization",
}

TIER_PREFIX = {
    **{c: "[Core Tier] " for c in CORE_TIER},
    **{c: "[Preview Companion] " for c in PREVIEW_COMPANION},
    **{c: "[Domain Companion] " for c in DOMAIN_COMPANION},
}

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
UNSAFE_ITEM_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?unsafe(?:\s*\{|\s+(?:fn|impl|trait|extern|static|mod)\b)"
)
FORBIDDEN_TARBALL_RE = re.compile(r"(?:w3c_20130923|(?:^|/)corpus/|TRIBUTES\.md$|assets/icon\.png$)")


def strip_fenced_code(text: str) -> str:
    out: list[str] = []
    in_fence = False
    fence_char = ""
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            ch = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_char = ch
            elif stripped.startswith(fence_char):
                in_fence = False
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def extract_relative_links(md_text: str) -> list[str]:
    clean = strip_fenced_code(md_text)
    rels: list[str] = []
    for match in LINK_RE.finditer(clean):
        target = match.group(1).strip()
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        rels.append(target)
    return rels


def check_crates(errors: list[str]) -> list[str]:
    crates_dir = REPO_ROOT / "crates"
    publishable: list[str] = []

    for crate_dir in sorted(crates_dir.iterdir()):
        manifest = crate_dir / "Cargo.toml"
        if not manifest.is_file():
            continue
        name = crate_dir.name
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg = data.get("package", {})

        if name == "corexml-fuzz":
            if pkg.get("publish") is not False:
                errors.append(f"{manifest}: corexml-fuzz must set publish = false")
            continue

        if pkg.get("publish") is False:
            errors.append(f"{manifest}: unexpected publish = false on {name}")
            continue

        publishable.append(name)

        expected_prefix = TIER_PREFIX.get(name)
        if expected_prefix is None:
            errors.append(f"{manifest}: crate {name} is missing from TIER_PREFIX table")
        else:
            desc = pkg.get("description", "")
            if not desc.startswith(expected_prefix):
                errors.append(
                    f"{manifest}: description must start with {expected_prefix!r} (got {desc[:40]!r})"
                )

        if pkg.get("readme") != "README.md":
            errors.append(
                f"{manifest}: readme must be 'README.md' (got {pkg.get('readme')!r})"
            )

        readme = crate_dir / "README.md"
        if not readme.is_file():
            errors.append(f"{readme}: missing per-crate README.md")
            continue

        readme_text = readme.read_text(encoding="utf-8")
        if "> **Package Tier:**" not in readme_text:
            errors.append(f"{readme}: missing '> **Package Tier:**' callout")

        rel_links = extract_relative_links(readme_text)
        if rel_links:
            errors.append(
                f"{readme}: publishable crate README must have 0 relative links (found: {rel_links})"
            )

    if len(publishable) != 52:
        errors.append(f"Expected 52 publishable crates, found {len(publishable)}")

    return publishable


def check_repo_links(errors: list[str]) -> None:
    md_files: list[pathlib.Path] = []
    md_files.extend(sorted(REPO_ROOT.glob("*.md")))
    md_files.extend(sorted((REPO_ROOT / "docs").glob("*.md")))
    for extra in (
        REPO_ROOT / "samples" / "README.md",
        REPO_ROOT / "benchmarks" / "README.md",
        REPO_ROOT / "benchmarks" / "results" / "summary.md",
        REPO_ROOT / "crates" / "corexml-fuzz" / "README.md",
    ):
        if extra.is_file():
            md_files.append(extra)

    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for target in extract_relative_links(text):
            clean_target = target.split("#", 1)[0].split("?", 1)[0]
            if not clean_target:
                continue
            resolved = (md.parent / clean_target).resolve()
            try:
                resolved.relative_to(REPO_ROOT.resolve())
            except ValueError:
                errors.append(f"{md.relative_to(REPO_ROOT)}: link escapes repo root: {target}")
                continue
            if not resolved.exists():
                errors.append(
                    f"{md.relative_to(REPO_ROOT)}: broken relative link {target!r} -> {resolved}"
                )


def check_zero_unsafe(errors: list[str]) -> None:
    crates_dir = REPO_ROOT / "crates"
    lib_count = 0
    for crate_dir in sorted(crates_dir.iterdir()):
        lib_rs = crate_dir / "src" / "lib.rs"
        if not lib_rs.is_file():
            continue
        lib_count += 1
        lib_text = lib_rs.read_text(encoding="utf-8")
        if not re.search(r"^#!\[forbid\(unsafe_code\)\]", lib_text, re.M):
            errors.append(f"{lib_rs.relative_to(REPO_ROOT)}: missing #![forbid(unsafe_code)]")

        for rs in sorted((crate_dir / "src").rglob("*.rs")):
            for lineno, line in enumerate(rs.read_text(encoding="utf-8").splitlines(), 1):
                if UNSAFE_ITEM_RE.match(line):
                    errors.append(
                        f"{rs.relative_to(REPO_ROOT)}:{lineno}: forbidden unsafe item: {line.strip()}"
                    )

    if lib_count != 53:
        errors.append(f"Expected 53 crates/*/src/lib.rs files, found {lib_count}")


def check_no_stale_tefca_rs(errors: list[str]) -> None:
    targets: list[pathlib.Path] = [REPO_ROOT / "README.md"]
    targets.extend(sorted((REPO_ROOT / "docs").glob("*.md")))
    targets.extend(sorted((REPO_ROOT / "crates").glob("*/README.md")))
    for extra in (
        REPO_ROOT / "samples" / "README.md",
        REPO_ROOT / "benchmarks" / "README.md",
    ):
        if extra.is_file():
            targets.append(extra)

    for path in targets:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(r"\btefca-rs\b", text, re.I):
            errors.append(
                f"{path.relative_to(REPO_ROOT)}: stale 'tefca-rs' reference found (use 'corehie-rs')"
            )


def check_packages(publishable: list[str], errors: list[str]) -> None:
    for crate in publishable:
        proc = subprocess.run(
            ["cargo", "package", "--list", "--allow-dirty", "-p", crate],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(
                f"cargo package --list failed for {crate}: {proc.stderr.strip()}"
            )
            continue
        files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if "README.md" not in files:
            errors.append(f"{crate}: packaged file list is missing README.md")
        leaks = [f for f in files if FORBIDDEN_TARBALL_RE.search(f)]
        if leaks:
            errors.append(f"{crate}: tarball leaks forbidden/repo-only files: {leaks}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify corexml-rs repository hygiene.")
    parser.add_argument(
        "--check-packages",
        action="store_true",
        help="Run cargo package --list --allow-dirty across all 52 publishable crates.",
    )
    args = parser.parse_args()

    errors: list[str] = []
    publishable = check_crates(errors)
    check_repo_links(errors)
    check_zero_unsafe(errors)
    check_no_stale_tefca_rs(errors)
    if args.check_packages:
        check_packages(publishable, errors)

    if errors:
        print(f"REPO_VERIFY_FAILED ({len(errors)} issue(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    pkg_note = " + 52 cargo package --list checks" if args.check_packages else ""
    print(f"REPO_VERIFY_ALL_OK (52 publishable crates, links, zero-unsafe, clean naming{pkg_note})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
