from __future__ import annotations

import re
from pathlib import Path

from payoutwatch.codes import CODES, SOURCES
from payoutwatch.posture import CHECKS

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "payoutwatch"


def test_every_code_is_documented_and_no_stale_codes() -> None:
    doc = (ROOT / "docs" / "codes.md").read_text()
    rows = set(re.findall(r"^\| `(PW-[A-Z0-9-]+)` \|", doc, re.M))
    assert rows == set(CODES)


def test_codes_doc_matches_family_and_severity() -> None:
    rows = re.findall(
        r"^\| `(PW-[A-Z0-9-]+)` \| (\w) \| (\w+) \|", (ROOT / "docs" / "codes.md").read_text(), re.M
    )
    assert rows
    for code, fam, sev in rows:
        assert CODES[code][:2] == (fam, sev), code


def test_every_emitted_code_is_registered_and_used() -> None:
    src = "".join(p.read_text() for p in SRC.glob("*.py") if p.name != "codes.py")
    emitted = set(re.findall(r'"(PW-[A-Z0-9]+(?:-[A-Z0-9]+)*)"', src))
    assert emitted == set(CODES)


def test_posture_sources_agree_with_registry() -> None:
    key = {"0046": "ciad-0046", "0058": "ciad-0058", "fbi": "fbi-flash"}
    for code, _keys, _check, _q, src in CHECKS:
        assert CODES[code][2] == key[src], code
    assert {c[0] for c in CHECKS} == {c for c, v in CODES.items() if v[0] == "P"}


def test_sources_are_primary_or_marked_own() -> None:
    for k, (cite, url) in SOURCES.items():
        if k == "own":
            assert url == ""
        else:
            assert url.startswith(("https://www.cert-in.org.in/", "https://www.ic3.gov/")), k
            assert url in (ROOT / "docs" / "sources.md").read_text()
            assert cite


def test_attribution_and_disclaimer() -> None:
    readme = (ROOT / "README.md").read_text()
    assert "Built and maintained by Art Akopian, CEO of [Banrox](https://banrox.com)." in readme
    for name in ["README.md", "SKILL.md", "CITATION.cff", "llms.txt", "pyproject.toml"]:
        assert "not legal advice" in " ".join((ROOT / name).read_text().split()), name


def test_readme_example_output_is_current(capsys: object) -> None:
    from payoutwatch.cli import main

    ex = ROOT / "examples"
    args = ["scan", str(ex / "events.jsonl"), "--policy", str(ex / "policy.toml")]
    for flag, f in [
        ("--approved", "approved.csv"),
        ("--beneficiaries", "beneficiaries.csv"),
        ("--credentials", "credentials.csv"),
        ("--baseline", "baseline.jsonl"),
    ]:
        args += [flag, str(ex / f)]
    main(args)
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    readme = (ROOT / "README.md").read_text()
    for line in out.splitlines()[:12]:
        if line.strip() and not line.startswith("  codes:"):
            assert line in readme, line
