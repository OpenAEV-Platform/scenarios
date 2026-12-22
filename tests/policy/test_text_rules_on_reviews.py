"""The text rules (POL-013 to POL-016) replayed on what the reviewers judged: each defect they sent
back is found on the entry as the bot first pushed it, and the content they approved, the merged
versions and the catalogue, raises nothing but the defects of the entries listed below, which
were merged before these reviews and wait for their fix. A rule becomes blocking only once that
list is empty."""

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from scenario_tools.domain.policy.registry import rule_findings
from scenario_tools.domain.policy.rule import EntryContent
from tests.domain.policy.cases import DATA

ROOT = Path(__file__).parents[2]
CORPUS = ROOT / "tests" / "data" / "review-replay"
RULES = {
    "target-declared": "POL-013",
    "version-stated": "POL-014",
    "outcome-promise": "POL-015",
    "placeholder": "POL-016",
}
# Approved content that breaks a rule: merged before the reviews, fixed by a new version.
KNOWN: dict[str, frozenset[str]] = {
    "scenarios/vulnerabilities/cve-2024-21887-ivanti-connect-secure-command-injection": frozenset(
        {"POL-013", "POL-014"}
    ),
    "scenarios/vulnerabilities/cve-2025-61882-oracle-ebs-concurrent-processing": frozenset(
        {"POL-013", "POL-014", "POL-016"}
    ),
    "scenarios/vulnerabilities/cve-2026-142748-nemesiis-iis-aspnet-code-injection": frozenset(
        {"POL-013", "POL-014", "POL-015"}
    ),
    "scenarios/vulnerabilities/cve-2026-3055-netscaler-saml-idp-memory-overread": frozenset(
        {"POL-013", "POL-014", "POL-016"}
    ),
}
# The merged versions of the pull requests that brought those entries.
KNOWN_MERGED = {355, 357, 378, 380}


def _content(directory: Path, entry: str) -> EntryContent | None:
    """The entry at ``directory`` as the rules read it, or nothing when its files are not the
    entry's (the bot once pushed an archive as scenario.json)."""
    try:
        declared = yaml.safe_load((directory / "scenario.yaml").read_text())
        stored = json.loads((directory / "scenario.json").read_text())
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return EntryContent(entry, frozenset({"scenario.yaml", "scenario.json"}), declared, stored)


def _codes(content: EntryContent) -> frozenset[str]:
    return frozenset(code for code in RULES.values() if rule_findings(code, DATA, content))


def _reviewed() -> list[tuple[int, dict[str, Any]]]:
    return sorted(
        (int(path.parent.name.removeprefix("pr-")), yaml.safe_load(path.read_text()))
        for path in CORPUS.glob("pr-*/reasons.yaml")
    )


@pytest.mark.parametrize(("number", "reasons"), _reviewed(), ids=lambda value: str(value))
def test_each_defect_a_reviewer_sent_back_is_found_on_the_first_push(
    number: int, reasons: dict[str, Any]
) -> None:
    content = _content(CORPUS / f"pr-{number}" / "first", reasons["entry"])
    wanted = {RULES[r["rule"]] for r in reasons.get("reasons") or [] if r["rule"] in RULES}
    if content is None:
        assert not wanted, "an entry the rules cannot read had a defect they cover"
        return

    assert wanted <= _codes(content)


@pytest.mark.parametrize(
    "number", [number for number, _ in _reviewed()], ids=lambda value: str(value)
)
def test_a_merged_version_raises_nothing_unless_it_waits_for_its_fix(number: int) -> None:
    reasons = yaml.safe_load((CORPUS / f"pr-{number}" / "reasons.yaml").read_text())
    merged = CORPUS / f"pr-{number}" / "merged"
    content = _content(merged, reasons["entry"]) if merged.is_dir() else None
    if content is None:
        pytest.skip("not merged")

    assert bool(_codes(content)) == (number in KNOWN_MERGED)


def test_the_catalogue_raises_nothing_but_the_entries_that_wait_for_their_fix() -> None:
    found = {}
    for metadata in sorted(ROOT.glob("scenarios/*/*/scenario.yaml")):
        entry = metadata.parent.relative_to(ROOT).as_posix()
        content = _content(metadata.parent, entry)
        assert content is not None
        if codes := _codes(content):
            found[entry] = codes

    assert found == KNOWN
