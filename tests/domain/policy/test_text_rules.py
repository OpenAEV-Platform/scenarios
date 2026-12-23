"""The rules on the public text of an entry, each drawn from what reviewers sent back: a manual
target left undeclared (POL-013), an OpenAEV version that is not the one required (POL-014), a
promise of an expectation result (POL-015) and a placeholder left in the text (POL-016)."""

from typing import Any

import pytest

from scenario_tools.domain.policy.registry import rule_findings
from scenario_tools.domain.policy.rule import EntryContent
from scenario_tools.domain.shared.finding import Severity
from tests.domain.policy.cases import CASES, DATA, ENTRY

REQUIRES = {"openaev": ">=3.261016.0", "edition": "CE", "injectors": ["openaev_nuclei"]}


def _entry(
    description: str = "Detects a flaw.",
    *,
    inject_description: str = "Runs one template.",
    targets: str = "host.example.com",
    declared_targets: list[Any] | None = None,
    requires: dict[str, Any] | None = None,
) -> EntryContent:
    declared: dict[str, Any] = {
        "description": description,
        "requires": REQUIRES if requires is None else requires,
        "targets": (
            [{"placeholder": "appliances", "description": "Replaces host.example.com."}]
            if declared_targets is None
            else declared_targets
        ),
    }
    stored = {
        "scenario_information": {"scenario_name": "x", "scenario_description": description},
        "scenario_injects": [
            {
                "inject_title": "1. Detect",
                "inject_description": inject_description,
                "inject_content": {"target_selector": "manual", "targets": targets},
            }
        ],
    }
    return EntryContent(ENTRY, frozenset({"scenario.yaml", "scenario.json"}), declared, stored)


def _found(code: str, entry: EntryContent) -> list[tuple[str, str]]:
    return [(finding.path, finding.field) for finding in rule_findings(code, DATA, entry)]


class TestDeclaredTargets:
    def test_a_manual_target_named_by_a_targets_entry_passes(self) -> None:
        assert _found("POL-013", _entry()) == []

    def test_a_manual_target_no_targets_entry_names_is_said(self) -> None:
        found = rule_findings("POL-013", DATA, _entry(declared_targets=[]))

        assert [(f.path, f.field, f.severity) for f in found] == [
            (f"{ENTRY}/scenario.yaml", "/targets", Severity.BLOCKING)
        ]
        assert found[0].message == (
            "an inject scans the manual target host.example.com, which no entry of "
            "targets names: add one whose description says what the user puts in its place"
        )

    def test_each_of_several_manual_targets_must_be_named(self) -> None:
        entry = _entry(targets="host.example.com, other.example.org")

        assert len(rule_findings("POL-013", DATA, entry)) == 1

    @pytest.mark.parametrize("selector", ["assets", "asset_groups", None])
    def test_an_inject_with_no_manual_target_needs_no_targets_entry(
        self, selector: str | None
    ) -> None:
        entry = _entry(declared_targets=[])
        inject = entry.stored["scenario_injects"][0]  # type: ignore[index]
        inject["inject_content"] = {"target_selector": selector, "targets": "host.example.com"}

        assert _found("POL-013", entry) == []


class TestStatedVersion:
    @pytest.mark.parametrize(
        "text",
        [
            "Needs OpenAEV >=3.261016.0 and the Nuclei injector.",
            "Prerequisites: openaev >= 3.261016.0.",
            "Runs on any platform.",
        ],
    )
    def test_the_required_version_or_none_passes(self, text: str) -> None:
        assert _found("POL-014", _entry(text)) == []

    @pytest.mark.parametrize(
        "text",
        [
            "Needs OpenAEV >=1.18.0.",
            "openaev >= 1.x is enough",
            "Requires openaev >= community.",
            'a raw requires {openaev: ">=1.18", injectors: []} block',
            "OpenAEV ≥ 1.11",
        ],
    )
    def test_another_version_in_the_text_is_said(self, text: str) -> None:
        assert _found("POL-014", _entry(text)) == [
            (f"{ENTRY}/scenario.yaml", "/description"),
            (f"{ENTRY}/scenario.json", "/scenario_information/scenario_description"),
        ]

    def test_an_inject_description_is_read_too(self) -> None:
        found = _found("POL-014", _entry(inject_description="Needs OpenAEV >=1.18."))

        assert found == [(f"{ENTRY}/scenario.json", "/scenario_injects/0/inject_description")]


class TestOutcomePromise:
    @pytest.mark.parametrize(
        "text",
        [
            "Expectation: DETECTION (score 100).",
            "Scored on a DETECTION expectation (score 100).",
            "Expectations: DETECTION of the version scan",
            "DETECTION expectation, score 100",
        ],
    )
    def test_a_promised_result_is_said(self, text: str) -> None:
        assert _found("POL-015", _entry(inject_description=text)) == [
            (f"{ENTRY}/scenario.json", "/scenario_injects/0/inject_description")
        ]

    @pytest.mark.parametrize(
        "text",
        [
            "Security monitoring should alert on the probe.",
            "A detection rule on the web server's logs sees the request.",
            "The CVSS score of the flaw is 9.8.",
        ],
    )
    def test_a_text_that_promises_no_result_passes(self, text: str) -> None:
        assert _found("POL-015", _entry(inject_description=text)) == []


class TestPlaceholder:
    @pytest.mark.parametrize(
        "text",
        [
            "Point it at {{TARGET_HOST}}.",
            "Set {{sma1000_workplace_host}} first.",
            "Replace the SPLUNK_TARGET_HOST placeholder.",
            "Scan TARGET_GAIA_ASSET_GROUP.",
            "TODO: describe the expected alert.",
        ],
    )
    def test_a_placeholder_left_in_the_text_is_said(self, text: str) -> None:
        assert _found("POL-016", _entry(text)) == [
            (f"{ENTRY}/scenario.yaml", "/description"),
            (f"{ENTRY}/scenario.json", "/scenario_information/scenario_description"),
        ]

    @pytest.mark.parametrize(
        "text",
        [
            "The template calls back {{interactsh-url}}.",
            "It requests {{BaseURL}}/login and {{Hostname}}.",
            "It reads AWS_REGION from the environment.",
            "Scans host.example.com, which you replace.",
        ],
    )
    def test_a_template_variable_or_a_plain_word_passes(self, text: str) -> None:
        assert _found("POL-016", _entry(text)) == []


def test_a_text_field_that_is_not_text_is_left_to_the_schema() -> None:
    entry = _entry(declared_targets=["appliances", {"placeholder": "x", "description": 7}])
    entry.stored["scenario_information"]["scenario_description"] = 7  # type: ignore[index]

    assert _found("POL-016", entry) == []
    assert len(rule_findings("POL-013", DATA, entry)) == 1  # host.example.com is named nowhere


@pytest.mark.parametrize("code", ["POL-013", "POL-014", "POL-015", "POL-016"])
def test_a_defect_of_the_text_blocks(code: str) -> None:
    _, broken = CASES[code]

    found = rule_findings(code, DATA, broken)

    assert {finding.severity for finding in found} == {Severity.BLOCKING}


def test_an_entry_with_no_text_and_no_required_version_raises_nothing() -> None:
    entry = EntryContent(ENTRY, frozenset(), {"requires": {}}, {"scenario_injects": [{}]})

    for code in ("POL-013", "POL-014", "POL-015", "POL-016"):
        assert _found(code, entry) == []


def test_a_promise_without_a_manual_target_is_an_expectation_the_run_records() -> None:
    entry = _entry(inject_description="Expectation: DETECTION.")
    inject = entry.stored["scenario_injects"][0]  # type: ignore[index]
    inject["inject_content"] = {"target_selector": "assets"}

    assert _found("POL-015", entry) == []


def test_manual_targets_that_are_not_text_are_left_to_the_schema() -> None:
    entry = _entry(declared_targets=[])
    inject = entry.stored["scenario_injects"][0]  # type: ignore[index]
    inject["inject_content"] = {"target_selector": "manual", "targets": ["host.example.com"]}

    assert _found("POL-013", entry) == []


LONG = "a" * 90


def _messages(code: str, entry: EntryContent) -> list[str]:
    return [finding.message for finding in rule_findings(code, DATA, entry)]


def test_each_message_says_what_to_do_and_cuts_what_it_quotes() -> None:
    assert _messages("POL-013", _entry(targets=f"{LONG}.example.com", declared_targets=[])) == [
        f"an inject scans the manual target {('a' * 80)}, which no entry of targets names: add "
        "one whose description says what the user puts in its place"
    ]
    assert _messages("POL-014", _entry(inject_description="Needs OpenAEV >=1.18.")) == [
        "the text states OpenAEV 1.18, while requires.openaev is >=3.261016.0: state "
        "3.261016.0, or no version"
    ]
    assert _messages("POL-015", _entry(inject_description="Expectation: DETECTION.")) == [
        "the text promises an expectation result (Expectation: DETECTION), which a run on a "
        "manual target never records: say what to look for instead"
    ]
    assert _messages("POL-016", _entry(inject_description="Scan {{TARGET_HOST}}.")) == [
        "the text holds a placeholder, {{TARGET_HOST}}: name the manual target the inject "
        "scans, or write the text out"
    ]
    assert _messages("POL-016", _entry(inject_description=f"Scan {{{{{LONG[:70]}}}}}.")) == [
        f"the text holds a placeholder, {{{{{'a' * 58}: name the manual target the inject "
        "scans, or write the text out"
    ]


def test_a_version_with_a_suffix_is_another_version() -> None:
    assert len(_messages("POL-014", _entry("Needs OpenAEV >=3.261016.0X."))) == 2


@pytest.mark.parametrize(
    ("declared", "stored"), [(None, None), ("text", "text"), ({"requires": "x"}, {"a": 1})]
)
def test_an_entry_of_another_shape_is_left_to_the_schema(declared: object, stored: object) -> None:
    entry = EntryContent(ENTRY, frozenset(), declared, stored)  # type: ignore[arg-type]

    for code in ("POL-013", "POL-014", "POL-015", "POL-016"):
        assert _found(code, entry) == []


def test_a_target_description_is_public_text() -> None:
    entry = _entry(declared_targets=[{"placeholder": "x", "description": "Use {{XO_TARGET}}."}])

    assert _found("POL-016", entry) == [(f"{ENTRY}/scenario.yaml", "/targets/0/description")]


def test_a_manual_target_of_a_later_inject_is_read_too() -> None:
    entry = _entry(declared_targets=[])
    first = {"inject_content": {"target_selector": "assets"}}
    entry.stored["scenario_injects"].insert(0, first)  # type: ignore[index]

    assert len(rule_findings("POL-013", DATA, entry)) == 1
