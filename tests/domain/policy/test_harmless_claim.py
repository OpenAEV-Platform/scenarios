"""POL-017: the public text makes no claim that the test is harmless, in a word or by saying what
it does not do to its target. No check can prove it, and every text reviewers found wrong about
what a test does to its target claimed it."""

import pytest

from scenario_tools.domain.policy.registry import rule_findings
from scenario_tools.domain.policy.rule import EntryContent
from scenario_tools.domain.shared.finding import Severity
from tests.domain.policy.cases import DATA, ENTRY


def _entry(text: str, *, inject_text: str = "Runs one template.") -> EntryContent:
    declared = {"description": text, "targets": []}
    stored = {
        "scenario_information": {"scenario_name": "x"},
        "scenario_injects": [
            {
                "inject_description": inject_text,
                "inject_content": {"target_selector": "assets"},
            }
        ],
    }
    return EntryContent(ENTRY, frozenset({"scenario.yaml", "scenario.json"}), declared, stored)


def _messages(entry: EntryContent) -> list[str]:
    return [finding.message for finding in rule_findings("POL-017", DATA, entry)]


@pytest.mark.parametrize(
    "claim",
    [
        "read-only",
        "Read only",
        "readonly",
        "it only reads the banner",
        "only read",
        "benign",
        "harmless",
        "inert",
        "passive",
        "passively",
        "safe-by-design",
        "safe by design",
        "safe to run",
        "detection-only",
        "detection only",
        "non-intrusive",
        "nonintrusive",
        "not intrusive",
        "non-destructive",
        "not destructive",
        "non-state-changing",
        "not state-changing",
        "no state change",
        "no state changes",
        "no side effect",
        "no side-effects",
        "the only side effect is reverted",
        "performs no writes",
        "makes no write",
        "no write",
        "drops no files",
        "no file written",
        "no files are written",
        "no file is dropped",
        "nothing is written",
        "nothing is left",
        "nothing is changed",
        "nothing is modified",
        "no shell",
        "no code execution",
        "no command execution",
        "does not modify the target",
        "does not change",
        "does not write",
        "does not execute",
        "does not alter",
        "cannot execute",
        "cannot auto-execute",
        "innocuous",
        "non-invasive",
        "safe for production",
        "it does not exploit the flaw",
        "it runs no code on the target",
        "it runs no command",
        "it creates or changes nothing",
        "it creates, writes or changes nothing",
        "nothing is created or changed",
        "there is nothing to clean up",
        "nothing needs to be removed",
        "it leaves nothing behind",
        "it touches nothing",
        "no payload is dropped",
        "without changing the target",
        "it never writes to disk",
        "it doesn't modify the target",
        "no persistence",
        "no cleanup is needed",
    ],
)
def test_each_claim_of_the_list_is_said(claim: str) -> None:
    assert _messages(_entry(f"The check is {claim}.")) != []


@pytest.mark.parametrize(
    "text",
    [
        "On a vulnerable host the check runs `id` and reads its output.",
        "It writes a marker file, which the cleanup removes.",
        "Inertia of the patch cycle makes the flaw common.",
        "Harmful on a vulnerable host: it writes a session file.",
        "The template reads /etc/passwd through the traversal.",
        "Run it on your own assets only.",
        "It needs no executor, and no account on the target.",
        "Note that the run sends one request.",
        "No credential is needed.",
        "Nothing else is sent.",
        "The template does run `id` on a vulnerable host.",
    ],
)
def test_a_text_that_says_what_the_test_does_passes(text: str) -> None:
    assert _messages(_entry(text)) == []


def test_the_claim_is_reported_on_the_text_that_makes_it() -> None:
    found = rule_findings("POL-017", DATA, _entry("Scans.", inject_text="Inert probe."))

    assert [(f.path, f.field, f.severity) for f in found] == [
        (f"{ENTRY}/scenario.json", "/scenario_injects/0/inject_description", Severity.INFO)
    ]


def test_a_text_with_several_claims_is_reported_once_with_the_first() -> None:
    assert _messages(_entry("Read-only and harmless.")) == [
        "the text claims the test is harmless (Read-only), which no check can prove: say "
        "what it sends and what it does on a vulnerable target"
    ]


def test_each_text_that_claims_is_reported() -> None:
    assert len(_messages(_entry("Benign.", inject_text="Inert."))) == 2


def test_an_entry_of_another_shape_is_left_to_the_schema() -> None:
    entry = EntryContent(ENTRY, frozenset(), None, "text")

    assert _messages(entry) == []
