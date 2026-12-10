"""The rules of a step, read in full: every refusal of a step, in order."""

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from scenario_tools.domain.policy.step_rules import step_refusals
from scenario_tools.domain.shared.workflow import (
    STEP_DATA_UNREADABLE,
    STEP_INJECTOR,
    STEP_PAYLOAD,
    STEP_TARGETS,
    STEP_VALUE,
    Refusal,
)
from tests.support.workflow import KEYS

ROOT = Path(__file__).resolve().parents[3]
EXPORT = json.loads((ROOT / "tests" / "golden" / "chaining" / "two-steps.json").read_text())
STEP: dict[str, Any] = EXPORT["scenario_workflow"]["workflow_steps"][1]
AT = "/scenario_workflow/workflow_steps/1"
IMPLANT = "49229430-b5b5-431f-ba5b-f36f599b0144"


def _decode(text: str, field: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def _all(step: dict[str, Any]) -> list[Refusal]:
    return list(step_refusals(step, AT, KEYS.step_data, frozenset(), _decode))


def test_a_well_shaped_step_has_no_refusal() -> None:
    assert _all(STEP) == []


def test_an_unreadable_inject_is_the_last_refusal_of_its_step() -> None:
    assert _all({**STEP, "step_data": "not json"}) == [
        Refusal(STEP_DATA_UNREADABLE, f"{AT}/step_data")
    ]


def test_an_unreadable_content_still_lets_the_payload_and_injector_be_checked() -> None:
    data = json.loads(STEP["step_data"])
    data["inject_content"] = "not json"
    assert _all({**STEP, "step_data": data}) == [
        Refusal(STEP_DATA_UNREADABLE, f"{AT}/step_data/inject_content")
    ]


def test_a_contract_that_lists_an_unknown_injector_is_refused() -> None:
    data = json.loads(STEP["step_data"])
    data["inject_injector_contract"]["injector_contract_injectors"].append("unknown-injector")
    assert _all({**STEP, "step_data": data}) == [
        Refusal(STEP_INJECTOR, f"{AT}/step_data/inject_injector")
    ]


def test_each_text_is_decoded_under_the_name_of_its_field() -> None:
    data = json.loads(STEP["step_data"])
    data["inject_content"] = json.dumps(data["inject_content"])
    fields: list[str] = []

    def decode(text: str, field: str) -> Any:
        fields.append(field)
        return _decode(text, field)

    step = {**STEP, "step_data": json.dumps(data)}
    assert list(step_refusals(step, AT, KEYS.step_data, frozenset(), decode)) == []
    assert sorted(fields) == sorted(
        [
            "step_input",
            "step_output_parser",
            "step_data",
            "inject_content",
            "injector_contract_content",
        ]
    )


def _contract(change: Any) -> dict[str, Any]:
    data = json.loads(STEP["step_data"])
    change(data["inject_injector_contract"])
    return {**STEP, "step_data": data}


CONTENT_AT = f"{AT}/step_data/inject_injector_contract/injector_contract_content"


@pytest.mark.parametrize("kind", [[], {}])
def test_a_contract_field_of_an_odd_type_names_no_target(kind: object) -> None:
    def odd(contract: dict[str, Any]) -> None:
        contract["injector_contract_content"] = json.dumps({"fields": [{"key": "x", "type": kind}]})

    assert _all(_contract(odd)) == []


@pytest.mark.parametrize("content", ["not json", "[]", 5])
def test_a_contract_content_that_cannot_be_read_is_refused(content: object) -> None:
    def unreadable(contract: dict[str, Any]) -> None:
        contract["injector_contract_content"] = content

    assert _all(_contract(unreadable)) == [Refusal(STEP_DATA_UNREADABLE, CONTENT_AT)]


def test_a_contract_with_no_content_names_no_target() -> None:
    assert _all(_contract(lambda contract: contract.pop("injector_contract_content"))) == []


@pytest.mark.parametrize("listed", [["unknown-injector"], [IMPLANT]])
def test_an_injector_type_given_nowhere_is_refused(listed: list[str]) -> None:
    data = json.loads(STEP["step_data"])
    data.pop("inject_type")
    contract = data["inject_injector_contract"]
    contract.pop("injector_contract_injector_type")
    contract["injector_contract_injectors"] = listed
    data["inject_injector"] = listed[0]
    assert _all({**STEP, "step_data": data}) == [
        Refusal(STEP_INJECTOR, f"{AT}/step_data/inject_injector")
    ]


@pytest.mark.parametrize("content", ["{}", '{"fields": "assets"}'])
def test_a_contract_content_without_a_list_of_fields_names_no_target(content: str) -> None:
    def without_fields(contract: dict[str, Any]) -> None:
        contract["injector_contract_content"] = content

    assert _all(_contract(without_fields)) == []


def test_a_contract_without_its_list_of_injectors_relies_on_its_type() -> None:
    def unlisted(contract: dict[str, Any]) -> None:
        contract.pop("injector_contract_injectors")

    assert _all(_contract(unlisted)) == []


@pytest.mark.parametrize(
    ("change", "injector"),
    [
        (lambda contract: contract.update(injector_contract_injectors=[]), IMPLANT),
        (lambda contract: contract.update(injector_contract_injectors=None), IMPLANT),
        (lambda contract: contract.pop("injector_contract_injectors"), "unknown-injector"),
        (
            lambda contract: (
                contract.pop("injector_contract_injectors"),
                contract.update(injector_contract_injector_type="other"),
            ),
            None,
        ),
    ],
    ids=["empty-list", "null-list", "unknown-injector-unlisted", "unknown-type-unlisted"],
)
def test_an_injector_the_contract_does_not_vouch_for_is_refused(
    change: Any, injector: object
) -> None:
    data = json.loads(STEP["step_data"])
    change(data["inject_injector_contract"])
    data["inject_injector"] = injector
    if injector is None:
        data["inject_type"] = "other"
    assert _all({**STEP, "step_data": data}) == [
        Refusal(STEP_INJECTOR, f"{AT}/step_data/inject_injector")
    ]


def test_an_injector_the_contract_does_not_list_is_refused_even_of_its_type() -> None:
    keys = dataclasses.replace(
        KEYS.step_data, injectors={**KEYS.step_data.injectors, "another-implant": "openaev_implant"}
    )
    data = json.loads(STEP["step_data"])
    data["inject_injector"] = "another-implant"
    assert list(step_refusals({**STEP, "step_data": data}, AT, keys, frozenset(), _decode)) == [
        Refusal(STEP_INJECTOR, f"{AT}/step_data/inject_injector")
    ]


@pytest.mark.parametrize("injector", [[], {}, 5])
def test_an_injector_that_is_not_text_is_refused(injector: object) -> None:
    data = json.loads(STEP["step_data"])
    data["inject_injector"] = injector
    assert _all({**STEP, "step_data": data}) == [
        Refusal(STEP_INJECTOR, f"{AT}/step_data/inject_injector")
    ]


# A step that runs a built-in contract of an external injector: no payload, the contract's own
# injector, whose identifier is the instance's.
CENSYS = "openaev_censys"
CENSYS_INJECTOR = "2a6f0c3e-0000-4000-8000-000000000001"
INJECTOR_AT = f"{AT}/step_data/inject_injector"
PAYLOAD_AT = f"{AT}/step_data/inject_injector_contract/injector_contract_payload"


def _external(**changes: Any) -> dict[str, Any]:
    data = json.loads(STEP["step_data"])
    contract = data["inject_injector_contract"]
    contract.pop("injector_contract_payload")
    contract["injector_contract_injector_type"] = CENSYS
    contract["injector_contract_injectors"] = [CENSYS_INJECTOR]
    contract["injector_contract_content"] = json.dumps(
        {
            "fields": [
                {"key": "domain", "type": "text"},
                {"key": "targets", "type": "targeted-asset"},
            ]
        }
    )
    data["inject_type"] = CENSYS
    data["inject_injector"] = CENSYS_INJECTOR
    data["inject_content"] = {"domain": "", "targets": "", "target_selector": "manual"}
    for key, value in changes.items():
        if key.startswith("contract_"):
            contract[key.removeprefix("contract_")] = value
        else:
            data[key] = value
    return {**STEP, "step_data": data}


def test_a_step_that_runs_the_contract_of_an_external_injector_has_no_refusal() -> None:
    assert _all(_external()) == []


@pytest.mark.parametrize("payload", [None, {}])
def test_an_empty_payload_counts_as_none(payload: object) -> None:
    assert _all(_external(contract_injector_contract_payload=payload)) == []


def test_an_external_step_may_leave_its_injector_to_the_contract() -> None:
    assert _all(_external(inject_injector=None)) == []


def test_a_stored_external_step_names_no_injector_and_its_contract_lists_none() -> None:
    step = _external(inject_injector=None)
    step["step_data"]["inject_injector_contract"].pop("injector_contract_injectors")
    assert _all(step) == []


@pytest.mark.parametrize(
    "injector", ["another-injector", IMPLANT, 5, []], ids=["unlisted", "implant", "number", "list"]
)
def test_an_external_step_runs_only_on_an_injector_its_contract_lists(injector: object) -> None:
    assert _all(_external(inject_injector=injector)) == [Refusal(STEP_INJECTOR, INJECTOR_AT)]


def test_an_external_step_whose_contract_lists_no_injector_names_none() -> None:
    step = _external()
    step["step_data"]["inject_injector_contract"].pop("injector_contract_injectors")
    assert _all(step) == [Refusal(STEP_INJECTOR, INJECTOR_AT)]


@pytest.mark.parametrize(
    "listed",
    [[], None, "2a6f0c3e-0000-4000-8000-000000000001", [CENSYS_INJECTOR, 5]],
    ids=["empty", "null", "text", "not-text"],
)
def test_an_external_contract_lists_its_injectors_as_texts(listed: object) -> None:
    step = _external(contract_injector_contract_injectors=listed)
    assert _all(step) == [Refusal(STEP_INJECTOR, INJECTOR_AT)]


@pytest.mark.parametrize(
    "change",
    [
        {"inject_type": "openaev_shodan"},
        {"inject_type": None},
        {"contract_injector_contract_injector_type": None},
        {"contract_injector_contract_injector_type": ""},
        {"contract_injector_contract_injector_type": 5, "inject_type": 5},
    ],
    ids=["other-type", "no-inject-type", "no-contract-type", "empty-type", "number-type"],
)
def test_an_external_step_has_the_type_of_its_contract(change: dict[str, Any]) -> None:
    assert _all(_external(**change)) == [Refusal(STEP_INJECTOR, INJECTOR_AT)]


def test_an_implant_contract_without_a_payload_is_refused() -> None:
    step = _external(
        contract_injector_contract_injector_type="openaev_implant",
        contract_injector_contract_injectors=[IMPLANT],
        inject_type="openaev_implant",
        inject_injector=IMPLANT,
    )
    assert _all(step) == [Refusal(STEP_PAYLOAD, PAYLOAD_AT)]


@pytest.mark.parametrize("payload", ["text", [], {"payload_type": "Executable"}])
def test_a_contract_with_a_payload_runs_a_command_on_the_implant(payload: object) -> None:
    assert _all(_external(contract_injector_contract_payload=payload)) == [
        Refusal(STEP_PAYLOAD, PAYLOAD_AT),
        Refusal(STEP_INJECTOR, INJECTOR_AT),
    ]


@pytest.mark.parametrize("selector", ["manual", ["manual"], "assets"])
def test_a_target_selector_names_no_target_while_the_targets_are_empty(selector: object) -> None:
    step = _external()
    step["step_data"]["inject_content"]["target_selector"] = selector
    assert _all(step) == []


@pytest.mark.parametrize("key", ["targets", "domain"])
def test_a_manual_target_typed_in_a_target_key_is_still_refused(key: str) -> None:
    step = _external()
    content = step["step_data"]["inject_content"]
    content[key] = "host.example.com"
    expected = [Refusal(STEP_TARGETS, f"{AT}/step_data/inject_content/targets")]
    assert _all(step) == (expected if key == "targets" else [])


@pytest.mark.parametrize(("value", "refused"), [(None, False), (0, True), (5, True)])
def test_the_execution_threshold_of_a_step_is_the_contract_s(value: object, refused: bool) -> None:
    step = _external(inject_execution_threshold_minutes=value)
    expected = [Refusal(STEP_VALUE, f"{AT}/step_data/inject_execution_threshold_minutes")]
    assert _all(step) == (expected if refused else [])
