"""What an import left out: each inject of the archive the scenario it created lacks, by part
and title, as many times as the archive holds it."""

import json
from typing import Any

import pytest

from scenario_tools.domain.shared.finding import Severity
from scenario_tools.domain.verification.imported_injects import missing_injects

PATH = "build/scenario.zip"


def _inject(title: object, contract: object = "c-1") -> dict[str, Any]:
    held: dict[str, Any] = {"inject_title": title}
    if contract is not None:
        held["inject_injector_contract"] = contract
    return held


def _step(inject: dict[str, Any], *, as_text: bool = False) -> dict[str, Any]:
    return {"step_data": json.dumps(inject) if as_text else inject}


def _scenario(*injects: dict[str, Any], steps: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
    stored: dict[str, Any] = {"scenario_injects": list(injects)}
    if steps:
        stored["scenario_workflow"] = {"workflow_steps": list(steps)}
    return stored


def _missing(archived: object, imported: object) -> list[tuple[str, str]]:
    found = missing_injects(archived, imported, PATH)
    assert all((f.code, f.severity, f.path) == ("OAV-003", Severity.BLOCKING, PATH) for f in found)
    return [(f.field, f.message) for f in found]


def test_a_scenario_imported_whole_lacks_nothing() -> None:
    archived = _scenario(_inject("Scan"), steps=(_step(_inject("Step")),))
    imported = _scenario(_inject("Scan"), steps=(_step(_inject("Step"), as_text=True),))

    assert _missing(archived, imported) == []


def test_each_inject_is_found_as_many_times_as_the_archive_holds_it() -> None:
    archived = _scenario(_inject("Scan"), _inject("Scan"), _inject("Scan"))

    assert [field for field, _ in _missing(archived, _scenario(_inject("Scan")))] == [
        "/scenario_injects/1",
        "/scenario_injects/2",
    ]


def test_an_inject_is_found_in_its_own_part_only() -> None:
    archived = _scenario(_inject("Scan"), steps=(_step(_inject("Run")),))
    imported = _scenario(_inject("Run"), steps=(_step(_inject("Scan")),))

    assert _missing(archived, imported) == [
        (
            "/scenario_injects/0",
            "the scenario the import created lacks this inject, 'Scan', or holds it without its "
            "injector contract (c-1), and the import said nothing of it: the instance lacks its "
            "injector, its contract or its payload; install what it needs, then import again",
        ),
        (
            "/scenario_workflow/workflow_steps/0/step_data",
            "the scenario the import created lacks this step's inject, 'Run', or holds it "
            "without its injector contract (c-1), and the import said nothing of it: the "
            "instance lacks its injector, its contract or its payload; install what it needs, "
            "then import again",
        ),
    ]


@pytest.mark.parametrize(
    ("contract", "named"),
    [
        ({"injector_contract_id": "2e7fc079"}, "2e7fc079"),
        ("2e7fc079", "2e7fc079"),
        ({"injector_contract_id": 3}, "none"),
        ({}, "none"),
        (["x"], "none"),
    ],
)
def test_the_contract_the_archive_names_is_given(contract: object, named: str) -> None:
    [(_, message)] = _missing(_scenario(_inject("Scan", contract)), _scenario())

    assert f"without its injector contract ({named})" in message


@pytest.mark.parametrize(
    ("title", "named"), [("", "without a title"), (None, "without a title"), (7, "without a title")]
)
def test_an_inject_without_a_usable_title_is_named_so(title: object, named: str) -> None:
    [(_, message)] = _missing(_scenario(_inject(title)), _scenario())

    assert message.startswith(f"the scenario the import created lacks this inject, {named}, or")


def test_an_imported_step_whose_text_cannot_be_read_holds_nothing() -> None:
    archived = _scenario(steps=(_step(_inject("Run")),))
    imported = _scenario(steps=({"step_data": "{not json"},))

    assert [field for field, _ in _missing(archived, imported)] == [
        "/scenario_workflow/workflow_steps/0/step_data"
    ]


@pytest.mark.parametrize("imported", [None, [], "x", {"scenario_injects": "x"}])
def test_an_imported_scenario_of_another_shape_holds_no_inject(imported: object) -> None:
    assert len(_missing(_scenario(_inject("Scan")), imported)) == 1


def test_an_archive_s_step_held_as_text_is_read_as_its_inject() -> None:
    archived = _scenario(steps=(_step(_inject("Run"), as_text=True),))

    assert _missing(archived, _scenario(steps=(_step(_inject("Run")),))) == []
    assert len(_missing(archived, _scenario())) == 1


def test_each_inject_found_counts_once() -> None:
    archived = _scenario(_inject("Scan"), _inject("Scan"), _inject("Scan"))
    imported = _scenario(_inject("Scan"), _inject("Scan"))

    assert [field for field, _ in _missing(archived, imported)] == ["/scenario_injects/2"]


@pytest.mark.parametrize(
    "contract",
    [None, {}, {"injector_contract_id": None}, {"injector_contract_id": 3}, 3],
    ids=["absent", "empty", "null id", "id not text", "not a contract"],
)
def test_an_inject_imported_without_a_contract_is_missing(contract: object) -> None:
    imported = _scenario(_inject("Scan", contract))
    if contract is None:
        imported["scenario_injects"][0]["inject_injector_contract"] = None

    assert [field for field, _ in _missing(_scenario(_inject("Scan")), imported)] == [
        "/scenario_injects/0"
    ]


def test_an_inject_imported_under_another_contract_id_is_found() -> None:
    imported = _scenario(_inject("Scan", {"injector_contract_id": "resolved-elsewhere"}))

    assert _missing(_scenario(_inject("Scan")), imported) == []


@pytest.mark.parametrize("title", [["Scan"], {"name": "Scan"}, 7, None])
def test_a_title_that_is_not_text_counts_as_none_and_never_breaks_the_comparison(
    title: object,
) -> None:
    archived = _scenario(_inject(title), steps=(_step(_inject(title)),))

    assert _missing(archived, _scenario(_inject(None), steps=(_step(_inject(["x"])),))) == []
    [(field, message)] = _missing(archived, _scenario(_inject(None)))
    assert field == "/scenario_workflow/workflow_steps/0/step_data"
    assert "without a title" in message
