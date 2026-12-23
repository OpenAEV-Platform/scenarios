"""Whether a run of the Release workflow publishes, and how."""

from typing import Any

import pytest

from scenario_tools.domain.release.gate import Gate, release_gate, switch_from_document
from scenario_tools.domain.shared.finding import Finding, Severity


def _never(*_: object) -> bool:
    raise AssertionError("asked when the answer does not count")


def _gate(event: str = "push", **given: Any) -> Gate | Finding:
    arguments: dict[str, Any] = {
        "actor": "alice",
        "enabled": True,
        "is_head": True,
        "changed": lambda: True,
        "is_code_owner": lambda login: login == "alice",
    }
    arguments.update(given)
    return release_gate(event=event, **arguments)


class TestManualRun:
    def test_it_publishes_approved_by_the_one_who_started_it_whatever_the_switch(self) -> None:
        gate = _gate(
            "workflow_dispatch",
            actor="bob",
            enabled=False,
            is_head=False,
            changed=_never,
            is_code_owner=_never,
        )

        assert gate == Gate(go=True, reason="go", mode="manual", approver="bob")


class TestPush:
    def test_it_publishes_approved_by_the_code_owner_who_merged(self) -> None:
        gate = _gate()

        assert gate == Gate(go=True, reason="go", mode="automatic", approver="alice")
        assert isinstance(gate, Gate)
        assert gate.document() == {
            "go": True,
            "reason": "go",
            "mode": "automatic",
            "approver": "alice",
        }

    @pytest.mark.parametrize(
        ("given", "reason"),
        [
            ({"enabled": False, "is_head": False, "changed": _never}, "switched-off"),
            ({"is_head": False, "changed": _never}, "superseded"),
            ({"changed": lambda: False}, "no-change"),
        ],
    )
    def test_it_publishes_nothing_and_says_why(self, given: dict[str, Any], reason: str) -> None:
        gate = _gate(is_code_owner=_never, **given)

        assert gate == Gate(go=False, reason=reason, mode="automatic", approver="alice")

    @pytest.mark.parametrize("actor", ["github-merge-queue[bot]", "Alice"])
    def test_one_that_is_no_login_publishes_nothing_quietly_while_switched_off(
        self, actor: str
    ) -> None:
        gate = _gate(actor=actor, enabled=False, is_code_owner=_never)

        assert gate == Gate(go=False, reason="switched-off", mode="automatic", approver=actor)

    def test_a_bot_that_merged_approves_no_release(self) -> None:
        found = _gate(actor="github-merge-queue[bot]", is_code_owner=_never)

        assert isinstance(found, Finding)
        assert found.code == "REL-006"

    def test_one_who_is_no_code_owner_approves_no_release(self) -> None:
        found = _gate(actor="filigran-automation")

        assert found == Finding(
            "REL-006",
            Severity.BLOCKING,
            "policy/data/release-automation.yaml",
            "",
            "filigran-automation merged into the default branch but is not a code owner, and "
            "approves no release: a code owner starts it by hand, or merges next",
        )


@pytest.mark.parametrize(
    ("event", "actor", "message"),
    [
        ("pull_request", "alice", r"^the event is push or workflow_dispatch, not 'pull_request'$"),
        ("workflow_dispatch", "Alice", r"^'Alice' is not a GitHub login in lower case$"),
        ("workflow_dispatch", "", r"^'' is not a GitHub login in lower case$"),
    ],
)
def test_an_unknown_event_or_login_is_refused(event: str, actor: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _gate(event, actor=actor)


class TestSwitch:
    @pytest.mark.parametrize("enabled", [True, False])
    def test_it_says_on_or_off(self, enabled: bool) -> None:
        assert switch_from_document({"enabled": enabled}) is enabled

    @pytest.mark.parametrize(
        ("document", "message"),
        [
            (None, "must hold enabled, true or false, alone"),
            ([], "must hold enabled, true or false, alone"),
            ({}, "must hold enabled, true or false, alone"),
            ({"enabled": True, "other": 1}, "must hold enabled, true or false, alone"),
            ({"enabled": "true"}, "enabled must be true or false"),
            ({"enabled": 1}, "enabled must be true or false"),
        ],
    )
    def test_anything_else_is_refused(self, document: object, message: str) -> None:
        with pytest.raises(ValueError, match=rf"^release-automation: {message}$"):
            switch_from_document(document)


def test_the_answers_are_asked_lazily() -> None:
    asked: list[str] = []

    def changed() -> bool:
        asked.append("changed")
        return True

    def is_code_owner(login: str) -> bool:
        asked.append(login)
        return True

    _gate(changed=changed, is_code_owner=is_code_owner)

    assert asked == ["changed", "alice"]
