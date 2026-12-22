"""An automatic approval: a new scenario of the agent that auto-merge merged, published with no
approver, said so in its manifest item, and the release approved by the switch's owner."""

from typing import Any

import pytest

from scenario_tools.domain.release.auto_merge import MERGER
from scenario_tools.domain.release.gate import Gate, release_gate
from scenario_tools.domain.release.manifest import (
    Approval,
    Approvals,
    approval_findings,
    approvals_document,
    approvals_from_document,
    unapproved_new_findings,
)
from scenario_tools.domain.shared.finding import Finding

ENTRY = "scenarios/vulnerabilities/cve-2026-1-x"
COMMIT = "a" * 40
AUTOMATIC = Approval(7, (), "filigran", None, automatic=True)


def test_an_automatic_approval_names_no_approver() -> None:
    with pytest.raises(ValueError, match=r"^an automatic approval names no approver$"):
        Approval(7, ("alice",), "filigran", None, automatic=True)


def test_an_approval_is_a_person_s_unless_said() -> None:
    assert Approval(7, ("alice",), "filigran", None).automatic is False


def test_the_approvals_file_says_an_automatic_approval_and_reads_it_back() -> None:
    approvals = Approvals(
        COMMIT, {ENTRY: AUTOMATIC, "scenarios/x/y": Approval(8, (), "filigran", None)}
    )
    document = approvals_document(approvals)

    assert document["entries"][ENTRY] == {
        "pull_request": 7,
        "approvers": [],
        "origin": "filigran",
        "mode": "automatic",
    }
    assert "mode" not in document["entries"]["scenarios/x/y"]
    assert approvals_from_document(document) == approvals


@pytest.mark.parametrize("mode", ["human", "Automatic", None, True])
def test_an_approvals_file_with_another_mode_is_refused(mode: object) -> None:
    entry = {"pull_request": 7, "approvers": [], "origin": "filigran", "mode": mode}
    document = {"schema_version": 1, "commit": COMMIT, "entries": {ENTRY: entry}}

    with pytest.raises(ValueError, match=f"{ENTRY} has a mode that is not automatic"):
        approvals_from_document(document)


def test_an_automatic_approval_with_approvers_in_the_file_is_refused() -> None:
    entry = {"pull_request": 7, "approvers": ["alice"], "origin": "filigran", "mode": "automatic"}
    document = {"schema_version": 1, "commit": COMMIT, "entries": {ENTRY: entry}}

    with pytest.raises(ValueError, match=f"{ENTRY} is approved automatically and names approvers"):
        approvals_from_document(document)


def test_an_automatic_approval_is_a_valid_approval_for_a_new_version() -> None:
    approvals = {ENTRY: AUTOMATIC}

    assert approval_findings([ENTRY], approvals, frozenset()) == ()
    assert unapproved_new_findings([ENTRY], approvals) == ()


def _gate(**given: Any) -> Gate | Finding:
    arguments: dict[str, Any] = {
        "event": "push",
        "actor": MERGER,
        "enabled": True,
        "is_head": True,
        "changed": lambda: True,
        "is_code_owner": lambda login: False,
        "auto_merge_owner": "laugiov",
    }
    arguments.update(given)
    return release_gate(**arguments)


def test_a_merge_by_auto_merge_is_released_approved_by_the_switch_s_owner() -> None:
    assert _gate() == Gate(go=True, reason="go", mode="automatic", approver="laugiov")


def test_a_merge_by_auto_merge_while_it_is_off_approves_no_release() -> None:
    found = _gate(auto_merge_owner=None)

    assert isinstance(found, Finding)
    assert found.code == "REL-006"


def test_the_owner_approves_only_what_the_release_app_merged() -> None:
    found = _gate(actor="filigran-automation")

    assert isinstance(found, Finding)
    assert found.code == "REL-006"


def test_a_merge_by_auto_merge_stays_quiet_when_nothing_is_to_publish() -> None:
    assert _gate(enabled=False) == Gate(
        go=False, reason="switched-off", mode="automatic", approver=MERGER
    )
