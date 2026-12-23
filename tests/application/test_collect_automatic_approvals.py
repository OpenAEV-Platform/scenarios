"""Auto-merge's approval: a pull request of the agent that no code owner approved and that
auto-merge merged is approved automatically; asked of GitHub only then."""

from collections.abc import Callable

import pytest

from scenario_tools.application.collect_approvals import collect_approvals
from scenario_tools.domain.release.manifest import Approval
from scenario_tools.ports.errors import EnvironmentProblemError
from tests.application.test_collect_approvals import (
    COMMITS,
    COMMITTED,
    FIRST,
    HEAD,
    MEMBERS,
    OWNERS,
    PULLS,
    REPOSITORY,
    REVIEWS,
    _pull,
)

ENTRY = "scenarios/x/three"  # pull request 13, which nobody approved


def _collect(
    auto_merged: Callable[[int], bool] | None, author: str = "Filigran-Automation"
) -> Approval:
    pulls = {**PULLS, COMMITS[ENTRY]: [_pull(13, COMMITS[ENTRY], author)]}
    found = collect_approvals(
        [ENTRY],
        commit=HEAD,
        repository=REPOSITORY,
        last_commit=COMMITS.__getitem__,
        first_commit=FIRST.__getitem__,
        pulls_of=pulls.__getitem__,
        reviews_of=REVIEWS.__getitem__,
        is_member={**MEMBERS, "filigran-automation": True, "seb": True}.__getitem__,
        commits_of=COMMITTED.__getitem__,
        is_code_owner=OWNERS.__getitem__,
        auto_merged=auto_merged,
    )
    return found.entries[ENTRY]


def test_a_pull_request_of_the_agent_auto_merge_merged_is_approved_automatically() -> None:
    asked: list[int] = []

    def auto_merged(number: int) -> bool:
        asked.append(number)
        return True

    assert _collect(auto_merged) == Approval(13, (), "filigran", None, automatic=True)
    assert asked == [13]


def test_one_auto_merge_did_not_merge_has_no_approval() -> None:
    assert _collect(lambda number: False) == Approval(13, (), "filigran", None)


def test_while_auto_merge_is_off_nothing_is_approved_automatically() -> None:
    assert _collect(None) == Approval(13, (), "filigran", None)


def test_a_pull_request_of_anyone_but_the_agent_is_never_asked() -> None:
    def never(number: int) -> bool:
        raise AssertionError("asked")

    assert _collect(never, author="seb") == Approval(13, (), "filigran", None)


def test_one_a_code_owner_approved_is_a_person_s_approval() -> None:
    def never(number: int) -> bool:
        raise AssertionError("asked")

    found = collect_approvals(
        ["scenarios/x/two"],
        commit=HEAD,
        repository=REPOSITORY,
        last_commit=COMMITS.__getitem__,
        first_commit=FIRST.__getitem__,
        pulls_of=PULLS.__getitem__,
        reviews_of=REVIEWS.__getitem__,
        is_member=MEMBERS.__getitem__,
        commits_of=COMMITTED.__getitem__,
        is_code_owner=OWNERS.__getitem__,
        auto_merged=never,
    )

    assert found.entries["scenarios/x/two"].automatic is False


def test_an_answer_out_of_its_shape_stops_the_run() -> None:
    def malformed(number: int) -> bool:
        raise ValueError("pull request: not as GitHub gives them: an account without its login")

    with pytest.raises(EnvironmentProblemError) as error:
        _collect(malformed)

    assert str(error.value) == (
        "GitHub's answer cannot be used: pull request: not as GitHub gives them: an account "
        "without its login"
    )
