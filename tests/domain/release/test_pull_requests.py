"""Who approved a pull request, and which pull request brought a commit, from what GitHub says."""

from typing import Any

import pytest

from scenario_tools.domain.release.pull_requests import (
    AGENT,
    MergedPullRequest,
    approvers_from_reviews,
    committers_from_commits,
    merged_pull_request,
)

COMMIT = "a" * 40
HEAD = "c" * 40
REPOSITORY = "OpenAEV-Platform/scenarios"
PULL = MergedPullRequest(9, HEAD, "author")
NOBODY: frozenset[str] = frozenset()


def _review(
    login: str,
    state: str,
    *,
    kind: str = "User",
    commit: str | None = HEAD,
    association: str = "MEMBER",
) -> dict[str, Any]:
    return {
        "user": {"login": login, "type": kind},
        "state": state,
        "commit_id": commit,
        "author_association": association,
    }


def _pull(number: object = 9, **changes: Any) -> dict[str, Any]:
    pull: dict[str, Any] = {
        "number": number,
        "merge_commit_sha": COMMIT,
        "merged_at": "2026-10-02T00:00:00Z",
        "head": {"sha": HEAD},
        "user": {"login": "Author"},
        "base": {"ref": "main", "repo": {"full_name": REPOSITORY, "default_branch": "main"}},
    }
    pull.update(changes)
    return pull


def test_an_approver_is_one_whose_last_decisive_review_of_the_merged_head_approves() -> None:
    reviews = [
        _review("Alice", "APPROVED"),
        _review("bob", "APPROVED"),
        _review("bob", "CHANGES_REQUESTED"),  # then asked for changes: no longer approves
        _review("carol", "CHANGES_REQUESTED"),
        _review("carol", "APPROVED"),
        _review("carol", "COMMENTED"),  # a comment decides nothing
        _review("dave", "APPROVED"),
        _review("dave", "DISMISSED"),
        _review("erin", "COMMENTED"),
        _review("erin", "PENDING"),
        _review("frank", "DISMISSED"),
        _review("frank", "APPROVED"),  # approved again
    ]

    assert approvers_from_reviews(reviews, PULL, NOBODY) == ("alice", "carol", "frank")


def test_a_request_for_changes_submitted_after_an_approval_withdraws_it_whatever_it_reviewed() -> (
    None
):
    """Begun on an earlier commit and submitted after a push, it is still the last word."""
    reviews = [
        _review("alice", "APPROVED"),
        _review("alice", "CHANGES_REQUESTED", commit="b" * 40),
        _review("bob", "APPROVED"),
        _review("bob", "DISMISSED", commit="b" * 40),
    ]

    assert approvers_from_reviews(reviews, PULL, NOBODY) == ()


def test_an_approval_of_an_earlier_head_no_longer_counts() -> None:
    """What was approved is not what was merged: a push since leaves it out."""
    reviews = [_review("alice", "APPROVED", commit="b" * 40), _review("bob", "APPROVED")]

    assert approvers_from_reviews(reviews, PULL, NOBODY) == ("bob",)


@pytest.mark.parametrize("association", ["CONTRIBUTOR", "MEMBER", "NONE", None])
def test_the_role_github_shows_decides_nothing(association: str | None) -> None:
    """GitHub shows a private member of the organisation as a contributor: the code owners'
    team, which the caller asks, decides who approves."""
    review = _review("alice", "APPROVED")
    if association is None:
        del review["author_association"]
    else:
        review["author_association"] = association

    assert approvers_from_reviews([review], PULL, NOBODY) == ("alice",)


def test_one_who_committed_to_the_pull_request_does_not_approve_it() -> None:
    reviews = [_review("Seb", "APPROVED"), _review("alice", "APPROVED")]

    assert approvers_from_reviews(reviews, PULL, frozenset({"seb"})) == ("alice",)


def test_the_agent_s_account_never_approves() -> None:
    reviews = [_review("Filigran-Automation", "APPROVED"), _review("alice", "APPROVED")]

    assert AGENT == "filigran-automation"
    assert approvers_from_reviews(reviews, PULL, NOBODY) == ("alice",)


def test_neither_a_bot_nor_the_pull_request_s_author_approves() -> None:
    reviews = [
        _review("copilot-pull-request-reviewer[bot]", "APPROVED", kind="Bot"),
        _review("robot", "APPROVED", kind="Bot"),
        _review("Author", "APPROVED"),
    ]

    assert approvers_from_reviews(reviews, PULL, NOBODY) == ()


@pytest.mark.parametrize(
    "reviews",
    [
        {},
        [[]],
        [{"state": "APPROVED"}],
        [{**_review("a", "APPROVED"), "user": None}],
        [{**_review("a", "APPROVED"), "user": {"login": "a"}}],
        [{**_review("a", "APPROVED"), "user": {"login": 1, "type": "User"}}],
        [_review("a b", "APPROVED")],
        [_review("a" * 40, "APPROVED")],
        [_review("a_b", "APPROVED")],
        [{**_review("a", "APPROVED"), "state": 1}],
        [{key: value for key, value in _review("a", "APPROVED").items() if key != "commit_id"}],
    ],
)
def test_reviews_out_of_their_shape_are_refused(reviews: Any) -> None:
    with pytest.raises(ValueError, match="reviews: "):
        approvers_from_reviews(reviews, PULL, NOBODY)


def test_a_commit_is_brought_by_the_pull_request_merged_as_it_into_the_default_branch() -> None:
    pulls = [
        _pull(7, merge_commit_sha="b" * 40),
        _pull(8, merged_at=None),  # closed, not merged
        _pull(9),
    ]

    assert merged_pull_request(pulls, COMMIT, REPOSITORY) == MergedPullRequest(9, HEAD, "author")


@pytest.mark.parametrize(
    "pull",
    [
        _pull(merged_at=None),
        _pull(merge_commit_sha="b" * 40),
        _pull(base={"ref": "feature", "repo": {"full_name": REPOSITORY, "default_branch": "main"}}),
        _pull(
            base={"ref": "main", "repo": {"full_name": "someone/fork", "default_branch": "main"}}
        ),
    ],
    ids=["not merged", "another commit", "another branch", "another repository"],
)
def test_a_commit_no_pull_request_merged_into_the_default_branch_has_none(pull: Any) -> None:
    assert merged_pull_request([pull], COMMIT, REPOSITORY) is None
    assert merged_pull_request([], COMMIT, REPOSITORY) is None


@pytest.mark.parametrize(
    "pulls",
    [
        {},
        [1],
        [_pull(number="9")],
        [_pull(number=0)],
        [_pull(number=True)],
        [{key: value for key, value in _pull().items() if key != "merged_at"}],
        [{key: value for key, value in _pull().items() if key != "merge_commit_sha"}],
        [_pull(head=None)],
        [_pull(head={"sha": 1})],
        [_pull(user={"login": None})],
        [_pull(user=None)],  # a deleted account
        [_pull(base={"ref": "main"})],
        [_pull(9), _pull(10)],
    ],
)
def test_pull_requests_out_of_their_shape_are_refused(pulls: Any) -> None:
    with pytest.raises(ValueError, match="pull requests: "):
        merged_pull_request(pulls, COMMIT, REPOSITORY)


def test_a_review_of_a_deleted_account_names_the_pull_request() -> None:
    reviews = [{**_review("a", "APPROVED"), "user": None}]

    with pytest.raises(ValueError, match="#9 without its reviewer"):
        approvers_from_reviews(reviews, PULL, NOBODY)


def test_a_bot_s_review_is_passed_over_never_the_reviews_after_it() -> None:
    reviews = [_review("robot", "APPROVED", kind="Bot"), _review("alice", "APPROVED")]

    assert approvers_from_reviews(reviews, PULL, NOBODY) == ("alice",)


def test_the_first_pull_request_of_a_repository_is_one() -> None:
    assert merged_pull_request([_pull(1)], COMMIT, REPOSITORY) == MergedPullRequest(
        1, HEAD, "author"
    )


@pytest.mark.parametrize(
    ("reviews", "why"),
    [
        ({}, "a list is needed"),
        ([{**_review("a", "APPROVED"), "user": None}],
         "one of #9 without its reviewer or its state"),
        ([{k: v for k, v in _review("a", "APPROVED").items() if k != "commit_id"}],
         "one of #9 without the commit it reviewed"),
        ([_review("a b", "APPROVED")], "one of #9 without its reviewer's login"),
    ],
)  # fmt: skip
def test_reviews_out_of_their_shape_say_why(reviews: Any, why: str) -> None:
    with pytest.raises(ValueError, match="reviews: ") as error:
        approvers_from_reviews(reviews, PULL, NOBODY)

    assert str(error.value) == f"reviews: not as GitHub gives them: {why}"


@pytest.mark.parametrize(
    ("pulls", "why"),
    [
        ({}, "a list is needed"),
        ([{k: v for k, v in _pull().items() if k != "merged_at"}],
         "one without its number, merge, head, author or base"),
        ([_pull(number=0)], "one without its number"),
        ([_pull(head={"sha": 1})], "#9 without its head, author or base"),
        ([_pull(9), _pull(10)], f"several were merged as {COMMIT}"),
    ],
)  # fmt: skip
def test_pull_requests_out_of_their_shape_say_why(pulls: Any, why: str) -> None:
    with pytest.raises(ValueError, match="pull requests: ") as error:
        merged_pull_request(pulls, COMMIT, REPOSITORY)

    assert str(error.value) == f"pull requests: not as GitHub gives them: {why}"


def _commit(author: object, committer: object, *, verified: object = True) -> dict[str, Any]:
    return {
        "author": author,
        "committer": committer,
        "commit": {"verification": {"verified": verified}},
    }


def test_the_committers_of_a_pull_request_are_its_commits_authors_and_committers() -> None:
    commits = [
        _commit({"login": "Filigran-Automation"}, {"login": "web-flow"}),
        _commit({"login": "Seb-MIGUEL"}, {"login": "Seb-MIGUEL"}),
        _commit({"login": "openaev-scenario-release-bot[bot]"}, {"login": "web-flow"}),
    ]

    assert committers_from_commits(commits, PULL) == frozenset(
        {"filigran-automation", "web-flow", "seb-miguel", "openaev-scenario-release-bot[bot]"}
    )


@pytest.mark.parametrize(
    "commit",
    [
        _commit(None, {"login": "web-flow"}),  # an address no account holds
        _commit({"login": "alice"}, None),
        _commit({"login": "alice"}, {"login": "alice"}, verified=False),  # a name anyone can write
    ],
    ids=["no author account", "no committer account", "not verified"],
)
def test_a_commit_whose_accounts_cannot_be_told_leaves_its_committers_unknown(
    commit: dict[str, Any],
) -> None:
    """Who wrote it may be anyone, an approver among them: no approval of it counts."""
    assert committers_from_commits([_commit({"login": "bob"}, None), commit], PULL) is None
    assert committers_from_commits([commit], PULL) is None


@pytest.mark.parametrize(
    "commits",
    [
        {},
        [1],
        [{"author": None}],
        [{"committer": None}],
        [_commit({"login": 1}, {"login": "a"})],
        [_commit({}, {"login": "a"})],
        [_commit("alice", {"login": "a"})],
        [{**_commit({"login": "a"}, {"login": "a"}), "commit": None}],
        [_commit({"login": "a"}, {"login": "a"}, verified="yes")],
    ],
)
def test_commits_out_of_their_shape_are_refused(commits: Any) -> None:
    with pytest.raises(ValueError, match="commits: not as GitHub gives them"):
        committers_from_commits(commits, PULL)


@pytest.mark.parametrize(
    ("commits", "why"),
    [
        ({}, "a list is needed"),
        ([{"author": None}], "one of #9 without its author or committer"),
        ([{"author": None, "committer": None}], "one of #9 without its verification"),
        ([_commit({"login": 1}, {"login": "a"})], "one of #9 without an account's login"),
    ],
)
def test_commits_out_of_their_shape_say_why(commits: Any, why: str) -> None:
    with pytest.raises(ValueError, match="commits: ") as error:
        committers_from_commits(commits, PULL)

    assert str(error.value) == f"commits: not as GitHub gives them: {why}"
