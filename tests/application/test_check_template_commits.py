"""Each Nuclei template the entries fetch is on its repository's default branch: a commit of a
fork passes POL-012's reading of the link, never this check."""

from typing import Any

import pytest

from scenario_tools.application.check_template_commits import template_commit_findings
from scenario_tools.domain.policy.templates import TemplateSources
from scenario_tools.domain.shared.finding import Finding, Severity
from tests.domain.policy.cases import COMMIT, PINNED, TEMPLATES

PATH = "scenarios/vulnerabilities/x/scenario.json"
UPSTREAM = "projectdiscovery/nuclei-templates"
FIELD = "/scenario_injects/0/inject_content/template_url"
FORK = "90fa27fa51fcdc84cffb635016a31b79f8949406"  # an unmerged pull request's head, from a fork
TEMPLATE_PATH = "http/cves/2023/CVE-2023-22515.yaml"  # the path PINNED gives


def _stored(*links: object) -> dict[str, Any]:
    return {"scenario_injects": [{"inject_content": {"template_url": link}} for link in links]}


class _GitHub:
    def __init__(
        self,
        statuses: dict[str, str | None],
        branch: str = "main",
        pulls: dict[str, int] | None = None,
    ) -> None:
        self.statuses = statuses
        self.branch = branch
        self.pulls = pulls or {}
        self.asked: list[tuple[str, ...]] = []

    def default_branch(self, repository: str) -> str:
        self.asked.append(("branch", repository))
        return self.branch

    def compared(self, repository: str, branch: str, commit: str) -> str | None:
        self.asked.append(("compare", repository, branch, commit))
        return self.statuses[commit]

    def pull_with_head(self, repository: str, commit: str) -> int | None:
        self.asked.append(("pull", repository, commit))
        return self.pulls.get(commit)


def _all(github: _GitHub, *scenarios: tuple[str, object]) -> tuple[Finding, ...]:
    return template_commit_findings(
        scenarios,
        TemplateSources.from_document(TEMPLATES),
        default_branch=github.default_branch,
        compared=github.compared,
        pull_with_head=github.pull_with_head,
    )


def _findings(github: _GitHub, *scenarios: tuple[str, object]) -> list[tuple[str, str, str]]:
    found = _all(github, *scenarios)
    assert all(f.severity is Severity.BLOCKING for f in found)
    return [(f.code, f.field, f.message) for f in found]


@pytest.mark.parametrize("status", ["identical", "behind"])
def test_a_commit_the_default_branch_holds_passes(status: str) -> None:
    github = _GitHub({COMMIT: status})

    assert _findings(github, (PATH, _stored(PINNED))) == []
    assert github.asked == [("branch", UPSTREAM), ("compare", UPSTREAM, "main", COMMIT)]


@pytest.mark.parametrize("status", ["ahead", "diverged"])
def test_a_commit_off_the_default_branch_blocks_without_quoting_the_link(status: str) -> None:
    link = PINNED.replace(COMMIT, FORK)

    assert _findings(_GitHub({FORK: status}), (PATH, _stored(link))) == [
        (
            "POL-012",
            FIELD,
            f"this Nuclei template link names a commit that is not on {UPSTREAM}'s default "
            f"branch, main (GitHub compares it as {status}): a commit of a fork, or of a pull "
            "request not merged, is served under the repository's link too; use a commit of "
            "main",
        )
    ]


def test_a_commit_no_repository_holds_blocks() -> None:
    [(code, field, message)] = _findings(_GitHub({COMMIT: None}), (PATH, _stored(PINNED)))

    assert (code, field) == ("POL-012", FIELD)
    assert message == (
        f"this Nuclei template link names a commit that no repository of {UPSTREAM}'s network "
        "holds; use a commit of main"
    )


def test_the_branch_named_is_the_repository_s_default_one() -> None:
    [(_, _, message)] = _findings(_GitHub({COMMIT: "diverged"}, "trunk"), (PATH, _stored(PINNED)))

    assert "default branch, trunk (" in message
    assert message.endswith("use a commit of trunk")


def test_github_is_asked_once_for_each_repository_and_commit() -> None:
    github = _GitHub({COMMIT: "behind", FORK: "diverged"})
    other = PINNED.replace(COMMIT, FORK)
    stored = _stored(PINNED, PINNED, other)

    found = _findings(github, (PATH, stored), ("scenarios/b/scenario.json", stored))

    assert [field for _, field, _ in found] == [
        "/scenario_injects/2/inject_content/template_url",
        "/scenario_injects/2/inject_content/template_url",
    ]
    assert github.asked == [
        ("branch", UPSTREAM),
        ("compare", UPSTREAM, "main", COMMIT),
        ("compare", UPSTREAM, "main", FORK),
        ("pull", UPSTREAM, FORK),
    ]


def test_a_finding_names_the_file_and_every_step_is_read() -> None:
    stored = {
        "scenario_workflow": {
            "workflow_steps": [{"step_data": {"inject_content": {"template_url": PINNED}}}]
        }
    }

    [(_, field, _)] = _findings(_GitHub({COMMIT: "ahead"}), (PATH, stored))

    assert field.endswith("/inject_content/template_url")
    assert field != FIELD


@pytest.mark.parametrize(
    "stored",
    [
        _stored(None, "", 3, ["x"]),  # no link, or none POL-012 reads as one
        _stored(PINNED.replace(COMMIT, "main")),  # POL-012 refuses it
        _stored(PINNED.replace("projectdiscovery", "someone")),
        {"scenario_injects": [{"inject_content": "not an object"}]},
        {"scenario_injects": "not a list"},
        None,
    ],
)
def test_github_is_never_asked_of_a_link_pol_012_does_not_let_through(stored: object) -> None:
    github = _GitHub({})

    assert _findings(github, (PATH, stored)) == []
    assert github.asked == []


# A commit that is the head of a pull request upstream: proposed, not merged.


@pytest.mark.parametrize("status", ["ahead", "diverged"])
def test_the_head_of_an_upstream_pull_request_blocks_until_the_maintainers_review_it(
    status: str,
) -> None:
    link = PINNED.replace(COMMIT, FORK)
    github = _GitHub({FORK: status}, pulls={FORK: 17680})

    [finding] = _all(github, (PATH, _stored(link)))

    assert (finding.code, finding.severity, finding.path, finding.field) == (
        "POL-012",
        Severity.BLOCKING,
        PATH,
        FIELD,
    )
    assert finding.message == (
        f"this Nuclei template link names the head commit of {UPSTREAM}#17680, not merged nor "
        "reviewed: a maintainer reads the template at that commit, then lists it under "
        "reviewed_commits in policy/data/nuclei-templates.yaml, in a pull request of its own"
    )
    assert FORK not in finding.message  # the link is never quoted
    assert github.asked[-1] == ("pull", UPSTREAM, FORK)


@pytest.mark.parametrize("status", ["ahead", "diverged"])
def test_a_commit_the_maintainers_reviewed_is_reported_without_blocking(status: str) -> None:
    link = PINNED.replace(COMMIT, FORK)
    github = _GitHub({FORK: status}, pulls={FORK: 17680})
    sources = TemplateSources.from_document(
        {
            **TEMPLATES,
            "reviewed_commits": [
                {
                    "repository": UPSTREAM,
                    "commit": FORK,
                    "path": TEMPLATE_PATH,
                    "pull_request": 17680,
                    "justification": "read at this commit: one read-only GET",
                }
            ],
        }
    )

    [finding] = template_commit_findings(
        [(PATH, _stored(link))],
        sources,
        default_branch=github.default_branch,
        compared=github.compared,
        pull_with_head=github.pull_with_head,
    )

    assert (finding.code, finding.severity, finding.field) == ("POL-012", Severity.INFO, FIELD)
    assert finding.message == (
        f"reviewed template commit of {UPSTREAM}#17680: read at this commit: one read-only GET"
    )
    assert not any(step[0] == "pull" for step in github.asked)  # the list is enough


def test_another_template_of_a_reviewed_commit_still_blocks() -> None:
    reviewed = PINNED.replace(COMMIT, FORK)
    other = reviewed.replace(TEMPLATE_PATH, "http/cves/2023/unreviewed.yaml")
    github = _GitHub({FORK: "diverged"}, pulls={FORK: 17680})
    sources = TemplateSources.from_document(
        {
            **TEMPLATES,
            "reviewed_commits": [
                {
                    "repository": UPSTREAM,
                    "commit": FORK,
                    "path": TEMPLATE_PATH,
                    "pull_request": 17680,
                    "justification": "read at this commit: one read-only GET",
                }
            ],
        }
    )

    found = template_commit_findings(
        [(PATH, _stored(reviewed, other))],
        sources,
        default_branch=github.default_branch,
        compared=github.compared,
        pull_with_head=github.pull_with_head,
    )

    assert [(f.severity, f.field) for f in found] == [
        (Severity.INFO, FIELD),
        (Severity.BLOCKING, FIELD.replace("/0/", "/1/")),
    ]
    assert "not merged nor reviewed" in found[1].message


def test_a_reviewed_commit_no_repository_holds_still_blocks() -> None:
    github = _GitHub({FORK: None})
    sources = TemplateSources.from_document(
        {
            **TEMPLATES,
            "reviewed_commits": [
                {
                    "repository": UPSTREAM,
                    "commit": FORK,
                    "path": TEMPLATE_PATH,
                    "pull_request": 17680,
                    "justification": "read at this commit: one read-only GET",
                }
            ],
        }
    )

    [finding] = template_commit_findings(
        [(PATH, _stored(PINNED.replace(COMMIT, FORK)))],
        sources,
        default_branch=github.default_branch,
        compared=github.compared,
        pull_with_head=github.pull_with_head,
    )

    assert finding.severity is Severity.BLOCKING
    assert "no repository of" in finding.message


def test_a_commit_off_the_branch_and_no_pull_request_s_head_still_blocks() -> None:
    github = _GitHub({FORK: "diverged"}, pulls={})

    [(code, _, message)] = _findings(github, (PATH, _stored(PINNED.replace(COMMIT, FORK))))

    assert code == "POL-012"
    assert "is not on" in message


@pytest.mark.parametrize("status", ["identical", "behind", None])
def test_a_pull_request_is_looked_for_only_for_a_commit_off_the_branch_that_exists(
    status: str | None,
) -> None:
    github = _GitHub({COMMIT: status}, pulls={COMMIT: 1})

    found = _all(github, (PATH, _stored(PINNED)))

    assert all(f.severity is Severity.BLOCKING for f in found)
    assert not any(step[0] == "pull" for step in github.asked)


def test_a_pull_request_is_looked_for_once_for_each_commit() -> None:
    link = PINNED.replace(COMMIT, FORK)
    github = _GitHub({FORK: "diverged"}, pulls={FORK: 7})

    found = _all(github, (PATH, _stored(link, link)), ("scenarios/b/scenario.json", _stored(link)))

    assert [f.severity for f in found] == [Severity.BLOCKING] * 3
    assert [step for step in github.asked if step[0] == "pull"] == [("pull", UPSTREAM, FORK)]
