"""The verdict on a pull request: the facts asked of GitHub, the entry's files read at its last
commit and checked by validate, never read when the pull request adds no new entry."""

from collections.abc import Mapping
from typing import Any

import pytest

from scenario_tools.application.check_auto_merge import check_pull_request
from scenario_tools.domain.release.auto_merge import NUCLEI_TEMPLATES
from scenario_tools.ports.errors import EnvironmentProblemError

REPOSITORY = "OpenAEV-Platform/scenarios"
HEAD = "c" * 40
ENTRY = "scenarios/vulnerabilities/cve-2026-1-x"
NAMES = ("scenario.yaml", "scenario.json", "README.md", "CHANGELOG.md")
NUCLEI = {
    "scenario_injects": [
        {
            "inject_injector_contract": {"injector_contract_id": NUCLEI_TEMPLATES},
            "inject_content": {"template_url": "https://example.org/t.yaml"},
        }
    ]
}


class _GitHub:
    def __init__(self, **changes: Any) -> None:
        self.read: list[str] = []
        self.answers: dict[str, Any] = {
            "pull": {
                "number": 7,
                "draft": False,
                "user": {"login": "Filigran-Automation"},
                "head": {
                    "sha": HEAD,
                    "ref": "scenario-publish/x",
                    "repo": {"full_name": REPOSITORY},
                },
                "labels": [],
                "base": {"ref": "main"},
                "state": "open",
            },
            "comparison": {
                "files": [{"filename": f"{ENTRY}/{name}", "status": "added"} for name in NAMES],
                "commits": [
                    {
                        "sha": HEAD,
                        "author": {"login": "Filigran-Automation"},
                        "committer": {"login": "web-flow"},
                        "commit": {"verification": {"verified": True}},
                    }
                ],
                "total_commits": 1,
            },
            "reviews_of": [],
            "comments_of": [],
            "review_comments_of": [],
            "listing": [{"name": name, "type": "file", "size": 1} for name in NAMES],
        }
        self.answers.update(changes)

    def __getattr__(self, name: str) -> Any:
        def answer(*arguments: object) -> Any:
            self.read.append(name)
            return self.answers[name]

        return answer

    def comparison(self, branch: str, commit: str) -> Any:
        assert (branch, commit) == ("main", HEAD)
        self.read.append("comparison")
        return self.answers["comparison"]

    def file_at(self, path: str, commit: str) -> bytes:
        assert commit == HEAD
        self.read.append(path)
        return path.encode()


def _check(github: _GitHub, *, held: bool = False, found: int = 0) -> dict[str, Any]:
    checked: list[tuple[str, Mapping[str, bytes]]] = []

    def check(entry: str, files: Mapping[str, bytes]) -> tuple[object, int]:
        checked.append((entry, files))
        return NUCLEI, found

    verdict = check_pull_request(
        7, github, repository=REPOSITORY, enabled=True, held=lambda entry: held, checked=check
    )
    if checked:
        [(entry, files)] = checked
        assert entry == ENTRY
        assert files == {name: f"{ENTRY}/{name}".encode() for name in NAMES}
    return verdict


def _codes(verdict: dict[str, Any]) -> list[str]:
    return [reason["code"] for reason in verdict["reasons"]]


def test_a_new_nuclei_entry_of_the_agent_that_validate_passes_is_eligible() -> None:
    github = _GitHub()

    verdict = _check(github)

    assert verdict == {
        "enabled": True,
        "pull_request": 7,
        "head": HEAD,
        "draft": False,
        "verdict": "eligible",
        "reasons": [],
    }
    assert [f for f in github.read if f.startswith(ENTRY)] == sorted(
        f"{ENTRY}/{name}" for name in NAMES
    )


def test_a_finding_of_validate_keeps_it_for_a_person() -> None:
    assert _codes(_check(_GitHub(), found=1)) == ["AUT-007"]


def test_an_entry_the_default_branch_holds_is_an_update_whose_files_are_never_read() -> None:
    github = _GitHub()

    assert _codes(_check(github, held=True)) == ["AUT-004"]
    assert "listing" not in github.read
    assert not [f for f in github.read if f.startswith(ENTRY)]


def test_an_entry_of_files_that_are_not_regular_is_never_read() -> None:
    github = _GitHub(listing=[{"name": name, "type": "symlink", "size": 1} for name in NAMES])

    assert _codes(_check(github)) == ["AUT-005"]
    assert not [f for f in github.read if f.startswith(ENTRY)]


def test_each_thread_is_read_for_an_objection() -> None:
    person = [{"user": {"login": "seb-miguel"}}]

    for thread in ("reviews_of", "comments_of", "review_comments_of"):
        assert _codes(_check(_GitHub(**{thread: person}))) == ["AUT-003"]


def test_what_github_gives_out_of_its_shape_stops_the_run() -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        _check(_GitHub(comparison=None))

    assert str(error.value) == (
        "GitHub's answer cannot be used: comparison: not as GitHub gives them: no files, "
        "commits or count of commits"
    )


def test_a_comparison_that_ends_on_another_commit_stops_the_run() -> None:
    """The branch moved while the check ran: what was read is of another commit."""
    moved = {"files": [], "commits": [{"sha": "d" * 40}], "total_commits": 1}

    with pytest.raises(EnvironmentProblemError, match="not every commit, up to the last one"):
        _check(_GitHub(comparison=moved))
