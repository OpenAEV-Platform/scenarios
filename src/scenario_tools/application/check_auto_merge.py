"""Whether a pull request is merged without a person: the facts auto-merge's class reads,
asked of GitHub, and the entry's files at the pull request's last commit, read as data and
checked by ``validate`` with the rules of the checkout that runs, never the pull request's."""

from collections.abc import Callable, Mapping
from typing import Any

from scenario_tools.domain.release.auto_merge import (
    BASE,
    FILES,
    entry_of,
    nuclei_only,
    objected,
    own_commits,
    pinned,
    pull_facts,
    reasons,
    regular_files,
    verdict_document,
)
from scenario_tools.ports.errors import EnvironmentProblemError
from scenario_tools.ports.github import PullRequestReader


def check_pull_request(
    number: int,
    github: PullRequestReader,
    *,
    repository: str,
    enabled: bool,
    held: Callable[[str], bool],
    checked: Callable[[str, Mapping[str, bytes]], tuple[object, int]],
) -> dict[str, Any]:
    """The verdict on the pull request ``number`` of ``repository``, with ``enabled``, whether
    the switch is on. Its files and commits are read at its last commit, as GitHub compares it
    with the default branch. ``held`` says whether the default branch holds an entry already,
    and ``checked`` gives, of an entry made of the files given by name, its stored scenario, or
    nothing when it is no JSON, and the number of findings ``validate`` reports on it."""
    try:
        pull = pull_facts(github.pull(number), repository)
        changed, commits = pinned(github.comparison(BASE, pull.head), pull.head)
        entry = entry_of(changed)
        if entry is not None and held(entry):
            entry = None  # an update, never a new entry
        commits_own = own_commits(commits)
        threads = (github.reviews_of(number), github.comments_of(number))
        objection = objected(*threads, github.review_comments_of(number), labels=pull.labels)
        regular = entry is not None and regular_files(github.listing(entry, pull.head))
    except ValueError as error:
        raise EnvironmentProblemError(f"GitHub's answer cannot be used: {error}") from error
    nuclei, found = False, 0
    if entry is not None and regular:
        files = {name: github.file_at(f"{entry}/{name}", pull.head) for name in sorted(FILES)}
        stored, found = checked(entry, files)
        nuclei = nuclei_only(stored)
    codes = reasons(
        pull,
        commits_own=commits_own,
        objection=objection,
        entry=entry,
        files_regular=regular,
        nuclei=nuclei,
        findings=found,
    )
    return verdict_document(pull, codes, enabled=enabled)
