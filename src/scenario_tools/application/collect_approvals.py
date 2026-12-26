"""Collect who approved the change of each entry: the pull request merged as the last commit
that changed it, and the code owners who approved what it merged without committing to it,
asked of GitHub once each; and the entry's origin: whether the author of the pull request
merged as the first commit that changed it is a member of the organisation, asked of GitHub
once for each author."""

from collections.abc import Callable, Sequence

from scenario_tools.domain.release.manifest import COMMUNITY, FILIGRAN, Approval, Approvals
from scenario_tools.domain.release.pull_requests import (
    AGENT,
    MergedPullRequest,
    approvers_from_reviews,
    committers_from_commits,
    merged_pull_request,
)
from scenario_tools.ports.errors import EnvironmentProblemError


def _usable(error: ValueError) -> EnvironmentProblemError:
    return EnvironmentProblemError(f"GitHub's answer cannot be used: {error}")


def _asked(auto_merged: Callable[[int], bool], number: int) -> bool:
    try:
        return auto_merged(number)
    except ValueError as error:
        raise _usable(error) from error


def collect_approvals(
    entries: Sequence[str],
    *,
    commit: str,
    repository: str,
    last_commit: Callable[[str], str],
    first_commit: Callable[[str], str],
    pulls_of: Callable[[str], object],
    reviews_of: Callable[[int], object],
    is_member: Callable[[str], bool],
    commits_of: Callable[[int], object],
    is_code_owner: Callable[[str], bool],
    auto_merged: Callable[[int], bool] | None = None,
) -> Approvals:
    """The approval of each of ``entries`` of ``repository`` at ``commit``: ``last_commit``
    gives the last commit that changed an entry, ``first_commit`` the first, ``pulls_of`` the
    pull requests GitHub associates with a commit, ``reviews_of`` the reviews of a pull request,
    ``is_member`` whether a login is a member of the organisation, ``commits_of`` the commits
    of a pull request, and ``is_code_owner`` whether a login is in the code owners' team. While
    auto-merge is on, ``auto_merged`` says whether it merged a pull request: one of the agent
    that no code owner approved and that it merged is approved automatically. A
    failed question stops the run: an approval is never guessed. An entry no pull request
    merged last, or first, is refused: a change of the catalogue goes through a reviewed pull
    request, and an origin is never guessed."""
    merged: dict[str, MergedPullRequest | None] = {}
    approvers: dict[int, tuple[str, ...]] = {}
    automatic: dict[int, bool] = {}
    members: dict[str, bool] = {}
    owners: dict[str, bool] = {}

    def code_owner(login: str) -> bool:
        if login not in owners:
            owners[login] = is_code_owner(login)
        return owners[login]

    def merged_as(changed: str) -> MergedPullRequest | None:
        if changed not in merged:
            pulls = pulls_of(changed)
            try:
                merged[changed] = merged_pull_request(pulls, changed, repository)
            except ValueError as error:
                raise _usable(error) from error
        return merged[changed]

    found = {}
    for entry in entries:
        changed = last_commit(entry)
        pull = merged_as(changed)
        if pull is None:
            raise EnvironmentProblemError(
                f"the last commit that changed {entry}, {changed}, was merged into the default "
                "branch by no pull request: a change of the catalogue goes through a reviewed, "
                "squash-merged pull request"
            )
        if pull.number not in approvers:
            reviews, commits = reviews_of(pull.number), commits_of(pull.number)
            try:
                committers = committers_from_commits(commits, pull)
                approved = approvers_from_reviews(reviews, pull, committers or frozenset())
            except ValueError as error:
                raise _usable(error) from error
            # A commit of no known account may be an approver's: no approval of it counts.
            approved = approved if committers is not None else ()
            approvers[pull.number] = tuple(login for login in approved if code_owner(login))
            automatic[pull.number] = (
                not approvers[pull.number]
                and pull.author == AGENT
                and auto_merged is not None
                and _asked(auto_merged, pull.number)
            )
        brought = first_commit(entry)
        first = merged_as(brought)
        if first is None:
            raise EnvironmentProblemError(
                f"the first commit that changed {entry}, {brought}, was merged into the default "
                "branch by no pull request: its origin cannot be told"
            )
        if first.author not in members:
            members[first.author] = is_member(first.author)
        if members[first.author]:
            origin, contributor = FILIGRAN, None
        else:
            origin, contributor = COMMUNITY, first.author
        found[entry] = Approval(
            pull.number, approvers[pull.number], origin, contributor, automatic[pull.number]
        )
    return Approvals(commit, found)
