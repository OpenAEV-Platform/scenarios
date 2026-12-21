"""What GitHub says of pull requests, read for a release: the pull request merged as the last
commit that changed an entry, into the default branch of the repository, and those who
approved what it merged. An approver approved the pull request's last commit, is a person,
neither its author nor one who committed to it nor the agent's account, and is in the code
owners' team, which the caller asks. What GitHub gives out of its shape is refused, never read
in part."""

from dataclasses import dataclass
from typing import Any

from scenario_tools.domain.release.manifest import is_github_login

# A review that decides: an approval, a request for changes, or one dismissed, which no longer
# counts. A comment, or a review not yet submitted, decides nothing.
_DECISIVE = frozenset({"APPROVED", "CHANGES_REQUESTED", "DISMISSED"})
# What a pull request GitHub gives must hold, to be read.
_PULL = frozenset({"number", "merge_commit_sha", "merged_at", "head", "user", "base"})
# The team CODEOWNERS names for every file: only its members approve. The role GitHub shows a
# reviewer is not asked: it shows a private member of the organisation as a contributor.
CODE_OWNERS = "scenarios-maintainers"
# The account the agent opens its pull requests with, and pushes to them: never an approver.
AGENT = "filigran-automation"


@dataclass(frozen=True)
class MergedPullRequest:
    """A pull request merged: its number, its last commit, as merged, and its author's login,
    in lower case."""

    number: int
    head: str
    author: str


def _malformed(what: str, why: str) -> ValueError:
    return ValueError(f"{what}: not as GitHub gives them: {why}")


def _field(value: object, *keys: str) -> Any:
    """``value[keys[0]][keys[1]]…``, or ``None`` where one is missing or not an object."""
    for key in keys:
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    return value


def approvers_from_reviews(
    reviews: object, pull: MergedPullRequest, committers: frozenset[str]
) -> tuple[str, ...]:
    """The logins, in lower case and sorted, of those whose last decisive review of ``pull``'s
    last commit approves it, from its reviews as GitHub lists them, oldest first; never its
    author, one of ``committers``, nor the agent's account. The caller keeps the code owners."""
    if not isinstance(reviews, list):
        raise _malformed("reviews", "a list is needed")
    approves: dict[str, bool] = {}
    for review in reviews:
        kind, login = _field(review, "user", "type"), _field(review, "user", "login")
        state = _field(review, "state")
        if not isinstance(kind, str) or not isinstance(state, str):
            raise _malformed("reviews", f"one of #{pull.number} without its reviewer or its state")
        if not isinstance(review, dict) or "commit_id" not in review:
            raise _malformed("reviews", f"one of #{pull.number} without the commit it reviewed")
        if kind != "User":  # a bot, or an organisation, never approves
            continue
        if not isinstance(login, str) or not is_github_login(login.lower()):
            raise _malformed("reviews", f"one of #{pull.number} without its reviewer's login")
        login = login.lower()
        if login in (pull.author, AGENT) or login in committers or state not in _DECISIVE:
            continue
        # An approval of an earlier commit approves what was not merged: it never counts. A
        # request for changes or a dismissal withdraws an approval, whatever it reviewed.
        approves[login] = state == "APPROVED" and review["commit_id"] == pull.head
    return tuple(sorted(login for login, approved in approves.items() if approved))


def committers_from_commits(commits: object, pull: MergedPullRequest) -> frozenset[str] | None:
    """The logins, in lower case, of the accounts that wrote and committed ``pull``'s commits,
    as GitHub lists them; ``None`` when one commit is not verified, or names an address no
    account holds: who wrote it may then be anyone, an approver among them."""
    if not isinstance(commits, list):
        raise _malformed("commits", "a list is needed")
    accounts: list[object] = []
    verified: list[object] = []
    for commit in commits:
        if not isinstance(commit, dict) or not commit.keys() >= {"author", "committer"}:
            raise _malformed("commits", f"one of #{pull.number} without its author or committer")
        accounts += [commit["author"], commit["committer"]]
        verified.append(_field(commit, "commit", "verification", "verified"))
    if not all(isinstance(each, bool) for each in verified):
        raise _malformed("commits", f"one of #{pull.number} without its verification")
    logins = [_field(account, "login") for account in accounts if account is not None]
    if not all(isinstance(login, str) for login in logins):
        raise _malformed("commits", f"one of #{pull.number} without an account's login")
    if None in accounts or not all(verified):
        return None
    return frozenset(str(login).lower() for login in logins)


def merged_pull_request(pulls: object, commit: str, repository: str) -> MergedPullRequest | None:
    """The pull request merged as ``commit`` into the default branch of ``repository``, among
    the pull requests GitHub associates with it; none when no pull request was."""
    if not isinstance(pulls, list):
        raise _malformed("pull requests", "a list is needed")
    merged = []
    for pull in pulls:
        number, head = _field(pull, "number"), _field(pull, "head", "sha")
        author = _field(pull, "user", "login")
        base, name = _field(pull, "base", "ref"), _field(pull, "base", "repo", "full_name")
        default = _field(pull, "base", "repo", "default_branch")
        if not isinstance(pull, dict) or not pull.keys() >= _PULL:
            raise _malformed("pull requests", "one without its number, merge, head, author or base")
        if type(number) is not int or number < 1:
            raise _malformed("pull requests", "one without its number")
        if not all(isinstance(value, str) for value in (head, author, base, name, default)):
            raise _malformed("pull requests", f"#{number} without its head, author or base")
        into_default = name == repository and base == default
        if pull["merge_commit_sha"] == commit and pull["merged_at"] is not None and into_default:
            merged.append(MergedPullRequest(number, head, author.lower()))
    if len(merged) > 1:
        raise _malformed("pull requests", f"several were merged as {commit}")
    return merged[0] if merged else None
