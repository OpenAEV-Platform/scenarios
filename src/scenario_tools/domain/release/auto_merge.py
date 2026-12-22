"""Whether a pull request is merged without a person: auto-merge's class.

A pull request is eligible only when all of these hold, and goes to a person otherwise, with
every reason:
- it is the agent's own: open, opened by its account, from a ``scenario-publish/`` branch of
  this repository into ``main``, and every commit is by the agent or the publish app, verified
  by GitHub;
- nobody objected: no review, comment or review comment by any account but the automation
  accounts, and no ``hold`` label;
- it adds one new entry under ``scenarios/vulnerabilities/``, its four files and nothing else,
  each a regular file within the size limit;
- each inject is a Nuclei templates scan of a template fetched from a link, and none is a
  workflow's step;
- ``validate`` reports nothing on the entry, information included: no text defect and no claim
  that the test is harmless (POL-017).

The files and commits are read at the pull request's last commit, the one auto-merge merges,
never at whatever the branch holds while the check runs. What GitHub gives out of its shape is
refused, never read in part. The reasons are codes and
fixed sentences: no text of the pull request is ever quoted.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from scenario_tools.domain.catalogue.entry import is_slug
from scenario_tools.domain.release.manifest import is_github_login
from scenario_tools.domain.release.pull_requests import AGENT
from scenario_tools.domain.shared.commits import is_commit_id
from scenario_tools.domain.shared.stored import Origin, injects

SWITCH = "auto-merge"  # policy/data/auto-merge.yaml
ELIGIBLE = "eligible"
HUMAN = "human"
DOMAIN = "scenarios/vulnerabilities"
BASE = "main"
FILES = frozenset({"scenario.yaml", "scenario.json", "README.md", "CHANGELOG.md"})
FILE_LIMIT = 1024 * 1024  # the most GitHub's contents answer gives of one file
BRANCH_PREFIX = "scenario-publish/"
HOLD = "hold"
# The app that pushes the agent's exports to its branches, and the release app, which merges.
PUBLISH_APP = "openaev-scenario-release-bot[bot]"
MERGER = "openaev-scenarios-release[bot]"
# Who may comment on the agent's pull requests without it being an objection.
AUTOMATION = frozenset({AGENT, PUBLISH_APP, MERGER, "github-actions[bot]"})
_AUTHORS = frozenset({AGENT, PUBLISH_APP})
_COMMITTERS = _AUTHORS | {"web-flow"}  # GitHub commits what is pushed through its API
# The built-in Nuclei contract that runs a template it fetches from a link.
NUCLEI_TEMPLATES = "2e7fc079-4531-4444-4444-928fe4a2fc0b"
TEMPLATE_URL = "template_url"
_CONTENT_KEYS = frozenset(
    {
        "expectations",
        "obfuscator",
        "target_property_selector",
        "target_selector",
        "targets",
        TEMPLATE_URL,
    }
)

REASONS = {
    "AUT-001": "the pull request is not the agent's: closed, another author, a branch other "
    "than scenario-publish/, a fork, or a target other than main",
    "AUT-002": "a commit is by another account than the agent's, or GitHub does not verify it",
    "AUT-003": "an account other than the automation accounts reviewed or commented, or the "
    "pull request is labelled hold",
    "AUT-004": "the pull request changes more than the four files of one new entry under "
    "scenarios/vulnerabilities/",
    "AUT-005": "a file of the entry is not a regular file, or is larger than 1 MiB",
    "AUT-006": "an inject is not a Nuclei templates scan of a template fetched from a link, "
    "or is a workflow's step",
    "AUT-007": "validate reports a finding on the entry, information included",
}


@dataclass(frozen=True)
class Switch:
    """Whether auto-merge is on, and the code owner its releases name as their approver."""

    enabled: bool
    owner: str


def switch_from_document(document: object) -> Switch:
    """The switch file: ``enabled``, true or false, and ``owner``, a login in lower case."""
    if not isinstance(document, Mapping) or set(document) != {"enabled", "owner"}:
        raise ValueError("auto-merge: must hold enabled and owner, alone")
    enabled, owner = document["enabled"], document["owner"]
    if not isinstance(enabled, bool):
        raise ValueError("auto-merge: enabled must be true or false")
    if not isinstance(owner, str) or not is_github_login(owner):
        raise ValueError("auto-merge: owner must be a GitHub login in lower case")
    return Switch(enabled, owner)


@dataclass(frozen=True)
class PullFacts:
    """What the class reads of a pull request: its number, last commit, author in lower case,
    branch, the branch it targets, whether it is open, comes from this repository and is a
    draft, and its labels in lower case."""

    number: int
    head: str
    author: str
    branch: str
    base: str
    open: bool
    own: bool
    draft: bool
    labels: frozenset[str]


def _malformed(what: str, why: str) -> ValueError:
    return ValueError(f"{what}: not as GitHub gives them: {why}")


def _field(value: object, *keys: str) -> Any:
    """``value[keys[0]][keys[1]]…``, or ``None`` where one is missing or not an object."""
    for key in keys:
        if not isinstance(value, Mapping) or key not in value:
            return None
        value = value[key]
    return value


def _login(account: object, what: str) -> str:
    login = _field(account, "login")
    if not isinstance(login, str) or not (
        is_github_login(login.lower()) or login.endswith("[bot]")
    ):
        raise _malformed(what, "an account without its login")
    return login.lower()


def pull_facts(pull: object, repository: str) -> PullFacts:
    """The facts of ``pull``, a pull request as GitHub gives it, of ``repository``."""
    number, head = _field(pull, "number"), _field(pull, "head", "sha")
    branch, draft = _field(pull, "head", "ref"), _field(pull, "draft")
    base, state = _field(pull, "base", "ref"), _field(pull, "state")
    source = _field(pull, "head", "repo", "full_name")  # none when the fork was deleted
    labels = _field(pull, "labels")
    if type(number) is not int or number < 1:
        raise _malformed("pull request", "no number")
    if not isinstance(head, str) or not is_commit_id(head):
        raise _malformed("pull request", f"#{number} without its last commit")
    if not isinstance(branch, str) or not isinstance(draft, bool):
        raise _malformed("pull request", f"#{number} without its branch or draft state")
    if not isinstance(base, str) or not isinstance(state, str):
        raise _malformed("pull request", f"#{number} without its target or state")
    if source is not None and not isinstance(source, str):
        raise _malformed("pull request", f"#{number} without the repository it comes from")
    if not isinstance(labels, list) or not all(isinstance(_field(x, "name"), str) for x in labels):
        raise _malformed("pull request", f"#{number} without its labels")
    return PullFacts(
        number,
        head,
        _login(_field(pull, "user"), "pull request"),
        branch,
        base,
        state == "open",
        source == repository,
        draft,
        frozenset(str(label["name"]).lower() for label in labels),
    )


def merged_by(pull: object) -> str | None:
    """The login, in lower case, of whoever merged ``pull``, a pull request as GitHub gives it,
    or ``None`` when it is not merged."""
    merger = _field(pull, "merged_by")
    return None if merger is None else _login(merger, "pull request")


def entry_of(files: object) -> str | None:
    """The entry ``files``, a pull request's files as GitHub lists them, add: one directory
    under ``scenarios/vulnerabilities/`` named as a slug, its four files added and nothing else;
    ``None`` otherwise."""
    if not isinstance(files, list):
        raise _malformed("files", "a list is needed")
    directories, names = set(), set()
    for file in files:
        name, status = _field(file, "filename"), _field(file, "status")
        if not isinstance(name, str) or not isinstance(status, str):
            raise _malformed("files", "one without its name or status")
        directory, _, base = name.rpartition("/")
        if status != "added" or directory.rpartition("/")[0] != DOMAIN:
            return None
        directories.add(directory)
        names.add(base)
    if len(directories) != 1 or names != FILES or len(files) != len(FILES):
        return None
    directory = directories.pop()
    return directory if is_slug(directory.rpartition("/")[2]) else None


def pinned(compared: object, head: str) -> tuple[list[Any], list[Any]]:
    """The files and the commits of ``compared``, GitHub's comparison of the default branch
    with ``head``, the pull request's last commit: every commit of it, or it is refused."""
    files, commits = _field(compared, "files"), _field(compared, "commits")
    total = _field(compared, "total_commits")
    if not isinstance(files, list) or not isinstance(commits, list) or type(total) is not int:
        raise _malformed("comparison", "no files, commits or count of commits")
    if total != len(commits) or not commits or _field(commits[-1], "sha") != head:
        raise _malformed("comparison", "not every commit, up to the last one")
    return files, commits


def regular_files(listing: object) -> bool:
    """Whether ``listing``, an entry's directory as GitHub's contents answer lists it at the
    pull request's last commit, holds the four files, each a regular file within the limit."""
    if not isinstance(listing, list):
        raise _malformed("directory", "a list is needed")
    found = {}
    for item in listing:
        name, kind, size = _field(item, "name"), _field(item, "type"), _field(item, "size")
        if not isinstance(name, str) or not isinstance(kind, str) or type(size) is not int:
            raise _malformed("directory", "an item without its name, type or size")
        found[name] = kind == "file" and 0 <= size <= FILE_LIMIT
    return found.keys() == FILES and all(found.values())


def own_commits(commits: object) -> bool:
    """Whether every one of ``commits``, a pull request's commits as GitHub lists them, was
    written by the agent or the publish app, committed by one of them or by GitHub, and is
    verified."""
    if not isinstance(commits, list) or not commits:
        raise _malformed("commits", "a list of at least one is needed")
    own = True
    for commit in commits:
        verified = _field(commit, "commit", "verification", "verified")
        if not isinstance(verified, bool):
            raise _malformed("commits", "one without its verification")
        author, committer = _field(commit, "author"), _field(commit, "committer")
        # None: an address no account holds, which may be anyone's.
        wrote = None if author is None else _login(author, "commits")
        committed = None if committer is None else _login(committer, "commits")
        own = own and verified and wrote in _AUTHORS and committed in _COMMITTERS
    return own


def objected(*threads: object, labels: frozenset[str]) -> bool:
    """Whether anyone but the automation accounts wrote in ``threads``, a pull request's
    reviews, comments and review comments as GitHub lists them, or it is labelled hold."""
    accounts: list[str] = []
    for thread in threads:
        if not isinstance(thread, list):
            raise _malformed("reviews and comments", "a list is needed")
        accounts += [_login(_field(item, "user"), "reviews and comments") for item in thread]
    return HOLD in labels or any(account not in AUTOMATION for account in accounts)


def nuclei_only(stored: object) -> bool:
    """Whether ``stored``, the entry's scenario as stored, holds at least one inject, and each,
    none of them a workflow's step, is a Nuclei templates scan of a template fetched from a
    link, whose content holds only the keys such a scan takes."""
    found = list(injects(stored))
    if not found:
        return False
    for each in found:
        contract = _field(each.inject, "inject_injector_contract", "injector_contract_id")
        content = _field(each.inject, "inject_content")
        if each.origin is not Origin.INJECT or contract != NUCLEI_TEMPLATES:
            return False
        if not isinstance(content, Mapping) or not content.keys() <= _CONTENT_KEYS:
            return False
        link = content.get(TEMPLATE_URL)
        if not isinstance(link, str) or not link:
            return False
    return True


def reasons(
    pull: PullFacts,
    *,
    commits_own: bool,
    objection: bool,
    entry: str | None,
    files_regular: bool,
    nuclei: bool,
    findings: int,
) -> tuple[str, ...]:
    """The codes of what keeps ``pull`` from being merged without a person, in order; none
    when it is eligible. ``entry`` is the new entry it adds, ``None`` when it does not add
    exactly one; what is read of the entry counts only then."""
    found = []
    if (
        not pull.open
        or pull.author != AGENT
        or not pull.branch.startswith(BRANCH_PREFIX)
        or not pull.own
        or pull.base != BASE
    ):
        found.append("AUT-001")
    if not commits_own:
        found.append("AUT-002")
    if objection:
        found.append("AUT-003")
    if entry is None:
        found.append("AUT-004")
    elif not files_regular:
        found.append("AUT-005")
    else:
        if not nuclei:
            found.append("AUT-006")
        if findings:
            found.append("AUT-007")
    return tuple(found)


def verdict_document(pull: PullFacts, codes: tuple[str, ...], *, enabled: bool) -> dict[str, Any]:
    """The verdict on ``pull``, as the auto-merge workflow reads it, with whether the switch
    is on: off, the workflow acts on no verdict."""
    return {
        "enabled": enabled,
        "pull_request": pull.number,
        "head": pull.head,
        "draft": pull.draft,
        "verdict": HUMAN if codes else ELIGIBLE,
        "reasons": [{"code": code, "message": REASONS[code]} for code in codes],
    }
