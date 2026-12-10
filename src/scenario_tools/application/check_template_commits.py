"""Check that each Nuclei template the entries fetch is on its repository's default branch.

POL-012 lets a template link name a commit of an allowed repository only, and reads the link
alone. GitHub serves a commit of any fork of a repository under the repository's own link, the
head of an unmerged pull request from a fork among them: such a link passes POL-012 while the
repository never held what it names. So GitHub is asked, once for each repository and commit,
how the commit compares with the repository's default branch: the branch must hold it. A link
POL-012 refuses is left to it, and a scenario that cannot be read to the checks of validate.

One exception: a template at a commit the maintainers reviewed, which
policy/data/nuclei-templates.yaml lists under reviewed_commits with its path, a template proposed
upstream and not merged yet that a maintainer read at that commit. It is reported, without
blocking; another path of the same commit was not read, and still blocks. The list is the base
branch's: a template is added in a pull request of its own, which a code owner of the policy data
approves. A commit that is the head of a pull request of the repository, open or merged, and is
not listed still blocks, its finding naming that pull request, since anyone can open one.
"""

from collections.abc import Callable, Iterable, Mapping

from scenario_tools.domain.policy.templates import (
    TEMPLATE_URL,
    PinnedTemplate,
    ReviewedCommit,
    TemplateSources,
)
from scenario_tools.domain.shared.finding import Finding, Severity
from scenario_tools.domain.shared.stored import injects

CODE = "POL-012"
_CONTENT = "inject_content"
HELD = frozenset({"identical", "behind"})  # the commit is the branch's head, or one before it


def _proposed(pinned: PinnedTemplate, pull: int) -> str:
    return (
        f"this Nuclei template link names the head commit of {pinned.repository}#{pull}, not "
        "merged nor reviewed: a maintainer reads the template at that commit, then lists it "
        "under reviewed_commits in policy/data/nuclei-templates.yaml, in a pull request of its own"
    )


def _reviewed(review: ReviewedCommit) -> str:
    return (
        f"reviewed template commit of {review.pinned.repository}#{review.pull_request}: "
        f"{review.justification}"
    )


def _message(pinned: PinnedTemplate, branch: str, status: str | None) -> str:
    if status is None:
        found = f"names a commit that no repository of {pinned.repository}'s network holds"
    else:
        found = (
            f"names a commit that is not on {pinned.repository}'s default branch, {branch} "
            f"(GitHub compares it as {status}): a commit of a fork, or of a pull request not "
            "merged, is served under the repository's link too"
        )
    return f"this Nuclei template link {found}; use a commit of {branch}"


def template_commit_findings(
    scenarios: Iterable[tuple[str, object]],
    sources: TemplateSources,
    *,
    default_branch: Callable[[str], str],
    compared: Callable[[str, str, str], str | None],
    pull_with_head: Callable[[str, str], int | None],
) -> tuple[Finding, ...]:
    """A blocking POL-012 finding for each template link of ``scenarios``, pairs of the path of
    a stored ``scenario.json`` and its document, that names a commit of an allowed repository of
    ``sources`` its default branch does not hold. ``default_branch`` gives the name of a
    repository's default branch, and ``compared`` how a commit compares with a branch of a
    repository, as GitHub says it, ``None`` for a commit no repository of its network holds.
    A template at a commit the maintainers reviewed, of ``sources``, at the path they read, is
    reported without blocking. Otherwise ``pull_with_head`` gives the number of a pull request of
    a repository, open or merged, whose head is a commit, if any, for the blocking finding to name
    it."""
    branches: dict[str, str] = {}
    statuses: dict[PinnedTemplate, str | None] = {}
    pulls: dict[PinnedTemplate, int | None] = {}
    findings: list[Finding] = []
    for path, stored in scenarios:
        for found in injects(stored):
            held = found.inject.get(_CONTENT)
            link = held.get(TEMPLATE_URL) if isinstance(held, Mapping) else None
            pinned = sources.pinned(link) if isinstance(link, str) else None
            if pinned is None or not isinstance(link, str):
                continue  # a template the platform holds, or a link POL-012 refuses
            if pinned.repository not in branches:
                branches[pinned.repository] = default_branch(pinned.repository)
            branch = branches[pinned.repository]
            if pinned not in statuses:
                statuses[pinned] = compared(pinned.repository, branch, pinned.commit)
            status = statuses[pinned]
            if status in HELD:
                continue
            field = f"{found.pointer}/{_CONTENT}/{TEMPLATE_URL}"
            review = sources.review_of(link) if status is not None else None
            if review is not None:
                findings.append(Finding(CODE, Severity.INFO, path, field, _reviewed(review)))
                continue
            if status is not None and pinned not in pulls:
                pulls[pinned] = pull_with_head(pinned.repository, pinned.commit)
            pull = pulls.get(pinned)
            message = _message(pinned, branch, status) if pull is None else _proposed(pinned, pull)
            findings.append(Finding(CODE, Severity.BLOCKING, path, field, message))
    return tuple(findings)
