"""The repositories a Nuclei template may be fetched from, read from the maintainers' data, and
what keeps a template's link from naming one of them at a commit.

A repository is a GitHub one, named ``<owner>/<repository>`` in lower case. A template of it is
fetched in its raw form, at a commit: ``https://raw.githubusercontent.com/<owner>/<repository>/
<commit>/<path>``, or ``https://github.com/<owner>/<repository>/raw/<commit>/<path>``, which
leads there. A commit is its full hash, 40 hexadecimal characters in lower case: a branch or a
tag can be moved after the review, a commit cannot. A link is compared as written, never decoded
nor folded, and its path holds only letters, digits and ``. _ ~ + -`` between single slashes,
with no ``.`` or ``..`` segment, no query and no fragment: what passes is what the platform
fetches, and nothing a client or a server reads otherwise.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass

TEMPLATE_URL = "template_url"  # the field of an inject's content that holds a template's link

_KEYS = ("github_repositories", "reviewed_commits")
_REVIEWED_KEYS = frozenset({"repository", "commit", "path", "pull_request", "justification"})
_SCHEME = "https://"
# A GitHub account, 39 characters at most whose hyphens are single and inside, and one of its
# repositories, in lower case; never "." nor "..".
_REPOSITORY = re.compile(
    r"(?=[a-z0-9-]{1,39}/)[a-z0-9]+(?:-[a-z0-9]+)*/(?!\.\.?\Z)[a-z0-9._-]{1,100}"
)
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SEGMENT = re.compile(r"[A-Za-z0-9._~+-]+")
_DOTS = frozenset({".", ".."})
_NOT_PINNED = (
    "is not pinned to a commit's full hash, 40 hexadecimal characters in lower case: a branch or "
    "a tag can move after the review"
)
_NOT_PLAIN = (
    "has a path that is not plain (only letters, digits and . _ ~ + - between single slashes, "
    "no . or .. segment, no query nor fragment)"
)


@dataclass(frozen=True)
class PinnedTemplate:
    """An allowed repository, as ``<owner>/<repository>``, and a commit's full hash a template
    link names."""

    repository: str
    commit: str


@dataclass(frozen=True)
class ReviewedCommit:
    """A template at a commit off its repository's default branch that the maintainers read and
    accept: the head of a pull request of that repository, ``pull_request``, a template proposed
    upstream and not merged yet, at ``path`` in that commit, with why it is accepted. Only that
    template: another path of the same commit was not read."""

    pinned: PinnedTemplate
    path: str
    pull_request: int
    justification: str


def _reviewed(item: object, repositories: tuple[str, ...]) -> ReviewedCommit:
    """One reviewed commit of the data, or why it is refused."""
    if not isinstance(item, Mapping) or set(item) != _REVIEWED_KEYS:
        raise ValueError(
            "a reviewed commit is a repository, a commit, a path, a pull_request and a "
            "justification"
        )
    if item["repository"] not in repositories:
        raise ValueError("its repository is not one github_repositories lists")
    commit = item["commit"]
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise ValueError("its commit is not a full hash, 40 hexadecimal characters in lower case")
    path = item["path"]
    if not isinstance(path, str) or not _plain(path):
        raise ValueError(
            "its path is not plain (only letters, digits and . _ ~ + - between single slashes, "
            "no . or .. segment)"
        )
    number = item["pull_request"]
    if type(number) is not int or number < 1:
        raise ValueError("its pull_request is not a pull request number")
    justification = item["justification"]
    if (
        not isinstance(justification, str)
        or not 20 <= len(justification) <= 200
        or "\n" in justification
        or "\r" in justification
    ):
        raise ValueError("its justification is not one line of 20 to 200 characters")
    return ReviewedCommit(PinnedTemplate(item["repository"], commit), path, number, justification)


def _plain(path: str) -> bool:
    """Whether ``path`` holds only plain segments: letters, digits and ``. _ ~ + -`` between
    single slashes, never ``.`` nor ``..``."""
    return all(_SEGMENT.fullmatch(segment) and segment not in _DOTS for segment in path.split("/"))


@dataclass(frozen=True)
class TemplateSources:
    """The GitHub repositories, as ``<owner>/<repository>``, a Nuclei template may come from, and
    the commits off their default branch the maintainers reviewed."""

    repositories: tuple[str, ...]
    reviewed: tuple[ReviewedCommit, ...] = ()

    def review_of(self, link: str) -> ReviewedCommit | None:
        """The maintainers' review of the template ``link`` names, at its commit and its path,
        if they reviewed it; another path of a reviewed commit was not read."""
        located = self._read(link)[1]
        return next(
            (found for found in self.reviewed if (found.pinned, found.path) == located), None
        )

    @classmethod
    def from_document(cls, document: object) -> "TemplateSources":
        """Read the nuclei-templates data document: one list of distinct repositories, each
        ``<owner>/<repository>`` in lower case, so that a typo never allows another one."""
        if not isinstance(document, Mapping):
            raise ValueError("nuclei-templates: the document must be a mapping")
        unknown = sorted(str(key) for key in document if key not in _KEYS)
        if unknown:
            raise ValueError(f"nuclei-templates: unknown keys {', '.join(unknown)}")
        listed = document.get("github_repositories")
        if (
            not isinstance(listed, list)
            or not all(isinstance(item, str) for item in listed)
            or len(set(listed)) != len(listed)
        ):
            raise ValueError(
                "nuclei-templates: github_repositories must be a list of distinct texts"
            )
        if not all(_REPOSITORY.fullmatch(repository) for repository in listed):
            raise ValueError(
                "nuclei-templates: github_repositories must hold <owner>/<repository> names "
                "in lower case"
            )
        repositories = tuple(listed)
        items = document.get("reviewed_commits", [])
        if not isinstance(items, list):
            raise ValueError("nuclei-templates: reviewed_commits must be a list")
        reviewed: list[ReviewedCommit] = []
        for index, item in enumerate(items):
            try:
                found = _reviewed(item, repositories)
                if any(
                    (other.pinned, other.path) == (found.pinned, found.path) for other in reviewed
                ):
                    raise ValueError("it is listed twice")
            except ValueError as error:
                raise ValueError(f"nuclei-templates: reviewed_commits #{index}: {error}") from None
            reviewed.append(found)
        return cls(repositories, tuple(reviewed))

    def _commit_and_path(self, rest: str) -> tuple[str, str] | None:
        """The allowed repository ``rest``, a link without its scheme, leads to, and what
        follows it: its commit and the path after it; ``None`` when it leads to none."""
        for repository in self.repositories:
            for prefix in (
                f"raw.githubusercontent.com/{repository}/",
                f"github.com/{repository}/raw/",
            ):
                if rest.startswith(prefix):
                    return repository, rest[len(prefix) :]
        return None

    def _read(self, link: str) -> tuple[str | None, tuple[PinnedTemplate, str] | None]:
        """What keeps ``link`` from naming a template of an allowed repository at a commit, if
        anything, else the repository and the commit it names, with the template's path."""
        if not link.startswith(_SCHEME):
            return "does not start with https://", None
        found = self._commit_and_path(link[len(_SCHEME) :])
        if found is None:
            return (
                "does not lead to a repository that policy/data/nuclei-templates.yaml allows",
                None,
            )
        repository, rest = found
        commit, _, path = rest.partition("/")
        if not _COMMIT.fullmatch(commit):
            return _NOT_PINNED, None
        if not _plain(path):
            return _NOT_PLAIN, None
        return None, (PinnedTemplate(repository, commit), path)

    def problem(self, link: str) -> str | None:
        """What keeps ``link`` from naming a template of an allowed repository at a commit,
        said as the end of a sentence about the link, if anything."""
        return self._read(link)[0]

    def pinned(self, link: str) -> PinnedTemplate | None:
        """The allowed repository and the commit ``link`` names, when nothing keeps it from
        naming a template of that repository at that commit; ``None`` otherwise. The link alone
        does not show that the repository holds the commit: GitHub serves a commit of any fork
        of a repository under the repository's own link, so whoever can ask GitHub checks that
        the commit is on the repository's default branch."""
        located = self._read(link)[1]
        return located[0] if located is not None else None
