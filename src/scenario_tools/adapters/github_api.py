"""GitHub's API, read with the standard library, for what the workflows ask of it: the pull
requests a commit was merged by, the reviews and commits of a pull request, and whether someone
is a member of the organisation that owns the repository, or of one of its teams, for a
release; a repository's default branch, and whether a commit is on it, for the Nuclei templates
an entry fetches; a pull request, its files, comments and the files at its last commit, read
as data, for auto-merge.

Only ``api.github.com``, over HTTPS, with the token the workflow gives; a redirect is never
followed, as the token would go with it. Answers are read within a limit, each read within a
timeout, and an error is named by its kind: never the token, never what GitHub sent.
"""

import base64
import binascii
import http.client
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from scenario_tools.adapters.openaev_http import NoRedirect
from scenario_tools.adapters.safe_readers import parse_json
from scenario_tools.domain.release.manifest import is_github_login
from scenario_tools.domain.shared.commits import is_commit_id
from scenario_tools.ports.errors import EnvironmentProblemError, UnsafeInputError

API = "https://api.github.com"
ANSWER_LIMIT = 4 * 1024 * 1024
TIMEOUT = 30.0
_PAGE = 100
_PAGES = 10  # a pull request with more reviews than this is no pull request of this catalogue
_REPOSITORY = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
_TOKEN = re.compile(r"[A-Za-z0-9_.-]+")
_BRANCH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,254}")  # one plain name, never a path
# How GitHub compares a commit with a branch: the same commit, one the branch holds, one that
# follows the branch, or one off it.
COMPARED = frozenset({"identical", "behind", "ahead", "diverged"})
_HITS = 5  # search hits read for a commit: a commit is the head of one pull request, rarely more
_COMMITS = 250  # the most commits GitHub lists of a pull request
_TEAM = re.compile(r"[a-z0-9][a-z0-9_-]{0,99}")
_PATH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)*")

OpenUrl = Callable[[urllib.request.Request, float], Any]


def _opened(request: urllib.request.Request, timeout: float) -> Any:
    opener = urllib.request.build_opener(NoRedirect())
    return opener.open(request, timeout=timeout)  # nosec B310 - the URL is API's, over HTTPS


class HttpGitHub:
    """The repository ``repository`` (``owner/name``) on GitHub, read with ``token``."""

    def __init__(self, token: str, repository: str, *, open_url: OpenUrl = _opened) -> None:
        if not _TOKEN.fullmatch(token):
            raise EnvironmentProblemError("the GitHub token is missing or is not one")
        if not _REPOSITORY.fullmatch(repository) or repository.endswith(("/.", "/..")):
            raise EnvironmentProblemError(f"{repository!r} is not a GitHub repository name")
        self._token = token
        self._repository = repository
        self._open = open_url

    def _request(self, url: str) -> urllib.request.Request:
        return urllib.request.Request(  # noqa: S310 - the URL is API's, over HTTPS
            url,
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "scenario-tools",
            },
            method="GET",
        )

    def _get(self, path: str, what: str) -> list[Any]:
        found = self._read(f"/{path}", what)
        if not isinstance(found, list):
            raise EnvironmentProblemError(f"GitHub's answer for {what} is not a list")
        return found

    def _read(self, path: str, what: str, *, may_miss: bool = False) -> Any:
        """The JSON document GitHub answers for ``path``, under the repository's own URL;
        ``None`` when GitHub has nothing there and ``may_miss`` says that is an answer."""
        return self._read_url(f"{API}/repos/{self._repository}{path}", what, may_miss=may_miss)

    def _read_url(self, url: str, what: str, *, may_miss: bool = False) -> Any:
        """The JSON document GitHub answers at ``url``, one of the API's own."""
        request = self._request(url)
        try:
            with self._open(request, TIMEOUT) as answer:
                data = answer.read(ANSWER_LIMIT + 1)
        except urllib.error.HTTPError as error:
            if may_miss and error.code == 404:
                return None
            raise EnvironmentProblemError(
                f"cannot read {what} from GitHub: HTTP {error.code}"
            ) from None
        except (urllib.error.URLError, http.client.HTTPException, OSError):
            # Named by its kind only: the text of a broken answer is GitHub's, or anyone's.
            raise EnvironmentProblemError(f"cannot reach GitHub to read {what}") from None
        if len(data) > ANSWER_LIMIT:
            raise EnvironmentProblemError(
                f"GitHub's answer for {what} is larger than {ANSWER_LIMIT} bytes"
            )
        try:
            return parse_json(data, path=what)
        except UnsafeInputError as error:
            raise EnvironmentProblemError(f"GitHub's answer for {what} is not JSON") from error

    def default_branch(self) -> str:
        """The name of the repository's default branch: one plain name, or the environment
        cannot be used."""
        what = f"the default branch of {self._repository}"
        found = self._read("", what)
        branch = found.get("default_branch") if isinstance(found, dict) else None
        if not isinstance(branch, str) or not _BRANCH.fullmatch(branch):
            raise EnvironmentProblemError(f"GitHub's answer for {what} names no plain branch")
        return branch

    def compared(self, branch: str, commit: str) -> str | None:
        """How ``commit``, a full commit ID, compares with ``branch``, one of ``COMPARED``:
        ``identical`` or ``behind`` when the branch holds it; ``None`` when no commit of the
        repository's network has that ID. Only GitHub's word is taken, never its text."""
        if not _BRANCH.fullmatch(branch):
            raise EnvironmentProblemError(f"{branch!r} is not a plain branch name")
        if not is_commit_id(commit):
            raise EnvironmentProblemError(f"{commit!r} is not a commit ID")
        what = f"how {commit} compares with {branch} of {self._repository}"
        # One commit per page: the answer for a commit the branch holds lists none.
        found = self._read(f"/compare/{branch}...{commit}?per_page=1", what, may_miss=True)
        if found is None:
            return None  # no such commit
        status = found.get("status") if isinstance(found, dict) else None
        if not isinstance(status, str) or status not in COMPARED:
            raise EnvironmentProblemError(f"GitHub's answer for {what} gives no known status")
        return status

    def pulls_of(self, commit: str) -> list[Any]:
        """The pull requests GitHub associates with ``commit``, a full commit ID."""
        if not is_commit_id(commit):
            raise EnvironmentProblemError(f"{commit!r} is not a commit ID")
        pulls = self._get(
            f"commits/{commit}/pulls?per_page={_PAGE}", f"the pull requests of {commit}"
        )
        if len(pulls) >= _PAGE:  # a page full: more may follow, which are never guessed
            raise EnvironmentProblemError(
                f"{commit} has {_PAGE} pull requests or more: they cannot be read"
            )
        return pulls

    def reviews_of(self, number: int) -> list[Any]:
        """The reviews of the pull request ``number``, oldest first, every page of them."""
        if type(number) is not int or number < 1:
            raise EnvironmentProblemError(f"{number!r} is not a pull request number")
        reviews: list[Any] = []
        what = f"the reviews of pull request #{number}"
        for page in range(1, _PAGES + 1):
            found = self._get(f"pulls/{number}/reviews?per_page={_PAGE}&page={page}", what)
            reviews += found
            if len(found) < _PAGE:
                return reviews
        raise EnvironmentProblemError(
            f"pull request #{number} has more than {_PAGE * _PAGES} reviews: it cannot be read"
        )

    def commits_of(self, number: int) -> list[Any]:
        """The commits of the pull request ``number``, every page of them. GitHub lists 250 at
        most: a pull request with as many is refused, its other commits never guessed."""
        if type(number) is not int or number < 1:
            raise EnvironmentProblemError(f"{number!r} is not a pull request number")
        commits: list[Any] = []
        what = f"the commits of pull request #{number}"
        for page in range(1, _COMMITS // _PAGE + 2):
            found = self._get(f"pulls/{number}/commits?per_page={_PAGE}&page={page}", what)
            commits += found
            if len(found) < _PAGE or len(commits) >= _COMMITS:
                break
        if len(commits) >= _COMMITS:
            raise EnvironmentProblemError(
                f"pull request #{number} has {_COMMITS} commits or more: they cannot be read"
            )
        return commits

    def check_team(self, team: str) -> None:
        """Stop unless ``team``, a team of the organisation that owns the repository, is one
        the token can read: a 404 on a membership would otherwise say "not in it" of all."""
        if not _TEAM.fullmatch(team):
            raise EnvironmentProblemError(f"{team!r} is not a team's name")
        organisation = self._repository.split("/")[0]
        what = f"the team {team} of {organisation}"
        found = self._read_url(f"{API}/orgs/{organisation}/teams/{team}", what, may_miss=True)
        if not isinstance(found, dict):
            raise EnvironmentProblemError(f"cannot read {what}: no such team for the token")

    def is_in_team(self, team: str, login: str) -> bool:
        """Whether ``login``, a GitHub login in lower case, is an active member of ``team``, a
        team of the organisation that owns the repository; a pending invitation is not. Any
        answer but a membership or a 404 stops rather than guessing."""
        if not _TEAM.fullmatch(team):
            raise EnvironmentProblemError(f"{team!r} is not a team's name")
        if not is_github_login(login):
            raise EnvironmentProblemError(f"{login!r} is not a GitHub login in lower case")
        organisation = self._repository.split("/")[0]
        what = f"whether {login} is in the team {team} of {organisation}"
        url = f"{API}/orgs/{organisation}/teams/{team}/memberships/{login}"
        found = self._read_url(url, what, may_miss=True)
        if found is None:
            return False
        state: object = found.get("state") if isinstance(found, dict) else None
        if state not in ("active", "pending"):
            raise EnvironmentProblemError(f"GitHub's answer for {what} gives no known state")
        return state == "active"

    def is_member(self, login: str) -> bool:
        """Whether ``login``, a GitHub login in lower case, is a member of the organisation that
        owns the repository, private members included: GitHub says so with a 204, and says
        that one is not with a 404. Any other answer stops rather than guessing: a token that
        cannot read the private members is redirected to the public ones, which would take
        every private member for one of the community."""
        if not is_github_login(login):
            raise EnvironmentProblemError(f"{login!r} is not a GitHub login in lower case")
        organisation = self._repository.split("/")[0]
        what = f"whether {login} is a member of {organisation}"
        request = self._request(f"{API}/orgs/{organisation}/members/{login}")
        try:
            with self._open(request, TIMEOUT) as answer:
                status = answer.status
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return False
            if error.code == 302:
                raise EnvironmentProblemError(
                    f"cannot read {what}: the token cannot read its private members"
                ) from None
            raise EnvironmentProblemError(f"cannot read {what}: HTTP {error.code}") from None
        except (urllib.error.URLError, http.client.HTTPException, OSError):
            raise EnvironmentProblemError(f"cannot reach GitHub to read {what}") from None
        if status != 204:
            raise EnvironmentProblemError(f"cannot read {what}: HTTP {status}")
        return True

    def pull_request_with_head(self, commit: str) -> int | None:
        """The number of a pull request of the repository, open or merged, whose head is
        ``commit``, a full commit ID: a commit of a fork that GitHub serves under the
        repository's own link. GitHub's search finds it by the commit, and the pull request
        itself confirms its head, since a search hit only mentions the commit; ``None`` when
        none does."""
        if not is_commit_id(commit):
            raise EnvironmentProblemError(f"{commit!r} is not a commit ID")
        what = f"the pull requests of {self._repository} whose head is {commit}"
        query = urllib.parse.quote(f"repo:{self._repository} type:pr {commit}", safe="")
        found = self._read_url(f"{API}/search/issues?q={query}&per_page={_HITS}", what)
        items = found.get("items") if isinstance(found, dict) else None
        if not isinstance(items, list):
            raise EnvironmentProblemError(f"GitHub's answer for {what} is not a search result")
        for item in items[:_HITS]:
            number = item.get("number") if isinstance(item, dict) else None
            if type(number) is not int or number < 1:
                continue
            pull = self._read(f"/pulls/{number}", f"pull request #{number} of {self._repository}")
            head = pull.get("head") if isinstance(pull, dict) else None
            if not isinstance(head, dict) or head.get("sha") != commit:
                continue
            if pull.get("state") == "open" or pull.get("merged_at"):
                return number
        return None

    def _paged(self, path: str, what: str) -> list[Any]:
        """Every page of the list at ``path``, oldest first: more than ``_PAGES`` pages is no
        pull request of this catalogue, and is refused."""
        items: list[Any] = []
        for page in range(1, _PAGES + 1):
            found = self._get(f"{path}?per_page={_PAGE}&page={page}", what)
            items += found
            if len(found) < _PAGE:
                return items
        raise EnvironmentProblemError(f"{what} are more than {_PAGE * _PAGES}: they cannot be read")

    @staticmethod
    def _checked(number: int) -> int:
        if type(number) is not int or number < 1:
            raise EnvironmentProblemError(f"{number!r} is not a pull request number")
        return number

    def pull(self, number: int) -> Any:
        """The pull request ``number``, as GitHub gives it."""
        return self._read(f"/pulls/{self._checked(number)}", f"pull request #{number}")

    def comparison(self, branch: str, commit: str) -> Any:
        """GitHub's comparison of ``branch`` with ``commit``, a full commit ID: the files the
        commit changes since the branch, and the first hundred of its commits. Whoever asks for
        an entry's four files and a few commits needs no more to know there are others."""
        if not _BRANCH.fullmatch(branch):
            raise EnvironmentProblemError(f"{branch!r} is not a plain branch name")
        if not is_commit_id(commit):
            raise EnvironmentProblemError(f"{commit!r} is not a commit ID")
        what = f"how {commit} compares with {branch} of {self._repository}"
        return self._read(f"/compare/{branch}...{commit}?per_page={_PAGE}", what)

    def comments_of(self, number: int) -> list[Any]:
        """The comments on the pull request ``number``, oldest first."""
        what = f"the comments on pull request #{number}"
        return self._paged(f"issues/{self._checked(number)}/comments", what)

    def review_comments_of(self, number: int) -> list[Any]:
        """The review comments on the lines of the pull request ``number``, oldest first."""
        what = f"the review comments on pull request #{number}"
        return self._paged(f"pulls/{self._checked(number)}/comments", what)

    def _contents(self, path: str, commit: str) -> Any:
        if not _PATH.fullmatch(path) or any(part in (".", "..") for part in path.split("/")):
            raise EnvironmentProblemError(f"{path!r} is not a plain path of the repository")
        if not is_commit_id(commit):
            raise EnvironmentProblemError(f"{commit!r} is not a commit ID")
        return self._read(f"/contents/{path}?ref={commit}", f"{path} at {commit}")

    def listing(self, path: str, commit: str) -> list[Any]:
        """The items of the directory ``path`` at ``commit``, as GitHub lists them."""
        found = self._contents(path, commit)
        if not isinstance(found, list):
            raise EnvironmentProblemError(f"GitHub's answer for {path} at {commit} is no directory")
        return found

    def file_at(self, path: str, commit: str) -> bytes:
        """The bytes of the regular file ``path`` at ``commit``, as GitHub gives them: whole,
        or the environment cannot be used."""
        found = self._contents(path, commit)
        what = f"{path} at {commit}"
        if not isinstance(found, dict) or (found.get("type"), found.get("encoding")) != (
            "file",
            "base64",
        ):
            raise EnvironmentProblemError(f"GitHub's answer for {what} gives no file's content")
        content, size = found.get("content"), found.get("size")
        if not isinstance(content, str):
            raise EnvironmentProblemError(f"GitHub's answer for {what} gives no file's content")
        try:  # GitHub cuts the text in lines, which decoding skips
            data = base64.b64decode(content, validate=False)
        except (binascii.Error, ValueError):
            raise EnvironmentProblemError(f"GitHub's answer for {what} is not base64") from None
        if type(size) is not int or len(data) != size:
            raise EnvironmentProblemError(f"GitHub's answer for {what} gives a part of the file")
        return data
