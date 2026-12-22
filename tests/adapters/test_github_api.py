"""GitHub's API, read with the standard library: what the release workflow asks of it."""

import base64
import http.client
import http.server
import io
import json
import threading
import urllib.error
import urllib.request
from typing import Any

import pytest

from scenario_tools.adapters import github_api
from scenario_tools.adapters.github_api import ANSWER_LIMIT, HttpGitHub
from scenario_tools.ports.errors import EnvironmentProblemError

TOKEN = "test-token-0123456789"  # noqa: S105 - the tests' own, never a real one
REPOSITORY = "OpenAEV-Platform/scenarios"
COMMIT = "a" * 40


class _Answer(io.BytesIO):
    status = 200

    def __enter__(self) -> "_Answer":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _api(pages: dict[str, Any], asked: list[urllib.request.Request] | None = None) -> HttpGitHub:
    def open_url(request: urllib.request.Request, timeout: float) -> _Answer:
        assert timeout > 0
        if asked is not None:
            asked.append(request)
        answer = pages[request.full_url]
        if isinstance(answer, Exception):
            raise answer
        return _Answer(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    return HttpGitHub(TOKEN, REPOSITORY, open_url=open_url)


def test_the_pull_requests_of_a_commit_are_asked_with_the_token_as_github_wants() -> None:
    url = f"https://api.github.com/repos/{REPOSITORY}/commits/{COMMIT}/pulls?per_page=100"
    asked: list[urllib.request.Request] = []

    pulls = _api({url: [{"number": 9}]}, asked).pulls_of(COMMIT)

    assert pulls == [{"number": 9}]
    [request] = asked
    assert request.get_header("Authorization") == f"Bearer {TOKEN}"
    assert request.get_header("Accept") == "application/vnd.github+json"
    assert request.get_header("X-github-api-version") == "2022-11-28"
    assert request.get_method() == "GET"


def test_the_reviews_of_a_pull_request_are_read_page_after_page() -> None:
    base = f"https://api.github.com/repos/{REPOSITORY}/pulls/9/reviews?per_page=100&page="
    first = [{"id": n} for n in range(100)]
    pages = {f"{base}1": first, f"{base}2": [{"id": 100}]}

    assert _api(pages).reviews_of(9) == [*first, {"id": 100}]


def test_a_pull_request_with_too_many_reviews_is_refused() -> None:
    base = f"https://api.github.com/repos/{REPOSITORY}/pulls/9/reviews?per_page=100&page="
    pages = {f"{base}{page}": [{"id": n} for n in range(100)] for page in range(1, 12)}

    with pytest.raises(EnvironmentProblemError, match="more than 1000 reviews"):
        _api(pages).reviews_of(9)


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (urllib.error.HTTPError("u", 403, "Forbidden", None, None), "HTTP 403"),  # type: ignore[arg-type]
        (urllib.error.URLError("no route"), "cannot reach GitHub"),
        (TimeoutError(), "cannot reach GitHub"),
        (http.client.BadStatusLine("secret status line"), "cannot reach GitHub"),
        (http.client.IncompleteRead(b"partial"), "cannot reach GitHub"),
        (b"not json", "not JSON"),
        (b"[" * 200 + b"]" * 200, "not JSON"),
        (b" " * (ANSWER_LIMIT + 1), f"larger than {ANSWER_LIMIT} bytes"),
        ({"not": "a list"}, "not a list"),
    ],
)
def test_what_github_cannot_give_is_the_environment_s_fault_and_never_shows_the_token(
    answer: Any, said: str
) -> None:
    url = f"https://api.github.com/repos/{REPOSITORY}/commits/{COMMIT}/pulls?per_page=100"

    with pytest.raises(EnvironmentProblemError, match=said) as error:
        _api({url: answer}).pulls_of(COMMIT)
    assert TOKEN not in str(error.value)
    assert "secret status line" not in str(error.value)


@pytest.mark.parametrize(
    ("token", "repository"),
    [("", REPOSITORY), ("a b", REPOSITORY), ("x\n", REPOSITORY), (TOKEN, "scenarios"),
     (TOKEN, "a/b/c"), (TOKEN, "../x"), (TOKEN, "a b/c"), (TOKEN, "a/."), (TOKEN, "a/..")],
)  # fmt: skip
def test_a_token_or_a_repository_unfit_to_ask_with_is_refused(token: str, repository: str) -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        HttpGitHub(token, repository)
    if token:
        assert token not in str(error.value)


@pytest.mark.parametrize("commit", ["HEAD", "a" * 39, "../x", "A" * 40])
def test_a_commit_that_is_no_commit_id_is_never_asked(commit: str) -> None:
    with pytest.raises(EnvironmentProblemError, match="not a commit"):
        _api({}).pulls_of(commit)


@pytest.mark.parametrize("number", [0, -1, True])
def test_a_pull_request_that_is_no_number_is_never_asked(number: int) -> None:
    with pytest.raises(EnvironmentProblemError, match="not a pull request number"):
        _api({}).reviews_of(number)


def test_a_commit_with_a_page_full_of_pull_requests_is_refused() -> None:
    url = f"https://api.github.com/repos/{REPOSITORY}/commits/{COMMIT}/pulls?per_page=100"

    with pytest.raises(EnvironmentProblemError, match="100 pull requests or more"):
        _api({url: [{"number": n} for n in range(100)]}).pulls_of(COMMIT)


def test_a_redirect_comes_back_as_an_error_and_the_token_never_goes_further(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real answer over the loopback: the redirect is said, never followed."""
    followed: list[str] = []

    class Redirecting(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/elsewhere"):
                followed.append(self.headers.get("Authorization", ""))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.end_headers()

        def log_message(self, *arguments: object) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Redirecting)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(github_api, "API", f"http://127.0.0.1:{server.server_port}")
    try:
        with pytest.raises(EnvironmentProblemError, match="HTTP 302"):
            HttpGitHub(TOKEN, REPOSITORY).pulls_of(COMMIT)
    finally:
        server.shutdown()
        server.server_close()
    assert followed == []


MEMBER_URL = "https://api.github.com/orgs/OpenAEV-Platform/members/jdoe"


def _member_api(answer: Any, asked: list[urllib.request.Request] | None = None) -> HttpGitHub:
    def open_url(request: urllib.request.Request, timeout: float) -> _Answer:
        assert timeout > 0
        if asked is not None:
            asked.append(request)
        assert request.full_url == MEMBER_URL
        if isinstance(answer, Exception):
            raise answer
        found = _Answer(b"")
        found.status = answer
        return found

    return HttpGitHub(TOKEN, REPOSITORY, open_url=open_url)


def test_a_member_of_the_organisation_is_told_by_a_204_asked_with_the_token() -> None:
    asked: list[urllib.request.Request] = []

    assert _member_api(204, asked).is_member("jdoe") is True
    [request] = asked
    assert request.get_header("Authorization") == f"Bearer {TOKEN}"
    assert request.get_method() == "GET"


def test_one_who_is_no_member_is_told_by_a_404() -> None:
    gone = urllib.error.HTTPError(MEMBER_URL, 404, "Not Found", None, None)  # type: ignore[arg-type]

    assert _member_api(gone).is_member("jdoe") is False


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (urllib.error.HTTPError("u", 302, "Found", None, None), "cannot read its private members"),  # type: ignore[arg-type]
        (urllib.error.HTTPError("u", 403, "Forbidden", None, None), "HTTP 403"),  # type: ignore[arg-type]
        (200, "HTTP 200"),
        (urllib.error.URLError("down"), "cannot reach GitHub"),
    ],
)
def test_any_other_answer_on_membership_stops_rather_than_guessing(answer: Any, said: str) -> None:
    with pytest.raises(EnvironmentProblemError, match=said) as error:
        _member_api(answer).is_member("jdoe")

    assert TOKEN not in str(error.value)


@pytest.mark.parametrize("login", ["JDoe", "a" * 40, "../x", ""])
def test_a_login_that_is_no_github_login_is_never_asked(login: str) -> None:
    with pytest.raises(EnvironmentProblemError, match="GitHub login"):
        _member_api(204).is_member(login)


# The commits of a pull request, and the code owners' team.

COMMITS_URL = f"https://api.github.com/repos/{REPOSITORY}/pulls/9/commits?per_page=100&page="
TEAM_URL = "https://api.github.com/orgs/OpenAEV-Platform/teams/scenarios-maintainers/memberships/"


def test_the_commits_of_a_pull_request_are_read_page_after_page() -> None:
    first = [{"sha": n} for n in range(100)]
    pages = {f"{COMMITS_URL}1": first, f"{COMMITS_URL}2": [{"sha": 100}]}

    assert _api(pages).commits_of(9) == [*first, {"sha": 100}]


def test_a_pull_request_with_as_many_commits_as_github_lists_is_refused() -> None:
    """GitHub lists 250 commits of a pull request at most: the others are never guessed."""
    pages = {f"{COMMITS_URL}{page}": [{"sha": n} for n in range(100)] for page in (1, 2)}
    pages[f"{COMMITS_URL}3"] = [{"sha": n} for n in range(50)]

    with pytest.raises(EnvironmentProblemError, match="250 commits or more"):
        _api(pages).commits_of(9)


def test_a_pull_request_with_fewer_commits_than_github_lists_is_read_whole() -> None:
    pages = {f"{COMMITS_URL}{page}": [{"sha": n} for n in range(100)] for page in (1, 2)}
    pages[f"{COMMITS_URL}3"] = [{"sha": n} for n in range(49)]

    assert len(_api(pages).commits_of(9)) == 249


def test_the_code_owners_team_is_found_or_the_run_stops() -> None:
    team = "https://api.github.com/orgs/OpenAEV-Platform/teams/scenarios-maintainers"
    gone = urllib.error.HTTPError("u", 404, "Not Found", None, None)  # type: ignore[arg-type]

    _api({team: {"slug": "scenarios-maintainers"}}).check_team("scenarios-maintainers")
    with pytest.raises(EnvironmentProblemError, match="cannot read the team scenarios-maintainers"):
        _api({team: gone}).check_team("scenarios-maintainers")
    with pytest.raises(EnvironmentProblemError, match="is not a team's name"):
        _api({}).check_team("../x")


@pytest.mark.parametrize(("state", "member"), [("active", True), ("pending", False)])
def test_an_active_member_of_the_team_is_in_it(state: str, member: bool) -> None:
    asked: list[urllib.request.Request] = []
    pages = {f"{TEAM_URL}jdoe": {"state": state, "role": "member"}}

    assert _api(pages, asked).is_in_team("scenarios-maintainers", "jdoe") is member
    [request] = asked
    assert request.get_header("Authorization") == f"Bearer {TOKEN}"


def test_one_the_team_does_not_hold_is_told_by_a_404() -> None:
    gone = urllib.error.HTTPError("u", 404, "Not Found", None, None)  # type: ignore[arg-type]

    assert _api({f"{TEAM_URL}jdoe": gone}).is_in_team("scenarios-maintainers", "jdoe") is False


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (urllib.error.HTTPError("u", 403, "Forbidden", None, None), "HTTP 403"),  # type: ignore[arg-type]
        (urllib.error.HTTPError("u", 302, "Found", None, None), "HTTP 302"),  # type: ignore[arg-type]
        (urllib.error.URLError("down"), "cannot reach GitHub"),
        ({"state": "unknown"}, "no known state"),
        ([], "no known state"),
    ],
)
def test_any_other_answer_on_the_team_stops_rather_than_guessing(answer: Any, said: str) -> None:
    with pytest.raises(EnvironmentProblemError, match=said) as error:
        _api({f"{TEAM_URL}jdoe": answer}).is_in_team("scenarios-maintainers", "jdoe")

    assert TOKEN not in str(error.value)


@pytest.mark.parametrize(("team", "login"), [("../x", "jdoe"), ("t", "JDoe"), ("t", "../x")])
def test_a_team_or_login_out_of_their_shape_is_never_asked(team: str, login: str) -> None:
    with pytest.raises(EnvironmentProblemError, match="is not a"):
        _api({}).is_in_team(team, login)


# A repository's default branch, and how a commit compares with it.

UPSTREAM = "projectdiscovery/nuclei-templates"
COMPARE = f"https://api.github.com/repos/{UPSTREAM}/compare/main...{COMMIT}?per_page=1"


def _upstream(
    pages: dict[str, Any], asked: list[urllib.request.Request] | None = None
) -> HttpGitHub:
    def open_url(request: urllib.request.Request, timeout: float) -> _Answer:
        assert timeout > 0
        if asked is not None:
            asked.append(request)
        answer = pages[request.full_url]
        if isinstance(answer, Exception):
            raise answer
        return _Answer(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    return HttpGitHub(TOKEN, UPSTREAM, open_url=open_url)


def test_the_default_branch_is_read_from_the_repository() -> None:
    asked: list[urllib.request.Request] = []
    url = f"https://api.github.com/repos/{UPSTREAM}"

    assert _upstream({url: {"default_branch": "main"}}, asked).default_branch() == "main"
    [request] = asked
    assert request.get_header("Authorization") == f"Bearer {TOKEN}"
    assert request.get_method() == "GET"


@pytest.mark.parametrize(
    "answer",
    [
        {},
        {"default_branch": None},
        {"default_branch": ""},
        {"default_branch": "a/b"},  # a path, never a plain name
        {"default_branch": "../x"},
        {"default_branch": ".hidden"},
        {"default_branch": "main\n"},
        {"default_branch": "a" * 256},
        ["main"],
    ],
)
def test_a_default_branch_that_is_no_plain_name_is_the_environment_s_fault(answer: Any) -> None:
    url = f"https://api.github.com/repos/{UPSTREAM}"

    with pytest.raises(EnvironmentProblemError, match=r"names no plain branch$"):
        _upstream({url: answer}).default_branch()


@pytest.mark.parametrize("status", ["identical", "behind", "ahead", "diverged"])
def test_how_a_commit_compares_with_the_branch_is_github_s_word(status: str) -> None:
    asked: list[urllib.request.Request] = []

    assert (
        _upstream({COMPARE: {"status": status, "commits": []}}, asked).compared("main", COMMIT)
        == status
    )
    [request] = asked
    assert request.full_url == COMPARE  # one commit per page, never the whole history


def test_a_commit_no_repository_of_the_network_holds_is_none() -> None:
    missing = urllib.error.HTTPError(COMPARE, 404, "Not Found", None, None)  # type: ignore[arg-type]

    assert _upstream({COMPARE: missing}).compared("main", COMMIT) is None


def test_another_refusal_of_the_comparison_is_the_environment_s_fault() -> None:
    refused = urllib.error.HTTPError(COMPARE, 403, "Forbidden", None, None)  # type: ignore[arg-type]

    with pytest.raises(EnvironmentProblemError, match=r"HTTP 403$"):
        _upstream({COMPARE: refused}).compared("main", COMMIT)


def test_a_missing_repository_is_the_environment_s_fault() -> None:
    url = f"https://api.github.com/repos/{UPSTREAM}"
    missing = urllib.error.HTTPError(url, 404, "Not Found", None, None)  # type: ignore[arg-type]

    with pytest.raises(EnvironmentProblemError, match=r"HTTP 404$"):
        _upstream({url: missing}).default_branch()


@pytest.mark.parametrize(
    "answer", [{}, {"status": "unknown"}, {"status": None}, {"status": ["behind"]}, ["behind"]]
)
def test_a_comparison_without_a_known_status_is_the_environment_s_fault(answer: Any) -> None:
    with pytest.raises(EnvironmentProblemError, match=r"gives no known status$"):
        _upstream({COMPARE: answer}).compared("main", COMMIT)


@pytest.mark.parametrize(
    ("branch", "commit"),
    [
        ("a/b", COMMIT),
        ("", COMMIT),
        ("main", "main"),
        ("main", COMMIT[:39]),
        ("main", COMMIT.upper()),
    ],
)
def test_a_comparison_is_asked_of_a_plain_branch_and_a_full_commit_only(
    branch: str, commit: str
) -> None:
    with pytest.raises(EnvironmentProblemError):
        _upstream({}).compared(branch, commit)


# The pull request whose head is a commit of a fork.

HEAD = "7de486291f595cc5bf8c749597eb1ce3e3028d47"
SEARCH = (
    "https://api.github.com/search/issues?q=repo%3Aprojectdiscovery%2Fnuclei-templates%20type%3Apr%20"
    f"{HEAD}&per_page=5"
)


def _pull(
    number: int, sha: str = HEAD, state: str = "open", merged: str | None = None
) -> dict[str, Any]:
    return {"number": number, "state": state, "merged_at": merged, "head": {"sha": sha}}


def test_the_pull_request_whose_head_is_the_commit_is_found_and_confirmed() -> None:
    asked: list[urllib.request.Request] = []
    pages = {
        SEARCH: {"items": [{"number": 17680}]},
        f"https://api.github.com/repos/{UPSTREAM}/pulls/17680": _pull(17680),
    }

    assert _upstream(pages, asked).pull_request_with_head(HEAD) == 17680
    assert [request.full_url for request in asked] == [
        SEARCH,
        f"https://api.github.com/repos/{UPSTREAM}/pulls/17680",
    ]
    assert all(request.get_header("Authorization") == f"Bearer {TOKEN}" for request in asked)


def test_a_merged_pull_request_s_head_counts_and_a_closed_one_does_not() -> None:
    pages = {
        SEARCH: {"items": [{"number": 1}, {"number": 2}]},
        f"https://api.github.com/repos/{UPSTREAM}/pulls/1": _pull(1, state="closed"),
        f"https://api.github.com/repos/{UPSTREAM}/pulls/2": _pull(
            2, state="closed", merged="2026-11-30T00:00:00Z"
        ),
    }

    assert _upstream(pages).pull_request_with_head(HEAD) == 2


@pytest.mark.parametrize(
    "items",
    [
        [],
        [{"number": 3}],  # a hit that only mentions the commit: its head is another one
        [{"number": "3"}, {"number": 0}, {"number": True}, "x"],
    ],
)
def test_no_pull_request_has_the_commit_as_head(items: list[Any]) -> None:
    pages = {
        SEARCH: {"items": items},
        f"https://api.github.com/repos/{UPSTREAM}/pulls/3": _pull(3, sha="b" * 40),
    }

    assert _upstream(pages).pull_request_with_head(HEAD) is None


def test_only_five_hits_are_read() -> None:
    pages: dict[str, Any] = {SEARCH: {"items": [{"number": n} for n in range(1, 8)]}}
    for n in range(1, 8):
        pages[f"https://api.github.com/repos/{UPSTREAM}/pulls/{n}"] = _pull(n, sha="c" * 40)
    asked: list[urllib.request.Request] = []

    assert _upstream(pages, asked).pull_request_with_head(HEAD) is None
    assert len(asked) == 1 + 5


@pytest.mark.parametrize("answer", [{}, {"items": None}, [], {"items": "x"}])
def test_a_search_answer_without_items_is_the_environment_s_fault(answer: Any) -> None:
    with pytest.raises(EnvironmentProblemError, match=r"is not a search result$"):
        _upstream({SEARCH: answer}).pull_request_with_head(HEAD)


def test_a_pull_request_is_looked_for_by_a_full_commit_only() -> None:
    with pytest.raises(EnvironmentProblemError):
        _upstream({}).pull_request_with_head(HEAD[:12])


API_REPO = f"https://api.github.com/repos/{REPOSITORY}"


def test_a_pull_request_and_its_comparison_at_a_commit_are_read() -> None:
    pages = {
        f"{API_REPO}/pulls/9": {"number": 9},
        f"{API_REPO}/compare/main...{HEAD}?per_page=100": {"files": []},
    }

    assert _api(pages).pull(9) == {"number": 9}
    assert _api(pages).comparison("main", HEAD) == {"files": []}


@pytest.mark.parametrize(
    ("branch", "commit", "why"),
    [
        ("main/../x", HEAD, "'main/../x' is not a plain branch name"),
        ("main", HEAD[:12], f"'{HEAD[:12]}' is not a commit ID"),
    ],
)
def test_the_comparison_of_a_pull_request_is_asked_of_a_plain_branch_and_full_commit(
    branch: str, commit: str, why: str
) -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        _api({}).comparison(branch, commit)

    assert str(error.value) == why


@pytest.mark.parametrize("kind", ["comments_of", "review_comments_of"])
def test_the_comments_of_a_pull_request_are_read_page_after_page(kind: str) -> None:
    path = "issues/9/comments" if kind == "comments_of" else "pulls/9/comments"
    base = f"{API_REPO}/{path}?per_page=100&page="
    first = [{"id": n} for n in range(100)]
    pages = {f"{base}1": first, f"{base}2": [{"id": 100}]}

    assert getattr(_api(pages), kind)(9) == [*first, {"id": 100}]


def test_a_pull_request_with_too_many_comments_is_refused() -> None:
    base = f"{API_REPO}/issues/9/comments?per_page=100&page="
    pages = {f"{base}{page}": [{"id": n} for n in range(100)] for page in range(1, 12)}

    with pytest.raises(EnvironmentProblemError) as error:
        _api(pages).comments_of(9)

    assert str(error.value) == (
        "the comments on pull request #9 are more than 1000: they cannot be read"
    )


@pytest.mark.parametrize("kind", ["pull", "comments_of", "review_comments_of"])
@pytest.mark.parametrize("number", [0, -1, True, "9"])
def test_a_pull_request_that_is_no_number_is_never_asked_for_auto_merge(
    kind: str, number: object
) -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        getattr(_api({}), kind)(number)

    assert str(error.value) == f"{number!r} is not a pull request number"


DIRECTORY = "scenarios/vulnerabilities/cve-2026-1-x"


def test_a_directory_is_listed_at_a_commit() -> None:
    url = f"{API_REPO}/contents/{DIRECTORY}?ref={COMMIT}"

    assert _api({url: [{"name": "README.md"}]}).listing(DIRECTORY, COMMIT) == [
        {"name": "README.md"}
    ]


def test_a_file_is_no_directory() -> None:
    url = f"{API_REPO}/contents/{DIRECTORY}?ref={COMMIT}"

    with pytest.raises(EnvironmentProblemError) as error:
        _api({url: {"type": "file"}}).listing(DIRECTORY, COMMIT)

    assert str(error.value) == f"GitHub's answer for {DIRECTORY} at {COMMIT} is no directory"


def _file(data: bytes, **changes: object) -> dict[str, object]:
    encoded = base64.b64encode(data).decode()
    answer: dict[str, object] = {
        "type": "file",
        "encoding": "base64",
        "content": "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60)),
        "size": len(data),
    }
    answer.update(changes)
    return answer


FILE = f"{DIRECTORY}/README.md"
FILE_URL = f"{API_REPO}/contents/{FILE}?ref={COMMIT}"


def test_a_file_is_read_whole_at_a_commit() -> None:
    data = b"# A sheet\n" * 50

    assert _api({FILE_URL: _file(data)}).file_at(FILE, COMMIT) == data


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        ([], "gives no file's content"),
        (_file(b"x", type="symlink"), "gives no file's content"),
        (_file(b"x", type="dir"), "gives no file's content"),
        (_file(b"x", encoding="none"), "gives no file's content"),
        (_file(b"x", content=None), "gives no file's content"),
        (_file(b"x", content="abcde"), "is not base64"),
        (_file(b"xyz", size=2), "gives a part of the file"),
        (_file(b"xyz", size="3"), "gives a part of the file"),
        (_file(b"xyz", size=None), "gives a part of the file"),
    ],
)
def test_an_answer_that_is_no_whole_file_is_refused(answer: object, why: str) -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        _api({FILE_URL: answer}).file_at(FILE, COMMIT)

    assert str(error.value) == f"GitHub's answer for {FILE} at {COMMIT} {why}"


@pytest.mark.parametrize(
    "path", ["", "/x", "x/", "a/../b", "a/./b", "..", "a b", "a?ref=x", "a%2Fb", ".github"]
)
def test_a_path_that_is_no_plain_path_is_never_asked(path: str) -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        _api({}).file_at(path, COMMIT)

    assert str(error.value) == f"{path!r} is not a plain path of the repository"


def test_contents_at_what_is_no_commit_are_never_asked() -> None:
    with pytest.raises(EnvironmentProblemError) as error:
        _api({}).listing(DIRECTORY, "main")

    assert str(error.value) == "'main' is not a commit ID"
