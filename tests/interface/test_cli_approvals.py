"""The ``approvals`` command: who approved the last change of every entry, for ``build``."""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from scenario_tools.interface.cli import main
from tests.support.interface import patch_interface

ROOT = Path(__file__).parents[2]
EASM = "scenarios/techniques/easm"
REPOSITORY = "OpenAEV-Platform/scenarios"
TOKEN = "test-token-0123456789"  # noqa: S105 - the tests' own, never a real one
MEMBERS = "test-members-token-9876543210"  # the tests' own, never a real one


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(  # noqa: S603 - a fixed program, arguments of the test's own
        ["git", "-C", str(root), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _repository(tmp_path: Path) -> tuple[Path, str]:
    root = tmp_path / "repository"
    for path in ("policy", "schemas", EASM):
        shutil.copytree(ROOT / path, root / path)
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
         "commit.gpgsign=false", "commit", "-q", "-m", "start")  # fmt: skip
    return root, _git(root, "rev-parse", "HEAD")


def _pull(number: int, commit: str) -> dict[str, Any]:
    return {
        "number": number,
        "merge_commit_sha": commit,
        "merged_at": "2026-10-01T00:00:00Z",
        "head": {"sha": "c" * 40},
        "user": {"login": "author"},
        "base": {"ref": "main", "repo": {"full_name": REPOSITORY, "default_branch": "main"}},
    }


APPROVAL = {
    "user": {"login": "Alice", "type": "User"},
    "state": "APPROVED",
    "commit_id": "c" * 40,
    "author_association": "MEMBER",
}


def _run(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    out: Path,
    pulls: dict[str, Any] | None = None,
    reviews: dict[int, Any] | None = None,
    members: frozenset[str] = frozenset({"author"}),
    owners: frozenset[str] = frozenset({"alice"}),
    committed: tuple[str, ...] = (),
    extra: tuple[str, ...] = (),
    merged: dict[int, Any] | None = None,
    **env: str,
) -> tuple[Any, list[tuple[str, str]]]:
    made: list[tuple[str, str]] = []

    class GitHub:
        def __init__(self, token: str, repository: str) -> None:
            made.append((token, repository))
            self._token = token

        def pulls_of(self, commit: str) -> Any:
            assert self._token == TOKEN  # the pull requests are read with the workflow's token
            return (pulls or {})[commit]

        def reviews_of(self, number: int) -> Any:
            assert self._token == TOKEN
            return (reviews or {})[number]

        def pull(self, number: int) -> Any:
            assert self._token == TOKEN
            return {"number": number, "merged_by": (merged or {})[number]}

        def is_member(self, login: str) -> bool:
            assert self._token == MEMBERS  # the members, with the token that reads them only
            return login in members

        def commits_of(self, number: int) -> Any:
            assert self._token == TOKEN
            verified = {"verification": {"verified": True}}
            return [
                {"author": {"login": login}, "committer": {"login": login}, "commit": verified}
                for login in committed
            ]

        def check_team(self, team: str) -> None:
            assert self._token == MEMBERS
            assert team == "scenarios-maintainers"

        def is_in_team(self, team: str, login: str) -> bool:
            assert self._token == MEMBERS  # the team, with the token that reads private members
            assert team == "scenarios-maintainers"
            return login in owners

    patch_interface(monkeypatch, "HttpGitHub", GitHub)
    environment = {"GITHUB_TOKEN": TOKEN, "MEMBERS_TOKEN": MEMBERS, **env}
    result = CliRunner(env=environment).invoke(
        main, ["--format", "json", "approvals", "--repo", str(root), "--out", str(out), *extra]
    )
    return result, made


def test_the_approvals_of_every_entry_are_written_for_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, {commit: [_pull(123, commit)]}, {123: [APPROVAL]})

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes()) == {
        "schema_version": 1,
        "commit": commit,
        "entries": {EASM: {"pull_request": 123, "approvers": ["alice"], "origin": "filigran"}},
    }
    assert made == [(TOKEN, REPOSITORY), (MEMBERS, REPOSITORY)]
    assert TOKEN not in result.output
    assert MEMBERS not in result.output


def test_an_approval_by_one_out_of_the_code_owners_team_is_not_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, _ = _run(
        monkeypatch,
        root,
        out,
        {commit: [_pull(123, commit)]},
        {123: [APPROVAL]},
        owners=frozenset(),
    )

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["entries"][EASM]["approvers"] == []


def test_a_code_owner_who_committed_to_the_pull_request_is_not_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, _ = _run(
        monkeypatch,
        root,
        out,
        {commit: [_pull(123, commit)]},
        {123: [APPROVAL]},
        committed=("Alice",),
    )

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["entries"][EASM]["approvers"] == []


def test_an_entry_first_brought_by_one_who_is_no_member_is_of_the_community(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, _ = _run(
        monkeypatch, root, out, {commit: [_pull(123, commit)]}, {123: []}, members=frozenset()
    )

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["entries"][EASM] == {
        "pull_request": 123,
        "approvers": [],
        "origin": "community",
        "contributor": "author",
    }


def test_without_a_token_to_read_the_members_nothing_is_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, MEMBERS_TOKEN="")

    assert result.exit_code == 3, result.output
    assert "MEMBERS_TOKEN" in result.output
    assert (made, out.exists()) == ([], False)


def test_a_run_for_another_repository_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, GITHUB_REPOSITORY="someone/fork")

    assert result.exit_code == 3, result.output
    assert "not of someone/fork" in result.output
    assert (made, out.exists()) == ([], False)


def test_without_a_token_nothing_is_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, _ = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, GITHUB_TOKEN="")

    assert result.exit_code == 3, result.output
    assert "GITHUB_TOKEN" in result.output
    assert (made, out.exists()) == ([], False)


def test_an_entry_no_pull_request_changed_last_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, _ = _run(monkeypatch, root, out, {commit: []})

    assert result.exit_code == 3, result.output
    assert "by no pull request" in result.output
    assert not out.exists()


@pytest.mark.parametrize("place", ["inside", "taken", "missing"])
def test_the_output_is_a_new_file_outside_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    root, _ = _repository(tmp_path)
    out = {
        "inside": root / "approvals.json",
        "taken": tmp_path / "taken.json",
        "missing": tmp_path / "missing" / "approvals.json",
    }[place]
    if place == "taken":
        out.write_text("{}")

    result, _ = _run(monkeypatch, root, out)

    assert result.exit_code == 2, result.output


def test_more_approvers_than_a_release_lists_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    reviews = [dict(APPROVAL, user={"login": f"user{n}", "type": "User"}) for n in range(11)]
    out = tmp_path / "approvals.json"

    owners = frozenset(f"user{n}" for n in range(11))

    result, _ = _run(
        monkeypatch, root, out, {commit: [_pull(123, commit)]}, {123: reviews}, owners=owners
    )

    assert result.exit_code == 3, result.output
    assert "at most 10 approvers" in result.output
    assert not out.exists()


def _released(tmp_path: Path, root: Path) -> Path:
    """The manifest of a release of the checkout, as the channel's last one."""
    commit = _git(root, "rev-parse", "HEAD")
    approvals = tmp_path / "released-approvals.json"
    entry = {"pull_request": 122, "approvers": ["alice"], "origin": "filigran"}
    approvals.write_text(
        json.dumps({"schema_version": 1, "commit": commit, "entries": {EASM: entry}})
    )
    out = tmp_path / "released"
    result = CliRunner().invoke(
        main,
        ["build", "--repo", str(root), "--previous-release", "none", "--channel", "edge",
         "--approvals", str(approvals), "--out", str(out)],
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    return out / "manifest.json"


def _changed(root: Path) -> str:
    """The checkout, with a new version of its entry committed: the commit."""
    metadata = root / EASM / "scenario.yaml"
    text = metadata.read_text()
    version = next(line for line in text.splitlines() if line.startswith("version: "))
    metadata.write_text(text.replace(version, "version: 9.9.9", 1))
    changelog = root / EASM / "CHANGELOG.md"
    title, rest = changelog.read_text().split("\n", 1)
    changelog.write_text(f"{title}\n\n## 9.9.9 — 2026-10-30\n\n- A new version.\n{rest}")
    rendered = CliRunner().invoke(main, ["render", str(root / EASM)])
    assert rendered.exit_code == 0, rendered.output
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
         "commit.gpgsign=false", "commit", "-q", "-am", "change")  # fmt: skip
    return _git(root, "rev-parse", "HEAD")


def _pending(result: Any) -> list[tuple[str, str]]:
    return [(f["code"], f["path"]) for f in json.loads(result.output)["findings"]]


def test_a_released_version_without_approval_is_not_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    previous = _released(tmp_path, root)
    out = tmp_path / "approvals.json"

    result, _ = _run(
        monkeypatch, root, out, {commit: [_pull(122, commit)]}, {122: []},
        extra=("--pending", str(previous)),
    )  # fmt: skip

    assert result.exit_code == 0, result.output
    assert _pending(result) == []


def test_a_new_version_without_approval_is_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, first = _repository(tmp_path)
    previous = _released(tmp_path, root)
    commit = _changed(root)
    out = tmp_path / "approvals.json"
    pulls = {first: [_pull(122, first)], commit: [_pull(123, commit)]}

    result, _ = _run(monkeypatch, root, out, pulls, {123: []}, extra=("--pending", str(previous)))

    assert result.exit_code == 1, result.output
    assert _pending(result) == [("REL-004", EASM)]
    assert "#123" in json.loads(result.output)["findings"][0]["message"]
    assert json.loads(out.read_bytes())["entries"][EASM]["approvers"] == []  # build reads it


def test_a_new_version_approved_by_a_code_owner_is_not_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, first = _repository(tmp_path)
    previous = _released(tmp_path, root)
    commit = _changed(root)
    out = tmp_path / "approvals.json"
    pulls = {first: [_pull(122, first)], commit: [_pull(123, commit)]}

    result, _ = _run(
        monkeypatch, root, out, pulls, {123: [APPROVAL]}, extra=("--pending", str(previous))
    )

    assert result.exit_code == 0, result.output
    assert _pending(result) == []


def test_every_entry_without_approval_is_pending_before_a_first_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, commit = _repository(tmp_path)
    out = tmp_path / "approvals.json"

    result, _ = _run(
        monkeypatch, root, out, {commit: [_pull(123, commit)]}, {123: []},
        extra=("--pending", "none"),
    )  # fmt: skip

    assert result.exit_code == 1, result.output
    assert _pending(result) == [("REL-004", EASM)]


def test_a_previous_release_that_fails_its_schema_asks_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)
    previous = tmp_path / "manifest.json"
    previous.write_text(json.dumps({"schema_version": 1}))
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, extra=("--pending", str(previous)))

    assert result.exit_code == 3, result.output
    assert "does not meet its schema" in result.output
    assert (made, out.exists()) == ([], False)


def test_a_previous_release_inside_the_repository_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)

    result, made = _run(
        monkeypatch, root, tmp_path / "approvals.json",
        extra=("--pending", str(root / "manifest.json")),
    )  # fmt: skip

    assert result.exit_code == 2, result.output
    assert made == []


def test_pending_lists_what_build_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, first = _repository(tmp_path)
    previous = _released(tmp_path, root)
    commit = _changed(root)
    out = tmp_path / "approvals.json"
    pulls = {first: [_pull(122, first)], commit: [_pull(123, commit)]}
    listed, _ = _run(monkeypatch, root, out, pulls, {123: []}, extra=("--pending", str(previous)))

    built = CliRunner().invoke(
        main,
        ["--format", "json", "build", "--repo", str(root), "--previous-release", str(previous),
         "--channel", "edge", "--approvals", str(out), "--out", str(tmp_path / "next"),
         "--new-approvals-required"],
    )  # fmt: skip

    blocked = [(f["code"], f["path"]) for f in json.loads(built.output)["findings"]]
    assert [found for found in blocked if found[0] == "REL-004"] == _pending(listed)
    assert _pending(listed) == [("REL-004", EASM)]


def test_pending_refuses_a_checkout_with_uncommitted_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)
    previous = _released(tmp_path, root)
    (root / EASM / "scenario.yaml").write_text("version: 9.9.9\n")
    out = tmp_path / "approvals.json"

    result, made = _run(monkeypatch, root, out, extra=("--pending", str(previous)))

    assert result.exit_code == 3, result.output
    assert "not committed" in result.output
    assert (made, out.exists()) == ([], False)


def test_an_entry_whose_version_cannot_be_read_is_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, first = _repository(tmp_path)
    previous = _released(tmp_path, root)
    (root / EASM / "scenario.yaml").write_text("- not: a mapping\n")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
         "commit.gpgsign=false", "commit", "-q", "-am", "break")  # fmt: skip
    commit = _git(root, "rev-parse", "HEAD")
    out = tmp_path / "approvals.json"
    pulls = {first: [_pull(122, first)], commit: [_pull(123, commit)]}

    result, _ = _run(monkeypatch, root, out, pulls, {123: []}, extra=("--pending", str(previous)))

    assert result.exit_code == 1, result.output
    assert _pending(result) == [("REL-004", EASM)]  # never left out as released


def _auto_merge(root: Path, *, on: bool) -> str:
    """Turns auto-merge on or off in the checkout, committed: the commit."""
    switch = f"enabled: {'true' if on else 'false'}\nowner: laugiov\n"
    (root / "policy/data/auto-merge.yaml").write_text(switch)
    _git(root, "add", ".")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
         "commit.gpgsign=false", "commit", "-q", "-m", "switch")  # fmt: skip
    return _git(root, "rev-parse", "HEAD")


def _agent_s(number: int, commit: str) -> dict[str, Any]:
    return {**_pull(number, commit), "user": {"login": "Filigran-Automation"}}


RELEASE_APP = {"login": "openaev-scenarios-release[bot]", "type": "Bot"}


@pytest.mark.parametrize(
    ("on", "merger", "automatic"),
    [
        (True, RELEASE_APP, True),
        (True, {"login": "Filigran-Automation", "type": "User"}, False),
        (False, RELEASE_APP, False),
    ],
)
def test_a_pull_request_of_the_agent_the_release_app_merged_is_approved_automatically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on: bool, merger: Any, automatic: bool
) -> None:
    root, first = _repository(tmp_path)
    previous = _released(tmp_path, root)
    _auto_merge(root, on=on)
    commit = _changed(root)
    out = tmp_path / "approvals.json"
    pulls = {first: [_agent_s(122, first)], commit: [_agent_s(123, commit)]}
    members = frozenset({"filigran-automation"})

    result, _ = _run(
        monkeypatch, root, out, pulls, {123: []}, members=members,
        extra=("--pending", str(previous)), merged={123: merger},
    )  # fmt: skip

    assert out.exists(), result.output
    entry = json.loads(out.read_bytes())["entries"][EASM]
    if automatic:
        assert result.exit_code == 0, result.output
        assert entry == {
            "pull_request": 123,
            "approvers": [],
            "origin": "filigran",
            "mode": "automatic",
        }
    else:
        assert result.exit_code == 1, result.output
        assert _pending(result) == [("REL-004", EASM)]
        assert "mode" not in entry
