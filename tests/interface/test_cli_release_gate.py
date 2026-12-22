"""The ``release-gate`` command: whether a run of the Release workflow publishes, and how."""

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from scenario_tools.adapters.data_files import YamlDataLoader
from scenario_tools.domain.release.auto_merge import MERGER
from scenario_tools.domain.release.gate import switch_from_document
from scenario_tools.interface.cli import main
from tests.support.interface import patch_interface

ROOT = Path(__file__).parents[2]
EASM = "scenarios/techniques/easm"
MEMBERS = "test-members-token-9876543210"  # the tests' own, never a real one


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(  # noqa: S603 - a fixed program, arguments of the test's own
        ["git", "-C", str(root), *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "-c", "user.name=t", "-c", "user.email=t@example.org", "-c",
         "commit.gpgsign=false", "commit", "-q", "-m", message)  # fmt: skip
    return _git(root, "rev-parse", "HEAD")


def _repository(tmp_path: Path, *, enabled: bool = True) -> tuple[Path, str]:
    """A checkout whose switch is ``enabled``, and the commit of its channel's release."""
    root = tmp_path / "repository"
    for path in ("policy", EASM):
        shutil.copytree(ROOT / path, root / path)
    switch = root / "policy/data/release-automation.yaml"
    switch.write_text(f"enabled: {'true' if enabled else 'false'}\n")
    _git(root, "init", "-q")
    release = _commit(root, "released")
    (root / EASM / "README.md").write_text("changed\n")
    _commit(root, "a scenario changed")
    return root, release


def _run(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    out: Path,
    *,
    event: str = "push",
    actor: str = "Alice",
    head: str | None = None,
    since: str = "none",
    owners: frozenset[str] = frozenset({"alice"}),
    **env: str,
) -> tuple[Any, list[str]]:
    asked: list[str] = []

    class GitHub:
        def __init__(self, token: str, repository: str) -> None:
            assert (token, repository) == (MEMBERS, "OpenAEV-Platform/scenarios")

        def check_team(self, team: str) -> None:
            assert team == "scenarios-maintainers"

        def is_in_team(self, team: str, login: str) -> bool:
            assert team == "scenarios-maintainers"
            asked.append(login)
            return login in owners

    patch_interface(monkeypatch, "HttpGitHub", GitHub)
    arguments = ["--format", "json", "release-gate", "--repo", str(root), "--event", event]
    arguments += ["--actor", actor, "--head", head or _git(root, "rev-parse", "HEAD")]
    arguments += ["--since", since, "--out", str(out)]
    result = CliRunner(env={"MEMBERS_TOKEN": MEMBERS, **env}).invoke(main, arguments)
    return result, asked


def test_a_merge_by_a_code_owner_publishes_approved_by_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path)
    out = tmp_path / "gate.json"

    result, asked = _run(monkeypatch, root, out, since=release)

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes()) == {
        "go": True,
        "reason": "go",
        "mode": "automatic",
        "approver": "alice",
    }
    assert asked == ["alice"]
    assert MEMBERS not in result.output


@pytest.mark.parametrize(
    ("enabled", "moved", "since_release", "reason"),
    [
        (False, False, False, "switched-off"),
        (True, True, False, "superseded"),
        (True, False, True, "no-change"),
    ],
)
def test_a_push_that_publishes_nothing_says_why_and_asks_no_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    enabled: bool,
    moved: bool,
    since_release: bool,
    reason: str,
) -> None:
    root, _ = _repository(tmp_path, enabled=enabled)
    head = _git(root, "rev-parse", "HEAD")
    out = tmp_path / "gate.json"

    result, asked = _run(
        monkeypatch,
        root,
        out,
        head="f" * 40 if moved else head,
        since=head if since_release else "none",
    )

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["go"] is False
    assert json.loads(out.read_bytes())["reason"] == reason
    assert asked == []


def test_a_merge_by_one_who_is_no_code_owner_fails_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path)
    out = tmp_path / "gate.json"

    result, _ = _run(monkeypatch, root, out, actor="filigran-automation", since=release)

    assert result.exit_code == 1, result.output
    assert [f["code"] for f in json.loads(result.output)["findings"]] == ["REL-006"]
    assert not out.exists()


def test_a_manual_run_publishes_whatever_the_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path, enabled=False)
    out = tmp_path / "gate.json"

    result, asked = _run(monkeypatch, root, out, event="workflow_dispatch", actor="Bob")

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes()) == {
        "go": True,
        "reason": "go",
        "mode": "manual",
        "approver": "bob",
    }
    assert asked == []


def test_without_the_members_token_the_code_owner_is_never_guessed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path)
    out = tmp_path / "gate.json"

    result, _ = _run(monkeypatch, root, out, since=release, MEMBERS_TOKEN="")

    assert result.exit_code == 3, result.output
    assert "MEMBERS_TOKEN is not set" in result.output
    assert not out.exists()


@pytest.mark.parametrize("switch", ["enabled: yes please\n", "on: true\n", ""])
def test_a_switch_file_out_of_its_shape_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, switch: str
) -> None:
    root, release = _repository(tmp_path)
    (root / "policy/data/release-automation.yaml").write_text(switch)
    out = tmp_path / "gate.json"

    result, _ = _run(monkeypatch, root, out, since=release)

    assert result.exit_code == 3, result.output
    assert "policy data cannot be used" in result.output


@pytest.mark.parametrize(
    ("given", "message"),
    [
        ({"head": "HEAD"}, "--head is a full commit ID, and --since one or none"),
        ({"since": "main"}, "--head is a full commit ID, and --since one or none"),
    ],
)
def test_arguments_out_of_their_shape_are_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, given: dict[str, str], message: str
) -> None:
    root, _ = _repository(tmp_path)

    head = given.get("head", _git(root, "rev-parse", "HEAD"))
    actor, since = given.get("actor", "alice"), given.get("since", "none")

    result, _ = _run(monkeypatch, root, tmp_path / "gate.json", head=head, actor=actor, since=since)

    assert result.exit_code == 2
    assert message in result.output


def test_a_manual_run_by_one_that_is_no_login_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _ = _repository(tmp_path)

    result, _ = _run(
        monkeypatch, root, tmp_path / "gate.json", event="workflow_dispatch", actor="-x"
    )

    assert result.exit_code == 2
    assert "--actor is a GitHub login" in result.output


def test_a_code_owner_s_login_in_mixed_case_is_read_in_lower_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path)
    out = tmp_path / "gate.json"

    result, asked = _run(
        monkeypatch, root, out, actor="Seb-MIGUEL", since=release, owners=frozenset({"seb-miguel"})
    )

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["approver"] == "seb-miguel"
    assert asked == ["seb-miguel"]


def test_a_bot_s_push_ends_quiet_while_switched_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path, enabled=False)
    out = tmp_path / "gate.json"

    result, asked = _run(monkeypatch, root, out, actor="github-merge-queue[bot]", since=release)

    assert result.exit_code == 0, result.output
    assert json.loads(out.read_bytes())["reason"] == "switched-off"
    assert asked == []


def test_the_repository_s_switch_is_one_the_gate_reads() -> None:
    loader = YamlDataLoader(ROOT / "policy" / "data")

    assert switch_from_document(loader.load("release-automation")) in (True, False)


@pytest.mark.parametrize("on", [True, False])
def test_a_merge_by_the_release_app_publishes_only_while_auto_merge_is_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, on: bool
) -> None:
    root, release = _repository(tmp_path)
    switch = f"enabled: {'true' if on else 'false'}\nowner: laugiov\n"
    (root / "policy/data/auto-merge.yaml").write_text(switch)
    out = tmp_path / "gate.json"

    result, asked = _run(monkeypatch, root, out, actor=MERGER, since=release)

    if on:
        assert result.exit_code == 0, result.output
        assert json.loads(out.read_bytes())["approver"] == "laugiov"
        assert asked == []  # the release app is never asked of the team
    else:
        assert result.exit_code == 1, result.output
        assert [f["code"] for f in json.loads(result.output)["findings"]] == ["REL-006"]
        assert not out.exists()


def test_an_auto_merge_switch_out_of_its_shape_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, release = _repository(tmp_path)
    (root / "policy/data/auto-merge.yaml").write_text("enabled: yes please\n")

    result, _ = _run(monkeypatch, root, tmp_path / "gate.json", actor=MERGER, since=release)

    assert result.exit_code == 3, result.output
    assert "auto-merge: must hold enabled and owner, alone" in result.output
