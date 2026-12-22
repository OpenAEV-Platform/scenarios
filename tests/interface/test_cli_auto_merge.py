"""The auto-merge-check command: the verdict on a pull request, written outside the checkout,
with the entry checked by validate in a copy of the checkout, which is never written."""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from scenario_tools.interface import auto_merge
from tests.interface.test_cli_validate import _complete_entry, _invoke, _repository

ENTRY = "scenarios/vulnerabilities/easm"
NAMES = ("scenario.yaml", "scenario.json", "README.md", "CHANGELOG.md")
HEAD = "d" * 40


def _github(source: Path) -> type:
    class FakeGitHub:
        def __init__(self, token: str, repository: str) -> None:
            assert (token, repository) == ("a-token", "OpenAEV-Platform/scenarios")

        def pull(self, number: int) -> Any:
            return {
                "number": number,
                "draft": True,
                "user": {"login": "Filigran-Automation"},
                "head": {
                    "sha": HEAD,
                    "ref": "scenario-publish/easm",
                    "repo": {"full_name": "OpenAEV-Platform/scenarios"},
                },
                "labels": [],
                "base": {"ref": "main"},
                "state": "open",
            }

        def comparison(self, branch: str, commit: str) -> Any:
            account = {"login": "Filigran-Automation"}
            verified = {"verification": {"verified": True}}
            return {
                "files": [{"filename": f"{ENTRY}/{name}", "status": "added"} for name in NAMES],
                "commits": [
                    {"sha": commit, "author": account, "committer": account, "commit": verified}
                ],
                "total_commits": 1,
            }

        def reviews_of(self, number: int) -> list[Any]:
            return []

        comments_of = review_comments_of = reviews_of

        def listing(self, path: str, commit: str) -> list[Any]:
            return [{"name": name, "type": "file", "size": 1} for name in NAMES]

        def file_at(self, path: str, commit: str) -> bytes:
            assert commit == HEAD
            return (source / path).read_bytes()

    return FakeGitHub


def _run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    edit: bool = False,
    copy: Any = None,
) -> tuple[Any, Path, Path]:
    source = _repository(tmp_path, "pull")
    entry = _complete_entry(monkeypatch, source, ENTRY)
    if edit:
        (entry / "README.md").write_text("# Not the sheet\n", encoding="utf-8")
    root = _repository(tmp_path, "main")
    (root / "scenarios").mkdir()
    (root / "policy" / "data" / "auto-merge.yaml").write_text("enabled: true\nowner: laugiov\n")
    monkeypatch.setattr(auto_merge, "HttpGitHub", _github(source))
    monkeypatch.setenv("GH_TOKEN", "a-token")
    out = tmp_path / "verdict.json"
    if copy is not None:
        monkeypatch.setattr(shutil, "copytree", copy)
    result = _invoke(
        monkeypatch, "auto-merge-check", "--repo", str(root), "--pr", "7", "--out", str(out)
    )
    return result, out, root


def test_the_verdict_counts_what_validate_finds_on_the_entry(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    result, out, root = _run(monkeypatch, tmp_path)

    assert result.exit_code == 0, result.output
    verdict = json.loads(out.read_text())
    assert verdict["enabled"] is True
    assert verdict["verdict"] == "human"
    assert [r["code"] for r in verdict["reasons"]] == ["AUT-006"]  # the EASM scan is no Nuclei
    assert list((root / "scenarios").iterdir()) == []  # the checkout is never written


def test_a_finding_of_validate_is_a_reason(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    result, out, _ = _run(monkeypatch, tmp_path, edit=True)

    assert result.exit_code == 0, result.output
    reasons = json.loads(out.read_text())["reasons"]
    assert [r["code"] for r in reasons] == ["AUT-006", "AUT-007"]


def test_without_a_token_nothing_is_asked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _repository(tmp_path)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    out = tmp_path / "verdict.json"

    result = _invoke(
        monkeypatch, "auto-merge-check", "--repo", str(root), "--pr", "7", "--out", str(out)
    )

    assert result.exit_code == 3, result.output
    assert "GH_TOKEN is not set" in result.stdout
    assert not out.exists()


def test_the_verdict_is_never_written_in_the_checkout(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = _repository(tmp_path)

    result = _invoke(
        monkeypatch, "auto-merge-check", "--repo", str(root), "--pr", "7", "--out", str(root / "v")
    )

    assert result.exit_code == 2
    assert "--out may not be inside the repository" in result.output


def test_the_switch_of_the_repository_is_off(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.interface.test_cli_validate import REPOSITORY

    assert (
        (REPOSITORY / "policy" / "data" / "auto-merge.yaml")
        .read_text()
        .endswith("enabled: false\nowner: laugiov\n")
    )


def test_a_switch_file_out_of_its_shape_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = _repository(tmp_path)
    (root / "policy" / "data" / "auto-merge.yaml").write_text("enabled: yes please\n")
    monkeypatch.setenv("GH_TOKEN", "a-token")

    result = _invoke(
        monkeypatch,
        "auto-merge-check",
        "--repo",
        str(root),
        "--pr",
        "7",
        "--out",
        str(tmp_path / "v"),
    )

    assert result.exit_code == 3, result.output
    assert "policy data cannot be used: auto-merge: must hold enabled and owner, alone" in (
        result.stdout
    )


def test_a_scenario_that_is_no_json_is_no_nuclei_scan_and_validate_says_why(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = _repository(tmp_path, "pull")
    _complete_entry(monkeypatch, source, ENTRY)
    (source / ENTRY / "scenario.json").write_bytes(b"{not json")
    root = _repository(tmp_path, "main")
    (root / "policy" / "data" / "auto-merge.yaml").write_text("enabled: false\nowner: laugiov\n")
    monkeypatch.setattr(auto_merge, "HttpGitHub", _github(source))
    monkeypatch.setenv("GH_TOKEN", "a-token")
    out = tmp_path / "verdict.json"

    result = _invoke(
        monkeypatch, "auto-merge-check", "--repo", str(root), "--pr", "7", "--out", str(out)
    )

    assert result.exit_code == 0, result.output
    verdict = json.loads(out.read_text())
    assert verdict["enabled"] is False
    assert [r["code"] for r in verdict["reasons"]] == ["AUT-006", "AUT-007"]


def test_a_checkout_that_cannot_be_copied_stops_the_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def refused(*arguments: object, **options: object) -> None:
        raise OSError("no room left")

    result, out, _ = _run(monkeypatch, tmp_path, copy=refused)

    assert result.exit_code == 3, result.output
    assert "cannot copy the checkout: no room left" in result.stdout
    assert not out.exists()
