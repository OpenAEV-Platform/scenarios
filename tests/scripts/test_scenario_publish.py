"""The scenario-publish script neutralises the lab targets before intake, and takes the staging
files of the pull request as data only.

The lab exercises a real, reachable host; the published entry must ship an example one, as the
catalogue policy (POL-003 / POL-010) requires. These tests cover the sanitisation and the reading
of the staging files; the rest of the script talks to GitHub and runs in the workflow.
"""

import importlib.util
import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_ROOT = Path(__file__).parents[2]
_SCRIPT = _ROOT / "scripts" / "scenario_publish.py"


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("scenario_publish", _SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


publish = _module()
_ALLOWED = publish._allowed_targets(_ROOT)


def _scenario(uri: str, sender: str) -> dict[str, Any]:
    return {
        "scenario_information": {"scenario_mail_from": sender},
        "scenario_injects": [{"inject_content": {"uri": uri}}],
    }


def _scanner(targets: str, selector: str = "manual") -> dict[str, Any]:
    return {
        "scenario_information": {"scenario_description": "Scan honey.scanme.sh for the CVE."},
        "scenario_injects": [
            {
                "inject_title": "Scan honey.scanme.sh",
                "inject_content": {"target_selector": selector, "targets": targets},
            }
        ],
    }


def test_a_real_host_and_sender_are_neutralised() -> None:
    scenario = _scenario("https://honey.scanme.sh/path?q=1", "demo@filigran.cloud")

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is True
    assert (
        scenario["scenario_injects"][0]["inject_content"]["uri"]
        == "https://host.example.com/path?q=1"
    )
    assert scenario["scenario_information"]["scenario_mail_from"] == "user@example.com"


def test_the_description_loses_the_neutralised_host() -> None:
    scenario = _scenario("https://honey.scanme.sh/", "x@example.com")
    scenario["scenario_information"]["scenario_description"] = (
        "Two probes against honey.scanme.sh to validate detection."
    )

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is True
    assert scenario["scenario_information"]["scenario_description"] == (
        "Two probes against host.example.com to validate detection."
    )


def test_a_private_address_becomes_a_documentation_address() -> None:
    scenario = _scenario("http://10.0.0.5:8443/x", "a@b.test")

    publish._sanitise_scenario(scenario, _ALLOWED)

    assert scenario["scenario_injects"][0]["inject_content"]["uri"] == "http://192.0.2.10:8443/x"


def test_an_example_host_and_sender_are_left_untouched() -> None:
    scenario = _scenario("https://host.example.com/probe", "user@example.com")

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is False
    assert (
        scenario["scenario_injects"][0]["inject_content"]["uri"] == "https://host.example.com/probe"
    )


def test_a_non_default_port_survives_the_rewrite() -> None:
    scenario = _scenario("https://honey.scanme.sh:9000/", "x@example.com")

    publish._sanitise_scenario(scenario, _ALLOWED)

    assert (
        scenario["scenario_injects"][0]["inject_content"]["uri"] == "https://host.example.com:9000/"
    )


def test_a_scanner_target_typed_by_hand_is_neutralised_with_its_texts() -> None:
    scenario = _scanner("honey.scanme.sh")

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    inject = scenario["scenario_injects"][0]
    assert changed is True
    assert inject["inject_content"]["targets"] == "host.example.com"
    assert inject["inject_title"] == "Scan host.example.com"
    assert scenario["scenario_information"]["scenario_description"] == (
        "Scan host.example.com for the CVE."
    )


def test_every_target_of_a_list_is_neutralised_and_its_separators_kept() -> None:
    scenario = _scanner(
        "a.real.com, 10.1.2.3\nhttps://b.real.org:8443/x;host.example.com "
        "2001:4860::8888 [fd00::1]:22"
    )

    publish._sanitise_scenario(scenario, _ALLOWED)

    assert scenario["scenario_injects"][0]["inject_content"]["targets"] == (
        "host.example.com, 192.0.2.10\nhttps://host.example.com:8443/x;host.example.com "
        "2001:db8::10 [2001:db8::10]:22"
    )


def test_a_target_with_a_port_or_a_variable() -> None:
    scenario = _scanner("honey.scanme.sh:8080,#{target},127.0.0.1")

    publish._sanitise_scenario(scenario, _ALLOWED)

    assert scenario["scenario_injects"][0]["inject_content"]["targets"] == (
        "host.example.com:8080,#{target},127.0.0.1"
    )


def test_chosen_assets_are_not_read_as_hosts() -> None:
    scenario = _scanner("honey.scanme.sh", selector="assets")

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is False


def test_a_json_export_is_sanitised_in_place(tmp_path: Path) -> None:
    export = tmp_path / "export.json"
    export.write_text(json.dumps(_scenario("https://honey.scanme.sh/", "demo@filigran.cloud")))

    publish._sanitise_export(export, _ALLOWED)

    written = json.loads(export.read_text(encoding="utf-8"))
    assert written["scenario_injects"][0]["inject_content"]["uri"] == "https://host.example.com/"
    assert written["scenario_information"]["scenario_mail_from"] == "user@example.com"


def test_a_zip_export_is_rewritten_and_keeps_its_other_members(tmp_path: Path) -> None:
    export = tmp_path / "export.zip"
    scenario = json.dumps(_scanner("honey.scanme.sh"))
    entry = zipfile.ZipInfo("the scenario.json")
    entry.comment = b"Scenario"  # the platform marks the scenario entry with this comment
    with zipfile.ZipFile(export, "w") as archive:
        archive.writestr(entry, scenario)
        archive.writestr("note.txt", b"keep me")

    publish._sanitise_export(export, _ALLOWED)

    with zipfile.ZipFile(export) as archive:
        [entry_info] = [info for info in archive.infolist() if info.comment == b"Scenario"]
        written = json.loads(archive.read("the scenario.json").decode("utf-8"))
        assert archive.read("note.txt") == b"keep me"  # other members survive
    assert entry_info.comment == b"Scenario"  # the entry comment the platform set is preserved
    assert written["scenario_injects"][0]["inject_content"]["targets"] == "host.example.com"


def _labelled() -> dict[str, Any]:
    return {
        "scenario_information": {
            "scenario_name": "[AI-generated] CVE-2026-0001 - Example",
            "scenario_description": (
                "\N{ROBOT FACE} [AI-generated] Detects the flaw.\n\nMethod: one scan."
            ),
        },
        "scenario_injects": [
            {
                "inject_title": "Scan the target",
                "inject_description": "\N{ROBOT FACE} [AI-generated]\nSends one request.",
                "inject_content": {"body": "  \N{ROBOT FACE}[AI-generated] Hello"},
            }
        ],
    }


def test_the_ai_label_at_the_head_of_every_text_is_removed() -> None:
    scenario = _labelled()

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is True
    information = scenario["scenario_information"]
    assert information["scenario_name"] == "CVE-2026-0001 - Example"
    assert information["scenario_description"] == "Detects the flaw.\n\nMethod: one scan."
    inject = scenario["scenario_injects"][0]
    assert inject["inject_description"] == "Sends one request."
    assert inject["inject_content"]["body"] == "Hello"
    assert inject["inject_title"] == "Scan the target"  # a text without the label is untouched


def test_the_ai_label_inside_a_sentence_is_kept() -> None:
    text = "The vendor tagged the advisory [AI-generated] by mistake."
    scenario = {"scenario_information": {"scenario_description": text}}

    changed = publish._sanitise_scenario(scenario, _ALLOWED)

    assert changed is False
    assert scenario["scenario_information"]["scenario_description"] == text


def test_a_zip_export_loses_the_ai_label(tmp_path: Path) -> None:
    export = tmp_path / "export.zip"
    entry = zipfile.ZipInfo("the scenario.json")
    entry.comment = b"Scenario"
    with zipfile.ZipFile(export, "w") as archive:
        archive.writestr(entry, json.dumps(_labelled(), ensure_ascii=False))

    publish._sanitise_export(export, _ALLOWED)

    with zipfile.ZipFile(export) as archive:
        written = archive.read("the scenario.json").decode("utf-8")
    assert "AI-generated" not in written
    assert "\N{ROBOT FACE}" not in written


def _stage(root: Path, files: dict[str, str]) -> None:
    staging = root / "pull" / ".scenario-publish"
    staging.mkdir(parents=True)
    for name, text in files.items():
        (staging / name).write_text(text, encoding="utf-8")
    (root / "schemas").mkdir()
    schema = (_ROOT / "schemas" / "intake-request.schema.json").read_text(encoding="utf-8")
    (root / "schemas" / "intake-request.schema.json").write_text(schema, encoding="utf-8")


_REQUEST = """mode: {mode}
external_id: "f0e1d2c3-b4a5-4968-8778-695041320000"
domain: vulnerabilities
slug: cve-2024-3400-exploitation-attempt
issue: 337
generated_by: scenario-publish pipeline
threat: {{cves: [CVE-2024-3400]}}
sources: [{{url: "https://nvd.nist.gov/vuln/detail/CVE-2024-3400", tlp: "TLP:CLEAR"}}]
"""


def test_the_staging_files_are_copied_out_of_the_pull_request(tmp_path: Path) -> None:
    root, work = tmp_path / "repo", tmp_path / "work"
    work.mkdir()
    _stage(root, {"request.yaml": _REQUEST.format(mode="new"), "export.json": "{}"})

    request, export, request_path, staged = publish._staging(root, work)

    assert request["slug"] == "cve-2024-3400-exploitation-attempt"
    assert export == work / "export.json"
    assert request_path == work / "request.yaml"
    assert staged == [".scenario-publish/export.json", ".scenario-publish/request.yaml"]


def test_a_link_among_the_staging_files_is_refused(tmp_path: Path) -> None:
    root, work = tmp_path / "repo", tmp_path / "work"
    work.mkdir()
    _stage(root, {"request.yaml": _REQUEST.format(mode="new")})
    (root / "pull" / ".scenario-publish" / "export.json").symlink_to("/etc/hostname")

    with pytest.raises(SystemExit) as raised:
        publish._staging(root, work)

    assert raised.value.code == 1


def test_an_update_is_refused_in_v1(tmp_path: Path) -> None:
    root, work = tmp_path / "repo", tmp_path / "work"
    work.mkdir()
    _stage(root, {"request.yaml": _REQUEST.format(mode="update"), "export.json": "{}"})

    with pytest.raises(SystemExit) as raised:
        publish._staging(root, work)

    assert raised.value.code == 1


def test_no_staging_files_is_nothing_to_do(tmp_path: Path) -> None:
    root, work = tmp_path / "repo", tmp_path / "work"
    (root / "pull").mkdir(parents=True)
    work.mkdir()

    with pytest.raises(SystemExit) as raised:
        publish._staging(root, work)

    assert raised.value.code == 0


def test_the_preflight_runs_the_publish_checks_and_commits_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    _stage(root, {"request.yaml": _REQUEST.format(mode="new"), "export.json": "{}"})
    (root / "policy" / "data").mkdir(parents=True)
    allowed = (_ROOT / "policy" / "data" / "allowed-targets.yaml").read_text(encoding="utf-8")
    (root / "policy" / "data" / "allowed-targets.yaml").write_text(allowed, encoding="utf-8")
    checked: list[str] = []

    def materialise(
        at: Path, request: dict[str, Any], export: Path, request_path: Path, work: Path
    ) -> str:
        checked.append(request["slug"])
        assert export.is_file()
        assert not (at / "pull").exists()  # copied out first: the checkout intake reads is clean
        return f"scenarios/{request['domain']}/{request['slug']}"

    def commit(*_: object) -> str:
        raise AssertionError("the preflight never commits")

    guarded: list[str] = []
    monkeypatch.setattr(publish, "_materialise", materialise)
    monkeypatch.setattr(publish, "_commit", commit)
    monkeypatch.setattr(
        publish,
        "_refuse_a_duplicate",
        lambda _export, _repo, branch, _token: guarded.append(branch),
    )
    monkeypatch.chdir(root)
    for name in ("PUBLISH_TOKEN", "HEAD_REF", "HEAD_SHA"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GITHUB_REPOSITORY", "OpenAEV-Platform/scenarios")
    monkeypatch.setenv("GITHUB_REF_NAME", "scenario-publish/cve-2024-3400-exploitation-attempt")
    monkeypatch.setenv("GITHUB_TOKEN", "read-only")
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))

    publish.main(["--check"])

    assert checked == ["cve-2024-3400-exploitation-attempt"]
    assert guarded == ["scenario-publish/cve-2024-3400-exploitation-attempt"]
    assert "scenarios/vulnerabilities/cve-2024-3400-exploitation-attempt" in summary.read_text(
        encoding="utf-8"
    )


def test_the_preflight_fails_on_what_the_publish_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    _stage(root, {"request.yaml": _REQUEST.format(mode="update"), "export.json": "{}"})
    monkeypatch.chdir(root)

    with pytest.raises(SystemExit) as raised:
        publish.main(["--check"])

    assert raised.value.code == 1


def test_an_unknown_argument_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as raised:
        publish.main(["--dry-run"])

    assert raised.value.code == 1


# One scenario of the platform, one pull request: the Publisher once staged the same Silver Fox
# scenario on two branches 48 seconds apart, and both preflights passed.

_SOURCE = "0d39a872-c6ce-41d7-929c-33a26fcf0d68"
_NOW = datetime(2026, 12, 17, 9, 0, tzinfo=UTC)


def _export_json(source: str | None = _SOURCE) -> bytes:
    information = {"scenario_name": "Silver Fox"} | ({"scenario_id": source} if source else {})
    return json.dumps({"scenario_information": information}).encode()


def _export_zip(comment: bytes = b"Scenario") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("document.pdf", b"%PDF")
        info = zipfile.ZipInfo("Silver Fox.json")
        info.comment = comment
        archive.writestr(info, _export_json())
    return buffer.getvalue()


def _claim(branch: str, minutes_ago: float, pull: str = "none", source: str = _SOURCE) -> Any:
    return publish._Claim(branch, source, _NOW - timedelta(minutes=minutes_ago), pull)


def test_the_source_scenario_is_read_from_a_json_or_a_zip_export() -> None:
    assert publish._source_of("export.json", _export_json()) == _SOURCE
    assert publish._source_of("export.zip", _export_zip()) == _SOURCE


def test_an_export_that_does_not_name_its_scenario_has_no_source() -> None:
    assert publish._source_of("export.json", _export_json(source=None)) is None
    assert publish._source_of("export.json", b"not json") is None
    assert publish._source_of("export.zip", _export_zip(comment=b"")) is None
    assert publish._source_of("export.zip", b"not a zip") is None


def test_the_branch_staged_second_on_the_same_scenario_is_refused() -> None:
    first = _claim("scenario-publish/silver-fox-valleyrat-winos", 80.8)
    second = _claim("scenario-publish/silver-fox-valleyrat-messenger-phishing-loader-chain", 80)

    assert publish._earlier_claim(second, [first], _NOW) == first
    assert publish._earlier_claim(first, [second], _NOW) is None


def test_two_branches_staged_at_the_same_second_are_ordered_by_name() -> None:
    a, b = _claim("scenario-publish/a", 5), _claim("scenario-publish/b", 5)

    assert publish._earlier_claim(b, [a], _NOW) == a
    assert publish._earlier_claim(a, [b], _NOW) is None


def test_an_open_pull_request_holds_its_scenario_however_old() -> None:
    mine = _claim("scenario-publish/mine", 1)

    assert publish._earlier_claim(mine, [_claim("scenario-publish/old", 9000, "open")], _NOW)


def test_a_closed_pull_request_or_an_abandoned_branch_holds_nothing() -> None:
    mine = _claim("scenario-publish/mine", 1)
    others = [_claim("scenario-publish/closed", 30, "closed"), _claim("scenario-publish/left", 121)]

    assert publish._earlier_claim(mine, others, _NOW) is None


def test_another_scenario_is_no_duplicate() -> None:
    mine = _claim("scenario-publish/mine", 1)
    other = _claim("scenario-publish/other", 30, "open", source="another-scenario")

    assert publish._earlier_claim(mine, [other], _NOW) is None


def _github(
    monkeypatch: pytest.MonkeyPatch,
    branches: dict[str, tuple[str, str | None]],
    open_pulls: set[str],
    pulls: dict[str, list[str]] | None = None,
) -> None:
    """A fake GitHub: each branch with its first staging time and the export it staged, the
    branches with an open pull request, and the states of the pull requests of each branch."""

    def api(_token: str, method: str, path: str, body: object = None) -> Any:
        assert method == "GET"
        if path.startswith("/repos/o/r/pulls?state=open"):
            listed = [{"head": {"ref": b, "repo": {"full_name": "o/r"}}} for b in open_pulls]
            return [*listed, {"head": {"ref": "fork-deleted", "repo": None}}]
        if path.startswith("/repos/o/r/git/matching-refs/"):
            return [{"ref": f"refs/heads/{branch}"} for branch in branches]
        if path.startswith("/repos/o/r/pulls?state=all"):
            branch = path.split("%3A" if "%3A" in path else ":")[-1].replace("%2F", "/")
            return [{"state": state} for state in (pulls or {}).get(branch, [])]
        if path.startswith("/repos/o/r/commits?sha="):
            branch = path.removeprefix("/repos/o/r/commits?sha=").split("&")[0].replace("%2F", "/")
            staged_at, _ = branches[branch]
            return [{"sha": branch, "commit": {"committer": {"date": staged_at}}}]
        raise AssertionError(path)

    def raw(_token: str, path: str) -> bytes | None:
        branch = path.split("?ref=")[1]
        _, source = branches[branch]
        return _export_json(source) if path.endswith(f"export.json?ref={branch}") else None

    monkeypatch.setattr(publish, "_api", api)
    monkeypatch.setattr(publish, "_raw", raw)
    monkeypatch.setattr(publish, "datetime", _FixedClock)


class _FixedClock(datetime):
    @classmethod
    def now(cls, tz: Any = None) -> "_FixedClock":
        return cls.fromtimestamp(_NOW.timestamp(), tz)


def test_the_silver_fox_duplicate_is_refused_at_its_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    winos = "scenario-publish/silver-fox-valleyrat-winos"
    chain = "scenario-publish/silver-fox-valleyrat-messenger-phishing-loader-chain"
    _github(
        monkeypatch,
        {winos: ("2026-12-17T07:38:39Z", _SOURCE), chain: ("2026-12-17T07:39:27Z", _SOURCE)},
        open_pulls=set(),
    )
    export = tmp_path / "export.json"
    export.write_bytes(_export_json())

    publish._refuse_a_duplicate(export, "o/r", winos, "t")
    with pytest.raises(SystemExit) as raised:
        publish._refuse_a_duplicate(export, "o/r", chain, "t")

    assert raised.value.code == 1
    assert winos in capsys.readouterr().err


def test_a_scenario_no_other_branch_publishes_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mine, other = "scenario-publish/mine", "scenario-publish/other"
    _github(
        monkeypatch,
        {mine: ("2026-12-17T08:59:00Z", _SOURCE), other: ("2026-12-17T08:00:00Z", "another")},
        open_pulls={other},
    )
    export = tmp_path / "export.json"
    export.write_bytes(_export_json())

    publish._refuse_a_duplicate(export, "o/r", mine, "t")


def test_a_pull_request_opened_after_the_open_list_was_read_still_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = "scenario-publish/first", "scenario-publish/second"
    _github(
        monkeypatch,
        {first: ("2026-12-17T08:50:00Z", _SOURCE), second: ("2026-12-17T08:55:00Z", _SOURCE)},
        open_pulls=set(),
        pulls={first: ["open"]},
    )
    export = tmp_path / "export.json"
    export.write_bytes(_export_json())

    with pytest.raises(SystemExit):
        publish._refuse_a_duplicate(export, "o/r", second, "t")


def test_a_branch_that_lost_its_claim_queues_behind_the_live_holder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    left, live = "scenario-publish/left", "scenario-publish/live"
    _github(
        monkeypatch,
        {left: ("2026-12-17T05:00:00Z", _SOURCE), live: ("2026-12-17T08:00:00Z", _SOURCE)},
        open_pulls={live},
    )
    export = tmp_path / "export.json"
    export.write_bytes(_export_json())

    # Rerun after more than two hours without a pull request: its old staging time no longer counts.
    with pytest.raises(SystemExit):
        publish._refuse_a_duplicate(export, "o/r", left, "t")
    assert live in capsys.readouterr().err


def test_the_first_staging_commit_is_read_past_the_first_page(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pages = {
        1: [
            {"sha": f"c{i}", "commit": {"committer": {"date": "2026-12-17T08:30:00Z"}}}
            for i in range(100)
        ],
        2: [{"sha": "c100", "commit": {"committer": {"date": "2026-12-17T07:00:00Z"}}}],
    }

    def api(_token: str, method: str, path: str, body: object = None) -> Any:
        assert path.startswith("/repos/o/r/commits?sha=")
        return pages.get(int(path.rsplit("page=", 1)[1]), [])

    monkeypatch.setattr(publish, "_api", api)
    monkeypatch.setattr(
        publish, "_raw", lambda _token, path: _export_json() if "export.json" in path else None
    )

    claim = publish._claim_of("o/r", "t", "scenario-publish/b", {"scenario-publish/b"}, _NOW)

    assert claim is not None
    assert claim.staged_at == datetime(2026, 12, 17, 7, 0, tzinfo=UTC)
