"""The Auto-merge workflow: from the default branch only, one run at a time, on its schedule or
by hand; it acts only on what the default branch's tools judged."""

from pathlib import Path

import yaml

WORKFLOW = Path(__file__).parents[2] / ".github" / "workflows" / "auto-merge.yml"


def _load() -> dict[object, object]:
    document: dict[object, object] = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return document


def test_it_runs_on_its_schedule_or_by_hand_only() -> None:
    triggers = _load()[True]  # YAML reads the key on as true

    assert triggers == {"schedule": [{"cron": "*/10 * * * *"}], "workflow_dispatch": None}


def test_one_run_at_a_time_and_none_cancelled() -> None:
    assert _load()["concurrency"] == {"group": "auto-merge", "cancel-in-progress": False}


def test_its_first_step_stops_a_run_off_the_default_branch() -> None:
    [job] = _load()["jobs"].values()  # type: ignore[attr-defined]
    first = job["steps"][0]

    assert first["name"] == "Run from the default branch only"
    assert first["env"] == {"DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}"}
    assert '[ "$GITHUB_REF" != "refs/heads/$DEFAULT_BRANCH" ]' in first["run"]
    assert "exit 1" in first["run"]


def test_no_step_is_let_fail_or_skipped_but_the_two_that_act() -> None:
    [job] = _load()["jobs"].values()  # type: ignore[attr-defined]
    for step in job["steps"]:
        assert "continue-on-error" not in step, step["name"]
    acting = [step["name"] for step in job["steps"] if "if" in step]

    assert acting == [
        "Take a token of the release app",
        "Mark ready or merge each eligible pull request",
    ]
