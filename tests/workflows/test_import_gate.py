"""The import gate's platform: each image pinned by its digest, nothing of the runner shared with
it, and only the platform reachable, from the runner alone."""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[2]
COMPOSE = ROOT / ".github" / "import-gate" / "compose.yml"
DOCUMENT: dict[str, Any] = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
SERVICES: dict[str, dict[str, Any]] = DOCUMENT["services"]
WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "pr-entries.yml").read_text())
_PINNED = re.compile(r"[a-z0-9./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}")


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_each_image_is_pinned_by_its_digest(name: str) -> None:
    """A tag can be moved to other content; a digest names the content itself."""
    assert _PINNED.fullmatch(SERVICES[name]["image"]), name


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_no_service_is_given_more_than_it_needs(name: str) -> None:
    service = SERVICES[name]
    assert not {"privileged", "cap_add", "devices", "pid", "network_mode", "build"} & set(service)
    for volume in service.get("volumes", []):  # a named volume at most, never the runner's files
        assert not str(volume).startswith(("/", ".", "~", "$")), volume


def test_only_the_platform_is_published_and_on_the_loopback_address_only() -> None:
    published = {name: service["ports"] for name, service in SERVICES.items() if "ports" in service}
    assert published == {"openaev": ["127.0.0.1:8080:8080"]}


def test_the_platform_and_the_injectors_are_one_release() -> None:
    tags = {
        name: SERVICES[name]["image"].split("@")[0].split(":")[1]
        for name in SERVICES
        if name == "openaev" or name.startswith("injector-")
    }
    assert len(set(tags.values())) == 1, tags


def test_the_gate_runs_in_the_required_job_on_this_platform_and_no_file_of_the_pull_request() -> (
    None
):
    """The gate is part of "Pull request entries", the check main requires: an import that fails
    fails it, and no other job, which main would not require, can hold the gate."""
    assert list(WORKFLOW["jobs"]) == ["entries"]
    job = WORKFLOW["jobs"]["entries"]
    assert job["name"] == "Pull request entries"
    names = [step.get("name", "") for step in job["steps"]]
    gate = job["steps"][names.index("See whether there is anything to import") :]
    assert not [step for step in gate if "uses" in step]  # no checkout, no artifact
    scripts = "\n".join(str(step.get("run", "")) for step in gate)
    assert "--file .github/import-gate/compose.yml" in scripts
    assert "pull/" not in scripts
    assert "secrets." not in str(job)
    assert "artifact" not in str(job)  # the archives stay on the runner that built them


def test_the_job_draws_an_id_for_each_injector_and_waits_for_it_to_register() -> None:
    """An injector the job starts without its ID never registers, and one the job does not wait
    for may register after the import, which then leaves its injects out."""
    steps = WORKFLOW["jobs"]["entries"]["steps"]
    runs = {step.get("name"): str(step.get("run", "")) for step in steps}
    start, wait = runs["Start a clean platform"], runs["Wait for the injectors to register"]
    injectors = {
        name: service for name, service in SERVICES.items() if name.startswith("injector-")
    }
    assert injectors
    for name, service in injectors.items():
        variable = re.fullmatch(
            r"INJECTOR_ID=\$\{(\w+)\}",
            next(env for env in service["environment"] if env.startswith("INJECTOR_ID=")),
        )
        assert variable, name
        assert f'echo "{variable[1]}=' in start, name
        assert "openaev_" + name.removeprefix("injector-").replace("-", "_") in wait, name


def test_the_gate_tells_the_import_its_platform_has_no_licence() -> None:
    """The gate platform has no Enterprise licence, and the check no secret to give it one: a
    workflow, which it would refuse, is reported, never sent (OAV-005)."""
    job = WORKFLOW["jobs"]["entries"]
    [step] = [s for s in job["steps"] if s.get("name") == "Import each archive"]
    assert "scenario-tools openaev import --without-licence" in step["run"]
