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
        for name in ("openaev", "injector-nuclei", "injector-nmap")
    }
    assert len(set(tags.values())) == 1, tags


def test_the_gate_job_runs_this_platform_and_no_file_of_the_pull_request() -> None:
    job = WORKFLOW["jobs"]["import-gate"]
    steps = job["steps"]
    checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
    assert [step["with"]["ref"] for step in checkouts] == [
        "${{ github.event.pull_request.base.sha }}"
    ]
    assert job["needs"] == "entries"
    scripts = "\n".join(str(step.get("run", "")) for step in steps)
    assert "--file .github/import-gate/compose.yml" in scripts
    assert "pull/" not in scripts
    assert "secrets." not in str(job)
