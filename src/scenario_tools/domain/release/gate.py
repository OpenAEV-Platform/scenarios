"""Whether a run of the Release workflow publishes, and how.

A run started by hand publishes, approved by the one who started it. A run on a push to the
default branch publishes only when the switch file turns automatic releases on, the commit is
still the head of the default branch, the catalogue changed since the channel's release, and the
one who merged is a code owner, who then approves the release; or the release app, when
auto-merge is on, whose owner then approves it.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from scenario_tools.domain.release.auto_merge import MERGER
from scenario_tools.domain.release.manifest import is_github_login
from scenario_tools.domain.shared.finding import Finding, Severity

EVENTS = ("push", "workflow_dispatch")
SWITCH = "policy/data/release-automation.yaml"


@dataclass(frozen=True)
class Gate:
    """What a run does: ``go``, or the ``reason`` it publishes nothing; the release's ``mode``
    and its ``approver``."""

    go: bool
    reason: str
    mode: str
    approver: str

    def document(self) -> dict[str, Any]:
        return {"go": self.go, "reason": self.reason, "mode": self.mode, "approver": self.approver}


def switch_from_document(document: object) -> bool:
    """Whether the switch file turns automatic releases on: ``enabled``, true or false, alone."""
    if not isinstance(document, dict) or set(document) != {"enabled"}:
        raise ValueError("release-automation: must hold enabled, true or false, alone")
    enabled = document["enabled"]
    if not isinstance(enabled, bool):
        raise ValueError("release-automation: enabled must be true or false")
    return enabled


def release_gate(
    *,
    event: str,
    actor: str,
    enabled: bool,
    is_head: bool,
    changed: Callable[[], bool],
    is_code_owner: Callable[[str], bool],
    auto_merge_owner: str | None = None,
) -> Gate | Finding:
    """What the run for ``event``, started by ``actor`` (who merged, on a push), does; a
    blocking ``REL-006`` when a push should publish but ``actor`` is no code owner, nor the
    release app while auto-merge is on, with ``auto_merge_owner`` as its owner. ``changed``
    and ``is_code_owner`` are asked only when the answer counts, and so is whether ``actor`` is
    a login: a push a bot made ends quiet while the switch is off."""
    if event not in EVENTS:
        raise ValueError(f"the event is {' or '.join(EVENTS)}, not {event!r}")
    if event == "workflow_dispatch":
        if not is_github_login(actor):
            raise ValueError(f"{actor!r} is not a GitHub login in lower case")
        return Gate(go=True, reason="go", mode="manual", approver=actor)
    reason = (
        "switched-off" if not enabled else "superseded" if not is_head else
        "no-change" if not changed() else ""
    )  # fmt: skip
    if reason:
        return Gate(go=False, reason=reason, mode="automatic", approver=actor)
    if actor == MERGER and auto_merge_owner is not None:
        return Gate(go=True, reason="go", mode="automatic", approver=auto_merge_owner)
    if not is_github_login(actor) or not is_code_owner(actor):  # a bot is never a code owner
        message = (
            f"{actor} merged into the default branch but is not a code owner, and approves no "
            "release: a code owner starts it by hand, or merges next"
        )
        return Finding("REL-006", Severity.BLOCKING, SWITCH, "", message)
    return Gate(go=True, reason="go", mode="automatic", approver=actor)
