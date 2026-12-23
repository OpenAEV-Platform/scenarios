"""The command that says whether a run of the Release workflow publishes, and how."""

import os
from pathlib import Path

import click

from scenario_tools.adapters.data_files import YamlDataLoader, write_output
from scenario_tools.adapters.git import changed_since, head_commit
from scenario_tools.adapters.github_api import HttpGitHub
from scenario_tools.adapters.repository import RepositoryEntries
from scenario_tools.domain.release.gate import EVENTS, Gate, release_gate, switch_from_document
from scenario_tools.domain.release.manifest import REPOSITORY, is_github_login
from scenario_tools.domain.release.pull_requests import CODE_OWNERS
from scenario_tools.domain.shared.canonical import jcs
from scenario_tools.domain.shared.commits import is_commit_id
from scenario_tools.domain.shared.finding import Report
from scenario_tools.interface.auto_merge import auto_merge_switch
from scenario_tools.interface.base import _emit, _output, main
from scenario_tools.ports.errors import EnvironmentProblemError, UnsafeInputError


def _code_owner(login: str) -> bool:
    """Whether ``login`` is in the code owners' team, asked with the token in MEMBERS_TOKEN,
    which reads private members."""
    token = os.environ.get("MEMBERS_TOKEN", "")
    if not token:
        raise EnvironmentProblemError(
            "MEMBERS_TOKEN is not set: whether the one who merged is a code owner is never guessed"
        )
    organisation = HttpGitHub(token, REPOSITORY)
    organisation.check_team(CODE_OWNERS)
    return organisation.is_in_team(CODE_OWNERS, login)


@main.command(name="release-gate")
@click.option("--repo", "repo", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--event", required=True, type=click.Choice(EVENTS))
@click.option("--actor", required=True)
@click.option("--head", required=True, help="The head of the default branch, as GitHub gives it.")
@click.option("--since", required=True, help="The commit of the channel's release, or none.")
@click.option("--out", required=True, type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def release_gate_command(
    ctx: click.Context, repo: Path, event: str, actor: str, head: str, since: str, out: Path
) -> None:
    """Write to --out, a new file outside the repository, whether the run for --event, started
    by --actor, publishes: go, or why not (switched-off, superseded, no-change); the release's
    mode and approver. On a push, it publishes when policy/data/release-automation.yaml turns
    it on, the checkout is --head, scenarios or payloads changed since --since, and --actor, who
    merged, is a code owner, or the release app while policy/data/auto-merge.yaml turns
    auto-merge on, its owner then the approver; one who is neither fails the run (REL-006)."""
    root = Path(os.path.realpath(repo))
    out = _output(out, root, directory=False)
    if not is_commit_id(head) or not (since == "none" or is_commit_id(since)):
        raise click.UsageError("--head is a full commit ID, and --since one or none")
    actor = actor.lower()
    if event == "workflow_dispatch" and not is_github_login(actor):
        raise click.UsageError("--actor is a GitHub login")

    def produce() -> Report:
        try:
            loader = YamlDataLoader(RepositoryEntries(root, strict=True).directory("policy/data"))
            enabled = switch_from_document(loader.load("release-automation"))
        except (ValueError, UnsafeInputError) as error:
            raise EnvironmentProblemError(f"policy data cannot be used: {error}") from error
        auto_merge = auto_merge_switch(root)
        decided = release_gate(
            event=event,
            actor=actor,
            enabled=enabled,
            is_head=head_commit(root) == head,
            changed=lambda: since == "none" or changed_since(root, since),
            is_code_owner=_code_owner,
            auto_merge_owner=auto_merge.owner if auto_merge.enabled else None,
        )
        if not isinstance(decided, Gate):
            return Report("release-gate", (decided,))
        write_output(out, jcs(decided.document()), create=True)
        return Report("release-gate")

    _emit(ctx, "release-gate", produce, root)
