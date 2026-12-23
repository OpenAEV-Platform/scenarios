"""The ``approvals`` command: who approved the last change of every entry, for ``build``, and
the new versions a release would hold back for want of a valid approval."""

import os
from pathlib import Path

import click

from scenario_tools.adapters.data_files import write_output
from scenario_tools.adapters.git import first_commit, head_commit, last_commit
from scenario_tools.adapters.github_api import HttpGitHub
from scenario_tools.adapters.jsonschema_validator import JsonSchemaValidator
from scenario_tools.adapters.repository import RepositoryEntries
from scenario_tools.application.collect_approvals import collect_approvals
from scenario_tools.domain.release.auto_merge import MERGER, merged_by
from scenario_tools.domain.release.manifest import (
    REPOSITORY,
    approvals_document,
    approvals_from_document,
    new_entries,
    unapproved_new_findings,
)
from scenario_tools.domain.release.pull_requests import CODE_OWNERS
from scenario_tools.domain.shared.canonical import jcs
from scenario_tools.domain.shared.finding import Report
from scenario_tools.interface.auto_merge import auto_merge_switch
from scenario_tools.interface.base import (
    _emit,
    _inside,
    _output,
    _previous,
    _refuse_uncommitted,
    main,
)
from scenario_tools.ports.errors import EnvironmentProblemError, UnsafeInputError


def _versions(source: RepositoryEntries) -> dict[str, tuple[str, str]]:
    """The external ID and the version each entry of ``source`` declares; an entry whose own
    are unreadable has none, and is new to every release: never left out as released."""
    found = {}
    for entry in source.places():
        try:
            document = source.read_yaml(f"{entry}/scenario.yaml")
        except (UnsafeInputError, EnvironmentProblemError):
            document = None
        declared = document if isinstance(document, dict) else {}
        found[entry] = (str(declared.get("external_id", "")), str(declared.get("version", "")))
    return found


@main.command(name="approvals")
@click.option("--repo", "repo", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--out", required=True, type=click.Path(path_type=Path, dir_okay=False))
@click.option(
    "--pending",
    help="The last manifest of the channel to release, or none before its first release: list "
    "the new versions without a valid approval, which a release blocks (REL-004).",
)
@click.pass_context
def approvals_command(ctx: click.Context, repo: Path, out: Path, pending: str | None) -> None:
    """Write to --out, a new file outside the repository, who approved the last change of every
    entry of the checkout at --repo, as build reads it: the pull request merged into the
    default branch as the last commit that changed the entry, and the code owners who approved
    what it merged without committing to it, asked of GitHub with the token in GITHUB_TOKEN; and
    the entry's origin, whether the author of the pull request merged as its first commit is a
    member of the organisation. The organisation and its code owners' team are asked with the
    token in MEMBERS_TOKEN, which reads their private members. With --pending, the channel's
    last manifest, or none before its first release, each entry whose version it does not hold
    and that no code owner approved is listed: a release does not publish it. While
    policy/data/auto-merge.yaml turns auto-merge on, a pull request of the agent that no code
    owner approved and the release app merged is approved automatically."""
    root = Path(os.path.realpath(repo))
    out = _output(out, root, directory=False)
    earlier = None if pending in (None, "none") else Path(pending)
    if earlier is not None and _inside(earlier, root):
        raise click.UsageError("--pending may not be inside the repository")

    def produce() -> Report:
        source = RepositoryEntries(root, strict=True)
        released = None
        if pending is not None:  # the versions are read in the checkout: its commit's only
            _refuse_uncommitted(root, release=True)
        if earlier is not None:
            try:
                schema = JsonSchemaValidator(source.directory("schemas"))
            except (OSError, ValueError, UnsafeInputError) as error:
                raise EnvironmentProblemError(f"schemas cannot be used: {error}") from error
            released = _previous(earlier, schema)  # checked before GitHub is asked
        token = os.environ.get("GITHUB_TOKEN", "")
        if not token:
            raise EnvironmentProblemError("GITHUB_TOKEN is not set: GitHub cannot be asked")
        members_token = os.environ.get("MEMBERS_TOKEN", "")
        if not members_token:
            raise EnvironmentProblemError(
                "MEMBERS_TOKEN is not set: the organisation's members cannot be asked, and an "
                "origin is never guessed"
            )
        running = os.environ.get("GITHUB_REPOSITORY") or REPOSITORY
        if running != REPOSITORY:  # a release names this repository: never another's history
            raise EnvironmentProblemError(
                f"the release is of {REPOSITORY}, not of {running}: approvals are read there only"
            )
        switch = auto_merge_switch(root)
        github = HttpGitHub(token, REPOSITORY)
        organisation = HttpGitHub(members_token, REPOSITORY)
        organisation.check_team(CODE_OWNERS)
        commit = head_commit(root)
        found = collect_approvals(
            source.places(),
            commit=commit,
            repository=REPOSITORY,
            last_commit=lambda entry: last_commit(root, entry, at=commit),
            first_commit=lambda entry: first_commit(root, entry, at=commit),
            pulls_of=github.pulls_of,
            reviews_of=github.reviews_of,
            is_member=organisation.is_member,
            commits_of=github.commits_of,
            is_code_owner=lambda login: organisation.is_in_team(CODE_OWNERS, login),
            auto_merged=(
                (lambda number: merged_by(github.pull(number)) == MERGER)
                if switch.enabled
                else None
            ),
        )
        document = approvals_document(found)
        try:
            approvals_from_document(document)  # what build reads, or nothing
        except ValueError as error:
            raise EnvironmentProblemError(str(error)) from error
        write_output(out, jcs(document), create=True)
        if pending is None:
            return Report("approvals")
        new = new_entries(_versions(source), released)
        return Report("approvals", unapproved_new_findings(new, found.entries))

    _emit(ctx, "approvals", produce, root)
