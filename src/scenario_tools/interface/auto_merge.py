"""The command that says whether a pull request is merged without a person."""

import os
import shutil
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

import click

from scenario_tools.adapters.data_files import YamlDataLoader, write_output
from scenario_tools.adapters.github_api import HttpGitHub
from scenario_tools.adapters.repository import RepositoryEntries
from scenario_tools.adapters.safe_readers import parse_json
from scenario_tools.application.check_auto_merge import check_pull_request
from scenario_tools.domain.release.auto_merge import (
    FILE_LIMIT,
    SWITCH,
    Switch,
    switch_from_document,
)
from scenario_tools.domain.release.manifest import REPOSITORY
from scenario_tools.domain.shared.canonical import jcs
from scenario_tools.domain.shared.finding import Report
from scenario_tools.interface.base import _emit, _output, _rules, main
from scenario_tools.ports.errors import EnvironmentProblemError, UnsafeInputError

# What validate reads of the checkout, copied with the new entry beside its entries.
_COPIED = ("scenarios", "payloads", "policy", "schemas")


def auto_merge_switch(root: Path) -> Switch:
    """The auto-merge switch of the checkout at ``root``: ``policy/data/auto-merge.yaml``."""
    try:
        loader = YamlDataLoader(RepositoryEntries(root, strict=True).directory("policy/data"))
        return switch_from_document(loader.load(SWITCH))
    except (ValueError, UnsafeInputError) as error:
        raise EnvironmentProblemError(f"policy data cannot be used: {error}") from error


def _checker(root: Path) -> Callable[[str, Mapping[str, bytes]], tuple[object, int]]:
    """What validate, with the rules of the checkout at ``root``, finds on a new entry made of
    the files given: in a copy of the checkout, so that the checkout itself is never written."""

    def checked(entry: str, files: Mapping[str, bytes]) -> tuple[object, int]:
        with tempfile.TemporaryDirectory(prefix="auto-merge-") as scratch:
            copy = Path(scratch)
            try:
                for part in _COPIED:
                    if (root / part).is_dir():
                        shutil.copytree(root / part, copy / part, symlinks=True)
                (copy / entry).mkdir(parents=True)
                for name, data in files.items():
                    (copy / entry / name).write_bytes(data)
            except OSError as error:
                raise EnvironmentProblemError(f"cannot copy the checkout: {error}") from error
            source = RepositoryEntries(copy)
            found = _rules(source).validate(entry, source, RepositoryEntries(root))
        try:
            stored = parse_json(files["scenario.json"], path="scenario.json", limit=FILE_LIMIT)
        except UnsafeInputError:
            stored = None  # validate says why
        return stored, len(found)

    return checked


@main.command(name="auto-merge-check")
@click.option("--repo", "repo", required=True, type=click.Path(path_type=Path, file_okay=False))
@click.option("--pr", "number", required=True, type=click.IntRange(min=1))
@click.option("--out", required=True, type=click.Path(path_type=Path, dir_okay=False))
@click.pass_context
def auto_merge_check(ctx: click.Context, repo: Path, number: int, out: Path) -> None:
    """Write to --out, a new file outside the repository, whether pull request --pr is merged
    without a person: eligible, or human with the code of each reason (docs/auto-merge.md), and
    whether policy/data/auto-merge.yaml turns auto-merge on. It reads the pull request with the
    token in GH_TOKEN, and its entry's files at its last commit as data, checked by validate
    with the rules of the checkout at --repo, the default branch's."""
    root = Path(os.path.realpath(repo))
    out = _output(out, root, directory=False)

    def produce() -> Report:
        switch = auto_merge_switch(root)
        token = os.environ.get("GH_TOKEN", "")
        if not token:
            raise EnvironmentProblemError("GH_TOKEN is not set: a pull request is never guessed")
        verdict = check_pull_request(
            number,
            HttpGitHub(token, REPOSITORY),
            repository=REPOSITORY,
            enabled=switch.enabled,
            held=lambda entry: os.path.lexists(root / entry),
            checked=_checker(root),
        )
        write_output(out, jcs(verdict), create=True)
        return Report("auto-merge-check")

    _emit(ctx, "auto-merge-check", produce, root)
