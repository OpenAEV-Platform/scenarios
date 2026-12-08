"""Export a scenario from the platform, or import an archive into it.

An export is checked before it is written, so that a refused archive never reaches the output.
Each inject the platform skips at import is a blocking finding: a partial import never reads as
a success. Since the platform drops an inject it cannot create without reporting it, the scenario
the import created is exported again and compared with the archive: each inject it lacks is a
blocking finding too. Before an import, each payload the platform would reuse under an identifier
the archive gives must have the archive's content: otherwise nothing is sent. A platform
imports a workflow only under an active Enterprise licence: told it has none, the import sends
no archive whose scenario holds one, and says so.
"""

from collections.abc import Callable

from scenario_tools.domain.shared.finding import Finding, Report, Severity
from scenario_tools.domain.shared.stored_workflow import holds_workflow
from scenario_tools.domain.verification.held_payloads import identifiers, reuse_findings
from scenario_tools.domain.verification.imported_injects import missing_injects
from scenario_tools.ports.errors import (
    EnvironmentProblemError,
    OutcomeUnknownError,
    UnsafeInputError,
)
from scenario_tools.ports.openaev import OpenAEV, SkippedInject


def export_scenario(
    platform: OpenAEV,
    scenario_id: str,
    path: str,
    *,
    check: Callable[[bytes], None],
    write: Callable[[bytes], None],
) -> Report:
    """Export the scenario, check the archive, then write it to ``path``, which also names the
    archive in a refusal."""
    try:
        data = platform.export_scenario(scenario_id)
    except UnsafeInputError as error:  # refused as it arrived: reported on the output
        raise UnsafeInputError(error.code, error.message, path) from error
    check(data)
    write(data)
    return Report("openaev export")


def check_reuse(platform: OpenAEV, scenario: object, path: str) -> Report:
    """What importing the archive at ``path``, holding ``scenario``, would reuse on the platform
    with another content than the archive's: each such payload is a blocking finding. Nothing is
    written on the platform."""
    contract_ids, external_ids = identifiers(scenario)
    contracts = {
        contract_id: held
        for contract_id in sorted(contract_ids)
        if (held := platform.held_contract(contract_id)) is not None
    }
    payloads = platform.held_payloads(external_ids) if external_ids else {}
    return Report("openaev check", reuse_findings(scenario, contracts, payloads, path))


def import_archive(
    platform: OpenAEV,
    archive: bytes,
    path: str,
    scenario: object,
    *,
    read: Callable[[bytes], object],
    licensed: bool = True,
) -> Report:
    """Import an archive already checked, holding ``scenario``, once nothing it embeds would be
    replaced by another payload the platform holds under the same identifier; ``path`` is the
    archive, relative to the repository root. The scenario the import created, the one scenario
    the platform holds after it and not before, is exported again and read by ``read``, which
    checks the export as any other: each inject of ``scenario`` it lacks is a blocking finding.
    When the platform has no Enterprise licence, ``licensed`` false, an archive whose scenario
    holds a workflow, which the platform would refuse, is not sent: an information says so."""
    if not licensed and holds_workflow(scenario):
        return Report("openaev import", (_unlicensed(path),))  # nothing is sent
    reused = check_reuse(platform, scenario, path)
    if not reused.ok:
        return Report("openaev import", reused.findings)  # nothing is sent
    before = platform.scenario_ids()
    try:
        result = platform.import_scenario(archive)
    except OutcomeUnknownError as error:  # the archive may have been taken all the same
        raise OutcomeUnknownError(
            f"{error}; the scenario may have been created all the same: check the platform "
            "before trying again"
        ) from error
    skipped = tuple(
        Finding("OAV-001", Severity.BLOCKING, path, "", _skipped(inject))
        for inject in result.skipped
    )
    try:
        created = platform.scenario_ids() - before
        if len(created) != 1:
            return Report("openaev import", (*skipped, _not_told(path, len(created))))
        imported = read(platform.export_scenario(next(iter(created))))
    except (EnvironmentProblemError, UnsafeInputError) as error:
        raise EnvironmentProblemError(
            f"the archive was imported, but the scenario created could not be read back: "
            f"{error}; check it on the platform"
        ) from error
    return Report("openaev import", (*skipped, *missing_injects(scenario, imported, path)))


def _unlicensed(path: str) -> Finding:
    return Finding(
        "OAV-005",
        Severity.INFO,
        path,
        "",
        "not imported: the scenario holds a workflow, which a platform imports only under an "
        "active Enterprise licence, and this one has none; import it on a platform that has one",
    )


def _not_told(path: str, created: int) -> Finding:
    return Finding(
        "OAV-004",
        Severity.BLOCKING,
        path,
        "",
        f"the platform holds {created} new scenarios after the import, where it should hold "
        "exactly one: the scenario the import created cannot be told, so its injects were not "
        "compared with the archive's; import it on a platform nobody changes meanwhile",
    )


def _skipped(inject: SkippedInject) -> str:
    subject = f"inject {inject.name!r}" if inject.name else "an inject without a name"
    return (
        f"the platform skipped {subject}: its {inject.type or 'dependency'} is missing on the "
        "instance"
    )
