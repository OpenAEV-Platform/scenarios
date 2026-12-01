"""The platform's answers that the OpenAEV client reads into the port's terms: what an import
skipped, and the scenarios the platform holds. Each answer is bounded before it is read here, and
one of another shape is the platform's fault."""

from scenario_tools.adapters.safe_readers import parse_json
from scenario_tools.ports.errors import (
    EnvironmentProblemError,
    OutcomeUnknownError,
    UnsafeInputError,
)
from scenario_tools.ports.openaev import ImportResult, SkippedInject

ANSWER_LIMIT = 1024 * 1024  # bytes of an answer to an import


def import_result(data: bytes) -> ImportResult:
    unexpected = OutcomeUnknownError(
        "the platform's answer to the import is not the expected JSON object"
    )
    try:
        document = parse_json(data, limit=ANSWER_LIMIT)
    except UnsafeInputError as error:
        raise unexpected from error
    actions = document.get("missingActions") if isinstance(document, dict) else None
    if not isinstance(actions, list):
        raise unexpected
    skipped = []
    for action in actions:
        if not isinstance(action, dict):
            raise unexpected
        kind, name = action.get("type"), action.get("name")
        if not all(value is None or isinstance(value, str) for value in (kind, name)):
            raise unexpected
        skipped.append(SkippedInject(kind, name))
    return ImportResult(tuple(skipped))


def scenario_ids_of(document: object) -> frozenset[str]:
    """The IDs of the scenarios a list of the platform's scenarios names, each once."""
    unexpected = EnvironmentProblemError(
        "the platform's list of scenarios is not the expected JSON list"
    )
    if not isinstance(document, list):
        raise unexpected
    ids: set[str] = set()
    for scenario in document:
        scenario_id = scenario.get("scenario_id") if isinstance(scenario, dict) else None
        if not isinstance(scenario_id, str) or scenario_id in ids:
            raise unexpected
        ids.add(scenario_id)
    return frozenset(ids)
