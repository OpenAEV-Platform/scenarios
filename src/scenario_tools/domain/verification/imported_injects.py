"""What an import left out: the injects of an archive that the scenario it created lacks.

The platform's import reports a step of a workflow it could not create, but an inject of the
injects part whose injector contract it cannot resolve is created without a word, with no contract
at all, and can never run. So the scenario created is exported again, and each inject of the
archive, of the injects part or of a step, must be found in it with a contract, by its part and
its title, as many times as the archive holds it. Identifiers are not compared: the import gives
new ones, and may resolve a contract under another ID through its payload's external ID.
"""

from collections import Counter
from collections.abc import Mapping

from scenario_tools.domain.catalogue.workflow_steps import decoded_step_data
from scenario_tools.domain.shared.finding import Finding, Severity
from scenario_tools.domain.shared.stored import Origin, StoredInject, injects, steps_decoded

CODE = "OAV-003"
TITLE = "inject_title"
CONTRACT = "inject_injector_contract"
CONTRACT_ID = "injector_contract_id"

_PART = {Origin.INJECT: "inject", Origin.STEP: "step's inject"}


def _key(found: StoredInject) -> tuple[Origin, str | None]:
    """An inject's part and title; a title that is not text counts as none, as a missing one."""
    title = found.inject.get(TITLE)
    return found.origin, title if isinstance(title, str) else None


def _contract(inject: Mapping[str, object]) -> str | None:
    """The ID of the injector contract ``inject`` names, if it names one."""
    contract = inject.get(CONTRACT)
    if isinstance(contract, str):
        return contract
    held = contract.get(CONTRACT_ID) if isinstance(contract, Mapping) else None
    return held if isinstance(held, str) else None


def _message(found: StoredInject) -> str:
    title = found.inject.get(TITLE)
    named = f"{title!r}" if isinstance(title, str) and title else "without a title"
    return (
        f"the scenario the import created lacks this {_PART[found.origin]}, {named}, or holds it "
        f"without its injector contract ({_contract(found.inject) or 'none'}), and the import "
        "said nothing of it: the instance lacks its injector, its contract or its payload; "
        "install what it needs, then import again"
    )


def missing_injects(archived: object, imported: object, path: str) -> tuple[Finding, ...]:
    """A blocking finding (``OAV-003``) for each inject of ``archived``, the scenario of the
    archive at ``path``, that ``imported``, the scenario the import created as the platform
    exports it, lacks: of the same part, with the same title and a contract, counted as many
    times as each is held."""
    held = Counter(
        _key(found)
        for found in injects(steps_decoded(imported, decoded_step_data)[0])
        if _contract(found.inject) is not None
    )
    found_missing: list[Finding] = []
    for found in injects(steps_decoded(archived, decoded_step_data)[0]):
        key = _key(found)
        if held[key] > 0:
            held[key] -= 1
            continue
        found_missing.append(Finding(CODE, Severity.BLOCKING, path, found.pointer, _message(found)))
    return tuple(found_missing)
