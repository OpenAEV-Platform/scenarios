"""The public text of an entry, as the text rules read it: what a user reads of it on a
platform and on its sheet, which is rendered from the same fields. Each text comes with the
file and the JSON pointer it is reported at; a field that is not text is skipped, since the
schema's check reports it."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from scenario_tools.domain.policy.rule import EntryContent
from scenario_tools.domain.shared.stored import injects

_INFORMATION = "scenario_information"
_SCENARIO_TEXTS = ("scenario_description", "scenario_subtitle")
_INJECT_TEXTS = ("inject_title", "inject_description")
CONTENT = "inject_content"


@dataclass(frozen=True)
class Text:
    """A text of the entry, with the file and the JSON pointer it is reported at."""

    path: str
    field: str
    text: str


def public_texts(content: EntryContent) -> Iterator[Text]:
    """The description and the target descriptions of ``scenario.yaml``, then the description
    and subtitle of the stored scenario, and the title and description of each inject."""
    metadata, stored = f"{content.directory}/scenario.yaml", f"{content.directory}/scenario.json"
    declared = content.declared if isinstance(content.declared, Mapping) else {}
    if isinstance(declared.get("description"), str):
        yield Text(metadata, "/description", declared["description"])
    targets = declared.get("targets")
    for index, target in enumerate(targets if isinstance(targets, list) else []):
        if isinstance(target, Mapping) and isinstance(target.get("description"), str):
            yield Text(metadata, f"/targets/{index}/description", target["description"])
    information = stored_information(content.stored)
    for key in _SCENARIO_TEXTS:
        if isinstance(information.get(key), str):
            yield Text(stored, f"/{_INFORMATION}/{key}", information[key])
    for found in injects(content.stored):
        for key in _INJECT_TEXTS:
            if isinstance(found.inject.get(key), str):
                yield Text(stored, f"{found.pointer}/{key}", found.inject[key])


def stored_information(stored: object) -> Mapping[str, Any]:
    """The information part of the stored scenario, or nothing when it is not an object."""
    part = stored.get(_INFORMATION) if isinstance(stored, Mapping) else None
    return part if isinstance(part, Mapping) else {}


def manual_targets(content: EntryContent) -> Iterator[str]:
    """Each manual target of the injects, in order: the values of ``targets`` when an inject's
    content selects its targets by hand, split at commas and blanks."""
    for found in injects(content.stored):
        held = found.inject.get(CONTENT)
        if not isinstance(held, Mapping) or held.get("target_selector") != "manual":
            continue
        targets = held.get("targets")
        if isinstance(targets, str):
            yield from (value for value in targets.replace(",", " ").split() if value)
