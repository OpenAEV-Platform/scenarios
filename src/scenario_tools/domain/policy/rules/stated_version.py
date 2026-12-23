"""Stated version: an OpenAEV version the public text states is the minimum ``requires.openaev``
declares. A user reads the text; the platform reads the field."""

import re
from collections.abc import Iterator, Mapping

from scenario_tools.domain.catalogue.metadata import CONSTRAINT
from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import public_texts
from scenario_tools.domain.shared.finding import Severity

# "OpenAEV >= 1.18", "openaev: \">=1.18\"", "OpenAEV version ≥ 1.11": the name, at most a few
# signs (never a letter, a digit or "_", so that openaev_nuclei is no version), a comparison,
# then what it compares with. Bounded, so that the search stays linear.
_STATED = re.compile(
    r"\bopenaev\W{0,4}(?:version\W{0,3})?(?:>=|=>|≥|>)\s{0,3}['\"]?\s{0,3}([0-9A-Za-z][0-9A-Za-z.-]{0,30})",
    re.IGNORECASE,
)


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    declared = content.declared if isinstance(content.declared, Mapping) else {}
    requires = declared.get("requires")
    constraint = requires.get("openaev") if isinstance(requires, Mapping) else None
    match = CONSTRAINT.fullmatch(constraint) if isinstance(constraint, str) else None
    if match is None:
        return  # the schema's check reports it
    minimum = match.group(1)
    for text in public_texts(content):
        stated = [found.group(1).rstrip(".-") for found in _STATED.finditer(text.text)]
        wrong = [value for value in stated if value != minimum]
        if wrong:
            yield Violation(
                text.path,
                text.field,
                f"the text states OpenAEV {wrong[0]}, while requires.openaev is {constraint}: "
                f"state {minimum}, or no version",
            )


RULE = Rule(
    "POL-014",
    Severity.BLOCKING,
    "An OpenAEV version the text states is the minimum requires.openaev declares.",
    _check,
)
