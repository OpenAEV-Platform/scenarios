"""No promised result: a scenario whose injects scan a manual target records no expectation
result on a run, since expectations are kept per targeted asset. Its text never promises one,
such as "Expectation: DETECTION (score 100)"; it says what to look for instead."""

import re
from collections.abc import Iterator

from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import manual_targets, public_texts
from scenario_tools.domain.shared.finding import Severity

_PROMISE = re.compile(
    r"\bexpectations?\W{0,3}(?:detection|prevention)\b|\b(?:detection|prevention)\s+expectations?\b",
    re.IGNORECASE,
)


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    if next(manual_targets(content), None) is None:
        return  # an expectation on an asset is recorded
    for text in public_texts(content):
        found = _PROMISE.search(text.text)
        if found is not None:
            yield Violation(
                text.path,
                text.field,
                f"the text promises an expectation result ({found.group(0)}), which a run "
                "on a manual target never records: say what to look for instead",
            )


RULE = Rule(
    "POL-015",
    Severity.BLOCKING,
    "A scenario that scans a manual target promises no expectation result in its text.",
    _check,
)
