"""Declared targets: each manual target an inject scans is named by an entry of ``targets`` in
``scenario.yaml``, which tells the user what to put in its place. The sheet lists those entries;
without one, it says there is no target to fill in while the inject scans a placeholder host."""

from collections.abc import Iterator, Mapping

from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import manual_targets
from scenario_tools.domain.shared.finding import Severity


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    declared = content.declared if isinstance(content.declared, Mapping) else {}
    targets = declared.get("targets")
    named = [
        target["description"].casefold()
        for target in (targets if isinstance(targets, list) else [])
        if isinstance(target, Mapping) and isinstance(target.get("description"), str)
    ]
    for target in dict.fromkeys(manual_targets(content)):
        if not any(target.casefold() in description for description in named):
            yield Violation(
                f"{content.directory}/scenario.yaml",
                "/targets",
                f"an inject scans the manual target {target[:80]}, which no entry of targets "
                "names: add one whose description says what the user puts in its place",
            )


RULE = Rule(
    "POL-013",
    Severity.BLOCKING,
    "Each manual target an inject scans is named by an entry of targets, so that the user knows "
    "what to put in its place.",
    _check,
)
