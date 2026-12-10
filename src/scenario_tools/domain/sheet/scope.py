"""The scope of a workflow as its sheet shows it: each rule, typed by hand, that allows or denies
a domain, an address or a network, and who replaces its example hosts. A rule of another kind,
which the checks refuse, is shown as it is, so that none is hidden."""

from collections.abc import Mapping
from typing import Any

from scenario_tools.domain.shared.stored_workflow import scope_rules
from scenario_tools.domain.shared.workflow import (
    SCOPE_RULE_MODE,
    SCOPE_RULE_VALUE,
    SCOPE_RULE_VALUE_TYPE,
)
from scenario_tools.domain.sheet.markdown import code

NO_SCOPE = (
    "- The scenario names no target: targets are set by the operator after import, on the "
    "platform that runs it."
)
SCOPED = (
    "- The scope names example hosts only: the operator replaces them after import with the "
    "hosts the scenario may reach, on the platform that runs it."
)
SCOPE_TARGETS = (
    "The hosts of the scope, replaced by the operator after import, on the platform that runs it."
)
_MODES = {"ALLOWLIST": "Allows", "DENYLIST": "Denies"}
_TYPES = {"DOMAIN": "domain", "IP": "address", "IP_SUBNET": "network"}


def _shown(value: object) -> str:
    """A value of a rule as code, exact; said in words when there is none."""
    return "no value" if value is None else code(str(value))


def _rule(rule: Mapping[str, Any]) -> str:
    mode, kind = rule.get(SCOPE_RULE_MODE), rule.get(SCOPE_RULE_VALUE_TYPE)
    value = _shown(rule.get(SCOPE_RULE_VALUE))
    if isinstance(mode, str) and mode in _MODES and isinstance(kind, str) and kind in _TYPES:
        return f"- {_MODES[mode]} the {_TYPES[kind]} {value}."
    return f"- Rule {_shown(mode)}, of type {_shown(kind)}: {value}."


def scope_lines(stored: object) -> list[str]:
    """A line for each scope rule of the workflow of a stored scenario, in the file's order."""
    return [_rule(rule) for _, rule in scope_rules(stored)]
