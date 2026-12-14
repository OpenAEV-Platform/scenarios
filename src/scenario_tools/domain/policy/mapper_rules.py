"""The rules a mapper keeps with its step and the workflow's scope.

A mapper fills a field of its step, when the step runs, with values the run found on its
targets, which no review saw. The platform checks the format of the types a mapper may read
before a value enters the run, checks a host against the scope, and gives a payload argument to
the shell as a variable, never as command text. What is left is the step's and the scope's: the
mapper fills an argument or a field the step has, the payload never runs that argument as code,
and a host is kept within an allowlist of its kind, so that a target cannot send the next step to
a host nobody allowed. The shape of a mapper itself is ``workflow_rules``'.
"""

import re
from collections.abc import Iterator, Mapping
from typing import Any

from scenario_tools.domain.policy.payloads import CHECK, CLEANUP, COMMAND, GET
from scenario_tools.domain.policy.step_rules import Decoder
from scenario_tools.domain.shared.stored import STEP_DATA, step_pointer
from scenario_tools.domain.shared.stored_workflow import scope_rules, stored_steps
from scenario_tools.domain.shared.workflow import (
    CONDITION_MAPPER_KEY,
    CONDITION_MAPPER_RUN,
    CONDITION_MAPPER_SCOPE,
    CONDITIONS,
    MAPPER,
    SCOPE_RULE_MODE,
    SCOPE_RULE_VALUE_TYPE,
    Refusal,
)

_CONTRACT, _PAYLOAD = "inject_injector_contract", "injector_contract_payload"
_CONTRACT_CONTENT = "injector_contract_content"
_ARGUMENTS, _PREREQUISITES = "payload_arguments", "payload_prerequisites"
# The scope rules that keep a host of each type within what the operator allows: the platform
# checks an address against the allowed addresses and networks, a network against the allowed
# networks only.
_ALLOWING = {
    "domain": frozenset({"DOMAIN"}),
    "ipv4": frozenset({"IP", "IP_SUBNET"}),
    "ipv6": frozenset({"IP", "IP_SUBNET"}),
    "ip_subnet": frozenset({"IP_SUBNET"}),
}
# What runs text as code on its line: eval, PowerShell's Invoke-Expression or a script block, a
# shell started on a command string, an interpreter given inline code, or a file sourced.
_EVALUATES = re.compile(
    r"\beval\b|\biex\b|\binvoke-(?:expression|command)\b|\[scriptblock\]"
    r"|\b(?:ba|z|da|k|c|tc|fi)?sh(?:\.exe)?\s+(?:-\S+\s+)*-\S*c\b"
    r"|\bcmd(?:\.exe)?\s+(?:/\S+\s+)*/[ck]\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\s.*?-(?:c|command|e|ec|encodedcommand)\b"
    r"|\b(?:python[0-9.]*|perl|ruby|node|php)(?:\.exe)?\s+(?:-\S+\s+)*-[ecr]\b"
    r"|\bsource\b|(?:^|[;&|(])\s*\.\s",
    re.IGNORECASE,
)


def _object(value: object, field: str, decode: Decoder) -> object:
    return decode(value, field) if isinstance(value, str) else value


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _keys(items: object) -> set[str]:
    """The texts under ``key`` of the objects of ``items``."""
    return {
        item["key"]
        for item in (items if isinstance(items, list) else [])
        if isinstance(item, Mapping) and isinstance(item.get("key"), str)
    }


def _fillable(contract: Mapping[str, Any], decode: Decoder) -> set[str]:
    """The fields of ``contract`` and the arguments of its payload, which a mapper may fill."""
    content = _mapping(_object(contract.get(_CONTRACT_CONTENT), _CONTRACT_CONTENT, decode))
    return _keys(content.get("fields")) | _keys(_mapping(contract.get(_PAYLOAD)).get(_ARGUMENTS))


def _commands(payload: Mapping[str, Any], at: str) -> Iterator[tuple[str, str]]:
    """The commands ``payload`` runs, with their pointers: its command, its cleanup command and
    each prerequisite's."""
    for key in (COMMAND, CLEANUP):
        if isinstance(payload.get(key), str):
            yield f"{at}/{key}", payload[key]
    prerequisites = payload.get(_PREREQUISITES)
    for index, prerequisite in enumerate(prerequisites if isinstance(prerequisites, list) else []):
        for key in (GET, CHECK):
            if isinstance(prerequisite, Mapping) and isinstance(prerequisite.get(key), str):
                yield f"{at}/{_PREREQUISITES}/{index}/{key}", prerequisite[key]


def _runs_as_code(command: str, keys: set[str]) -> bool:
    """Whether ``command`` runs one of the arguments ``keys`` as code: as the command of a line, of
    a group or of a command substitution, or on a line that evaluates text."""
    for line in command.splitlines():
        named = [key for key in keys if f"#{{{key}}}" in line]
        if named and _EVALUATES.search(line):
            return True
        for key in named:
            placeholder = re.escape(f"#{{{key}}}")
            if re.search(rf"(?:^|[;&|({{`]|\$\()\s*[\"']?{placeholder}", line):
                return True
    return False


def mapper_refusals(stored: object, decode: Decoder) -> Iterator[Refusal]:
    """The refusals of the mappers of the workflow of ``stored``, an export or a stored scenario
    whose workflow passed ``graph_refusals`` and ``subset_refusals``: a key that names no argument
    or field of its step, a host with no allowlist rule of its kind, and a payload that runs a
    mapped argument as code. A step's inject and its contract's content may be JSON text, which
    ``decode`` reads."""
    allowed = {
        rule.get(SCOPE_RULE_VALUE_TYPE)
        for _, rule in scope_rules(stored)
        if rule.get(SCOPE_RULE_MODE) == "ALLOWLIST"
    }
    for index, step in stored_steps(stored):
        inject_at = step_pointer(index)
        at = inject_at.rpartition("/")[0]
        found = step.get(CONDITIONS)
        mappers = [
            (f"{at}/{CONDITIONS}/{position}", condition)
            for position, condition in enumerate(found if isinstance(found, list) else [])
            if isinstance(condition, Mapping) and condition.get("condition_type") == MAPPER
        ]
        if not mappers:
            continue
        inject = _mapping(_object(step.get(STEP_DATA), STEP_DATA, decode))
        contract = _mapping(inject.get(_CONTRACT))
        fillable = _fillable(contract, decode)
        for pointer, mapper in mappers:
            if mapper.get("condition_key") not in fillable:
                yield Refusal(CONDITION_MAPPER_KEY, f"{pointer}/condition_key")
            types = mapper.get("condition_key_types")
            if any(
                isinstance(kind, str) and kind in _ALLOWING and not _ALLOWING[kind] & allowed
                for kind in (types if isinstance(types, list) else [])
            ):
                yield Refusal(CONDITION_MAPPER_SCOPE, f"{pointer}/condition_key_types")
        keys = {key for _, mapper in mappers if isinstance(key := mapper.get("condition_key"), str)}
        payload = _mapping(contract.get(_PAYLOAD))
        for where, command in _commands(payload, f"{inject_at}/{_CONTRACT}/{_PAYLOAD}"):
            if _runs_as_code(command, keys):
                yield Refusal(CONDITION_MAPPER_RUN, where)
