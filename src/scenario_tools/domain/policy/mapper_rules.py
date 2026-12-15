"""The rules a mapper keeps with its step and the workflow's scope.

A mapper fills a field of its step, when the step runs, with values the run found on its
targets, which no review saw. It reads only hosts, and each host type needs an allowlist rule of
its kind: the platform enters a value in the run only when it has the strict format of its type
and lies in the scope, an exact domain or an address within an allowed network. A mapped value
is therefore a host the operator allowed, never text a target chose; that, not the reading of
the commands, is the guarantee. These rules check that the mapper fills an argument or a field
its step has, and that each host type has its allowlist rule. As defence in depth, and on a best
effort basis, they also refuse a payload that runs a mapped argument as a command, or that
evaluates text or runs a command through another while it takes a mapped argument. The shape of
a mapper itself is ``workflow_rules``'.
"""

import re
from collections.abc import Iterator, Mapping
from itertools import pairwise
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
# Command words that evaluate text, given as an argument or read from their input: eval, a file
# sourced, a shell, an interpreter, PowerShell's evaluators and process starters.
_EVALUATORS = frozenset(
    {"eval", "source", ".", "iex", "invoke-expression", "invoke-command", "start-process"}
    | {"saps", "start", "call", "[scriptblock]::create"}
)
_INTERPRETER = re.compile(
    r"(?:a|ba|z|da|k|c|tc|fi)?sh|cmd|powershell|pwsh|python[0-9.]*|perl|ruby|node|php"
    r"|osascript|wscript|cscript|mshta"
)
# Command words that run the command their arguments name.
_WRAPPERS = frozenset(
    {"exec", "env", "sudo", "doas", "su", "runuser", "xargs", "nohup", "timeout", "command"}
    | {"builtin", "nice", "ionice", "time", "stdbuf", "setsid", "chroot", "strace", "watch"}
    | {"flock", "nsenter", "unshare", "script"}
)
# Words after which a command word comes again.
_CONTROL = frozenset({"if", "then", "else", "elif", "do", "while", "until", "!", "{"})
_RUNS_NEXT = frozenset({"-exec", "-execdir", "-ok", "-okdir"})  # find's
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")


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


# A word of a command line, as a shell splits it: quoted texts (whose quote may not close),
# escaped characters and plain text side by side; a run of separators (a backquote is one); or a
# redirection.
_WORD = re.compile(r"""(?:'[^']*'?|"(?:\\.|[^"\\])*"?|\\.?|[^\s'"\;&|()`<>]+)+|[;&|()`]+|[<>]+&?""")
# A part of a word: a quoted text, whose quotes are taken off, or the rest, backslashes kept.
_PART = re.compile(r"""'([^']*)'?|"((?:\\.|[^"\\])*)"?|(\\.?|[^'"\\]+)""")
_SEPARATORS = frozenset(";&|()`")


def _unquoted(word: str) -> str:
    return "".join("".join(groups) for groups in _PART.findall(word))


def _names(word: str) -> set[str]:
    """A command word as the command names it may be, lower case, without ``.exe``: after its
    last slash or backslash, as a Windows folder ends; and without backslashes, which a POSIX shell
    drops."""
    word = word.lower()
    found = {re.split(r"[/\\]", word)[-1], word.replace("\\", "").rpartition("/")[2]}
    return {name.removesuffix(".exe") for name in found}


def _evaluates(name: str) -> bool:
    return name in _EVALUATORS or _INTERPRETER.fullmatch(name) is not None


def _segments(command: str) -> Iterator[list[str]]:
    """The simple commands of ``command``: its lines, a line continued by a backslash joined to
    the next, each cut at its separators, quotes taken off, a comment left out (``#{`` starts a
    placeholder, not a comment)."""
    for line in command.replace("\\\n", "").splitlines():
        segment: list[str] = []
        for word in _WORD.findall(line):
            if word[0] == "#" and word[:2] != "#{":
                break
            if word[0] in _SEPARATORS:
                yield segment
                segment = []
            else:
                segment.append(_unquoted(word))
        yield segment


def _command_words(segment: list[str]) -> Iterator[str]:
    """The words of ``segment`` that name a command: the first after assignments and control
    words, and each that find runs."""
    for word in segment:
        if not (_ASSIGNMENT.match(word) or word in _CONTROL):
            yield word
            break
    yield from (after for before, after in pairwise(segment) if before in _RUNS_NEXT)


def _runs_as_code(command: str, placeholders: set[str]) -> bool:
    """Whether ``command`` may run one of the arguments ``placeholders`` names as code: as a
    command word, through a command that runs another, or in a command that evaluates text,
    which may receive it through a variable or a pipe. Best effort: a shell's syntax has more
    ways than a reading of words can see."""

    def holds(words: list[str]) -> bool:
        return any(placeholder in word for word in words for placeholder in placeholders)

    mapped = holds([command])
    for segment in _segments(command):
        commands = list(_command_words(segment))
        names = {name for word in commands for name in _names(word)}
        wrapped = not names.isdisjoint(_WRAPPERS)
        if holds(commands) or (wrapped and holds(segment)):
            return True
        evaluated = (
            names | {name for word in segment for name in _names(word)} if wrapped else names
        )
        if mapped and any(map(_evaluates, evaluated)):
            return True
    return False


def _allowed(stored: object) -> set[str]:
    """The kinds of value the allowlist rules of the scope of ``stored`` hold."""
    return {
        kind
        for _, rule in scope_rules(stored)
        if rule.get(SCOPE_RULE_MODE) == "ALLOWLIST"
        and isinstance(kind := rule.get(SCOPE_RULE_VALUE_TYPE), str)
    }


def _mappers(step: Mapping[str, Any], at: str) -> list[tuple[str, Mapping[str, Any]]]:
    """The mappers of ``step``, whose pointer is ``at``, with their pointers."""
    found = step.get(CONDITIONS)
    return [
        (f"{at}/{CONDITIONS}/{position}", condition)
        for position, condition in enumerate(found if isinstance(found, list) else [])
        if isinstance(condition, Mapping) and condition.get("condition_type") == MAPPER
    ]


def _unscoped(types: object, allowed: set[str]) -> bool:
    """Whether a host type of ``types`` has no allowlist rule of its kind in ``allowed``."""
    return any(
        isinstance(kind, str) and kind in _ALLOWING and not _ALLOWING[kind] & allowed
        for kind in (types if isinstance(types, list) else [])
    )


def mapper_refusals(stored: object, decode: Decoder) -> Iterator[Refusal]:
    """The refusals of the mappers of the workflow of ``stored``, an export or a stored scenario
    whose workflow passed ``graph_refusals`` and ``subset_refusals``: a key that names no argument
    or field of its step, a host with no allowlist rule of its kind, and, at best effort, a payload
    that may run a mapped argument as code. A step's inject and its contract's content may be
    JSON text, which ``decode`` reads."""
    allowed = _allowed(stored)
    for index, step in stored_steps(stored):
        inject_at = step_pointer(index)
        mappers = _mappers(step, inject_at.rpartition("/")[0])
        if not mappers:
            continue
        contract = _mapping(
            _mapping(_object(step.get(STEP_DATA), STEP_DATA, decode)).get(_CONTRACT)
        )
        fillable = _fillable(contract, decode)
        keys = {key for _, mapper in mappers if isinstance(key := mapper.get("condition_key"), str)}
        for pointer, mapper in mappers:
            key = mapper.get("condition_key")
            if not isinstance(key, str) or key not in fillable:
                yield Refusal(CONDITION_MAPPER_KEY, f"{pointer}/condition_key")
            if _unscoped(mapper.get("condition_key_types"), allowed):
                yield Refusal(CONDITION_MAPPER_SCOPE, f"{pointer}/condition_key_types")
        placeholders = {f"#{{{key}}}" for key in keys}
        payload = _mapping(contract.get(_PAYLOAD))
        for where, command in _commands(payload, f"{inject_at}/{_CONTRACT}/{_PAYLOAD}"):
            if _runs_as_code(command, placeholders):
                yield Refusal(CONDITION_MAPPER_RUN, where)
