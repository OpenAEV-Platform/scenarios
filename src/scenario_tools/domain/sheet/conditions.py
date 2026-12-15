"""The conditions of a step as its sheet shows them: each filter and each AND or OR group, in
words, with what it reads and compares with, and what each mapper fills. A condition of another
type is named as it is, so that none is hidden."""

from collections.abc import Iterable, Mapping

from scenario_tools.domain.policy.payloads import COMMAND_LIMIT
from scenario_tools.domain.shared.stored_workflow import ConditionNode, Mapper
from scenario_tools.domain.sheet.markdown import code

_GROUPS = {"AND": "All of:", "OR": "Any of:"}
_COMPARED = {
    "EQ": "is",
    "NEQ": "is not",
    "GT": "is greater than",
    "GTE": "is at least",
    "LT": "is less than",
    "LTE": "is at most",
}
_LISTED = {"IN": "contains one of", "NIN": "contains none of"}
_PRESENCE = {"IS_NULL": "has no value", "IS_NOT_NULL": "has a value"}
_FILTERS = {**_COMPARED, **_LISTED, **_PRESENCE}
COMPARISON_CAVEATS = (
    "- Comparisons are case-sensitive: the export does not carry the setting, and an imported "
    "condition compares with case.",
    "- `IN` and `NIN` compare by substring, not by whole value; the sheet lists their items as "
    "split at commas.",
)
_TOO_LONG = "a text too long to show"


def _operand(value: object) -> str:
    """What a filter reads or compares with, as code, exact; said in words when there is none."""
    if value is None:
        return "no value"
    text = str(value)
    if not text:
        return "an empty text"
    if len(text) > COMMAND_LIMIT:
        return _TOO_LONG
    # A span is one line: a line break is named, so that "a<LF>b" never reads as "a b".
    return code(text.replace("\r", "U+000D").replace("\n", "U+000A"))


def _listed(value: object) -> str:
    if not isinstance(value, str):
        return "a value that is not a list of text"
    items = [item.strip() for item in value.split(",")]
    return ", ".join(_operand(item) for item in items if item) or "no value"


def _phrase(table: Mapping[str, str], node: ConditionNode) -> str | None:
    """The words ``table`` gives the type of ``node``; a type of another shape has none."""
    return table.get(node.kind) if isinstance(node.kind, str) else None


def _said(node: ConditionNode) -> str:
    key = "a value with no key" if node.key in (None, "") else _operand(node.key)
    if (presence := _phrase(_PRESENCE, node)) is not None:
        return f"{key} {presence}."
    if (listed := _phrase(_LISTED, node)) is not None:
        return f"{key} {listed}: {_listed(node.value)}."
    if (compared := _phrase(_COMPARED, node)) is not None:
        return f"{key} {compared} {_operand(node.value)}."
    return f"A condition of type {_operand(node.kind)}, which this sheet does not describe."


def condition_lines(node: ConditionNode, depth: int) -> list[str]:
    """The lines of ``node`` and of every condition under it, whatever its type, so that none
    is hidden; a cut tree says so."""
    indent = "  " * depth
    said = _phrase(_GROUPS, node) or _said(node)
    lines = [f"{indent}- {said}"]
    for child in node.children:
        lines += condition_lines(child, depth + 1)
    if node.cut:
        lines.append(f"{indent}  - More conditions below, not shown.")
    return lines


def filters(nodes: Iterable[ConditionNode]) -> bool:
    """Whether a filter is among ``nodes`` or under them."""
    return any(_phrase(_FILTERS, node) or filters(node.children) for node in nodes)


_POOLS = {"GLOBAL": "the run found", "LOCAL": "the run passed to this step"}
MAPPER_CAVEAT = (
    "- A step that fills a field runs once for each value the platform accepted into the run: "
    "of the type shown, and for a host, within the scope the operator sets."
)


def mapper_line(mapper: Mapper) -> str:
    key = "a field with no key" if mapper.key in (None, "") else _operand(mapper.key)
    types = mapper.types if isinstance(mapper.types, list) else []
    kinds = " or ".join(_operand(kind) for kind in types) or "no type"
    pool = _POOLS.get(mapper.mode) if isinstance(mapper.mode, str) else None
    return f"- Fills {key} with each {kinds} value {pool or 'from ' + _operand(mapper.mode)}."
