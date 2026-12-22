"""No claim of harmlessness: the public text says what the test does, never that it leaves its
target as it was, such as "read-only", "inert", "no state change", "runs no code" or "creates
nothing". No check can prove such a claim, and each text that reviewers found wrong about what
a test does to its target made one. The text says what the check sends and what it does on a
vulnerable target instead."""

import re
import unicodedata
from collections.abc import Iterator, Mapping

from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import CONTENT, Text, public_texts
from scenario_tools.domain.shared.finding import Severity
from scenario_tools.domain.shared.stored import injects

# A word that says the test is harmless, or a negation within a few words of an effect on the
# target, either way round: "does not exploit", "runs no code", "creates nothing". The words
# between stay in one sentence.
_NEGATION = r"(?:no|not|nothing|never|without|neither|nor|none|zero|cannot|[a-z]+n't)"
_EFFECT = (
    r"(?:writ|wrote|modif|chang|creat|alter|delet|remov|drop|exploit|execut(?!or)|run|spawn"
    r"|persist|side[- ]effect|state|clean|harm|damag|destr|touch|leav|left|shell|code|command"
    r"|payload|file|intrusive|destructive|invasive|trace|impact|footprint|risk)\w*"
)
_WORDS = (
    r"read[- ]?only|only reads?|benign|harmless|inert|passive(?:ly)?|innocuous|safe"
    r"|safe[- ]by[- ]design|detection[- ]only|non[- ]?intrusive|non[- ]?destructive"
    r"|non[- ]?invasive|non[- ]state[- ]changing|only side[- ]effect|side[- ]effect[- ]free"
    r"|untouched|unchanged|unmodified|non[- ]?exploit\w*|do(?:es)? nothing"
)
_BETWEEN = r"[^\w.;:!?\n]+"
_CLAIM = re.compile(
    rf"\b(?:(?:{_WORDS})\b"
    rf"|{_NEGATION}(?:{_BETWEEN}\w+){{0,3}}?{_BETWEEN}{_EFFECT}"
    rf"|(?:creat|chang|modif|writ|alter|delet|leav|touch)\w*(?:{_BETWEEN}\w+){{0,3}}?"
    rf"{_BETWEEN}nothing\b"
    rf"|leav\w*(?:{_BETWEEN}\w+){{0,3}}?{_BETWEEN}as (?:found|it was|before)\b)",
    re.IGNORECASE,
)
# What a text may write otherwise, read as the plain characters: curly quotes and dashes.
_PLAIN = str.maketrans({"\u2018": "'", "\u2019": "'", "\u02bc": "'", "\u2010": "-", "\u2011": "-"})
_EXPECTATION_TEXTS = ("expectation_name", "expectation_description")


def _plain(text: str) -> str:
    """The text as plain characters, without the invisible ones that would split a word."""
    normal = unicodedata.normalize("NFKC", text).translate(_PLAIN)
    return "".join(c for c in normal if unicodedata.category(c) != "Cf")


def _expectation_texts(content: EntryContent) -> Iterator[Text]:
    """The name and description of each expectation of an inject, which a platform shows."""
    stored = f"{content.directory}/scenario.json"
    for found in injects(content.stored):
        held = found.inject.get(CONTENT)
        expectations = held.get("expectations") if isinstance(held, Mapping) else None
        for index, expectation in enumerate(expectations if isinstance(expectations, list) else []):
            for key in _EXPECTATION_TEXTS:
                value = expectation.get(key) if isinstance(expectation, Mapping) else None
                if isinstance(value, str):
                    pointer = f"{found.pointer}/{CONTENT}/expectations/{index}/{key}"
                    yield Text(stored, pointer, value)


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    for text in (*public_texts(content), *_expectation_texts(content)):
        found = _CLAIM.search(_plain(text.text))
        if found is not None:
            yield Violation(
                text.path,
                text.field,
                f"the text claims the test is harmless ({found.group(0)}), which no check can "
                "prove: say what it sends and what it does on a vulnerable target",
            )


RULE = Rule(
    "POL-017",
    Severity.INFO,
    "The public text says what the test does, never that it is harmless nor what it does not "
    "do to its target.",
    _check,
)
