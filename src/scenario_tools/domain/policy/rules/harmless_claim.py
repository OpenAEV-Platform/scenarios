"""No claim of harmlessness: the public text says what the test does, never that it leaves its
target as it was, such as "read-only", "inert", "no state change", "runs no code" or "creates
nothing". No check can prove such a claim, and each text that reviewers found wrong about what
a test does to its target made one. The text says what the check sends and what it does on a
vulnerable target instead."""

import re
from collections.abc import Iterator

from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import public_texts
from scenario_tools.domain.shared.finding import Severity

# A word that says the test is harmless, or a negation within a few words of an effect on the
# target, either way round: "does not exploit", "runs no code", "creates nothing".
_NEGATION = r"(?:no|not|nothing|never|without|neither|nor|none|cannot|can't|doesn't|don't|won't)"
_EFFECT = (
    r"(?:writ|wrote|modif|chang|creat|alter|delet|remov|drop|exploit|execut(?!or)|run|spawn"
    r"|persist|side[- ]effect|state|clean|harm|damag|destr|touch|leav|left|shell|code|command"
    r"|payload|file|intrusive|destructive|invasive)\w*"
)
_WORDS = (
    r"read[- ]?only|only reads?|benign|harmless|inert|passive(?:ly)?|innocuous"
    r"|safe[- ]by[- ]design|safe to run|safe for production"
    r"|detection[- ]only|non[- ]?intrusive|non[- ]?destructive|non[- ]?invasive"
    r"|non[- ]state[- ]changing|only side[- ]effect"
)
_CLAIM = re.compile(
    rf"\b(?:(?:{_WORDS})\b"
    rf"|{_NEGATION}(?:\W+\w+){{0,3}}?\W+{_EFFECT}"
    r"|(?:creat|chang|modif|writ|alter|delet|leav|touch)\w*(?:\W+\w+){0,3}?\W+nothing\b)",
    re.IGNORECASE,
)


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    for text in public_texts(content):
        found = _CLAIM.search(text.text)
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
