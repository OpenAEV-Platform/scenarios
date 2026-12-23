"""No placeholder left: the public text holds no variable to fill in (``{{TARGET_HOST}}``), no
target name in capitals (``SPLUNK_TARGET_HOST``) and no note such as ``TODO``. The variables a
Nuclei template fills, such as ``{{BaseURL}}`` or ``{{interactsh-url}}``, may be named."""

import re
from collections.abc import Iterator

from scenario_tools.domain.policy.rule import EntryContent, PolicyData, Rule, Violation
from scenario_tools.domain.policy.rules.public_text import public_texts
from scenario_tools.domain.shared.finding import Severity

_VARIABLE = re.compile(r"\{\{\s{0,3}([^{}]{1,80}?)\s{0,3}\}\}")
# The variables a Nuclei template fills, which a text may name.
_NUCLEI = frozenset(
    {
        "baseurl",
        "rooturl",
        "hostname",
        "host",
        "port",
        "path",
        "file",
        "fqdn",
        "rdn",
        "dn",
        "sd",
        "tld",
        "scheme",
        "interactsh-url",
        "interactsh_url",
    }
)
_CAPITALS = re.compile(r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b")
_TARGET_WORDS = frozenset({"TARGET", "HOST", "ASSET", "PLACEHOLDER"})
_NOTE = re.compile(r"\b(?:TODO|TBD|FIXME)\b|\blorem ipsum\b", re.IGNORECASE)


def _placeholder(text: str) -> str | None:
    for found in _VARIABLE.finditer(text):
        if found.group(1).strip().casefold() not in _NUCLEI:
            return found.group(0)
    for found in _CAPITALS.finditer(text):
        if _TARGET_WORDS & set(found.group(0).split("_")):
            return found.group(0)
    note = _NOTE.search(text)
    return None if note is None else note.group(0)


def _check(data: PolicyData, content: EntryContent) -> Iterator[Violation]:
    for text in public_texts(content):
        left = _placeholder(text.text)
        if left is not None:
            yield Violation(
                text.path,
                text.field,
                f"the text holds a placeholder, {left[:60]}: name the manual target the inject "
                "scans, or write the text out",
            )


RULE = Rule(
    "POL-016",
    Severity.BLOCKING,
    "The public text holds no placeholder left to fill in.",
    _check,
)
