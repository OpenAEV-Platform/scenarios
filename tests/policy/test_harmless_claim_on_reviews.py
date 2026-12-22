"""POL-017 replayed on what the reviewers judged: each entry whose first text a reviewer found
wrong about what the test does to its target claimed harmlessness in words the rule finds."""

import pytest

from scenario_tools.domain.policy.registry import rule_findings
from tests.domain.policy.cases import DATA
from tests.policy.test_text_rules_on_reviews import CORPUS, _content, _reviewed

# The reviews that sent back a text claiming the test leaves its target as it was.
WRONG_ABOUT_HARM = (390, 392, 394, 399, 417, 419, 424, 439)


@pytest.mark.parametrize("number", WRONG_ABOUT_HARM, ids=str)
def test_each_text_found_wrong_about_harm_claimed_harmlessness(number: int) -> None:
    reasons = dict(_reviewed())[number]
    content = _content(CORPUS / f"pr-{number}" / "first", reasons["entry"])

    assert content is not None
    assert rule_findings("POL-017", DATA, content)
