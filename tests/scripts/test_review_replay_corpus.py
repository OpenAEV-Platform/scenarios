"""The review replay corpus holds, for each reviewed pull request of the bot, the entry as it was
first pushed, the entry as merged, and the maintainers' reasons, each mapped to a candidate rule.

These tests check the shape of what ``scripts/review_replay_corpus.py`` wrote, so a hand edit or a
half-finished regeneration is found, and the helpers that read the reviews. Nothing here calls
GitHub.
"""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

_ROOT = Path(__file__).parents[2]
_CORPUS = _ROOT / "tests" / "data" / "review-replay"
_RULES = {
    "target-declared",
    "version-stated",
    "placeholder",
    "outcome-promise",
    "internal-term",
    "cut-text",
    "other",
}
_STATES = {"merged", "open", "closed"}
_REVIEWERS = {"laugiov", "Seb-MIGUEL", "RomuDeuxfois"}
_MAX_QUOTE = 200


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "review_replay_corpus", _ROOT / "scripts" / "review_replay_corpus.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # the script's dataclasses look their module up
    spec.loader.exec_module(module)
    return module


corpus = _module()
_DIRECTORIES = sorted(_CORPUS.glob("pr-*"), key=lambda path: int(path.name.removeprefix("pr-")))


def _load(directory: Path) -> dict[str, Any]:
    loaded = yaml.safe_load((directory / "reasons.yaml").read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def test_the_corpus_is_not_empty() -> None:
    assert _DIRECTORIES


def test_the_script_and_the_tests_name_the_same_rules() -> None:
    assert corpus.RULES == _RULES


@pytest.mark.parametrize("directory", _DIRECTORIES, ids=lambda path: path.name)
class TestPullRequestDirectory:
    def test_the_reasons_file_describes_the_pull_request(self, directory: Path) -> None:
        document = _load(directory)

        assert document["pull_request"] == int(directory.name.removeprefix("pr-"))
        assert document["state"] in _STATES
        assert str(document["entry"]).startswith("scenarios/")
        assert isinstance(document["first_commit"], str)
        assert (document["state"] == "merged") == ("merge_commit" in document)
        assert isinstance(document["reasons"], list)

    def test_every_reason_has_a_reviewer_a_known_rule_and_a_short_quote(
        self, directory: Path
    ) -> None:
        for reason in _load(directory)["reasons"]:
            assert reason["reviewer"] in _REVIEWERS
            assert reason["rule"] in _RULES
            assert 0 < len(reason["quote"]) <= _MAX_QUOTE
            assert reason["source"] in {"review", "review_comment"}
            assert isinstance(reason["commit"], str)
            assert str(reason["url"]).startswith("https://github.com/")

    def test_the_first_version_and_the_merged_one_are_there(self, directory: Path) -> None:
        document = _load(directory)

        for version, present in (("first", True), ("merged", document["state"] == "merged")):
            files = sorted((directory / version).glob("*")) if present else []
            assert (directory / version).is_dir() == present
            assert (not present) or {"scenario.yaml", "scenario.json"} <= {
                f.name.removesuffix(".gz") for f in files
            }

    def test_the_directory_holds_nothing_else(self, directory: Path) -> None:
        assert {path.name for path in directory.iterdir()} <= {"first", "merged", "reasons.yaml"}


def test_a_quote_is_found_whatever_the_line_breaks_of_the_review() -> None:
    texts = [corpus.Text("laugiov", "review", "Please add\na `targets` entry.\n", "abc", "u")]

    assert corpus.find_text(texts, "Please add a `targets` entry.") is texts[0]


def test_a_quote_that_no_review_holds_is_refused() -> None:
    texts = [corpus.Text("laugiov", "review", "Please add a target.", "abc", "u")]

    with pytest.raises(corpus.CorpusError, match="no maintainer text"):
        corpus.find_text(texts, "Please add a version.")


def test_a_quote_longer_than_the_limit_is_refused() -> None:
    texts = [corpus.Text("laugiov", "review", "x" * 300, "abc", "u")]

    with pytest.raises(corpus.CorpusError, match="at most"):
        corpus.find_text(texts, "x" * 201)


def test_a_review_text_that_is_neither_classified_nor_set_aside_is_refused() -> None:
    texts = [
        corpus.Text("laugiov", "review", "Add a target.", "abc", "u1"),
        corpus.Text("laugiov", "review", "Fix the version.", "abc", "u2"),
        corpus.Text("laugiov", "review", "Looks good.", "abc", "u3", approval=True),
    ]
    decided = corpus.Classification(reasons=[("target-declared", "Add a target.")])

    with pytest.raises(corpus.CorpusError, match="u2"):
        corpus.build_reasons(1, texts, decided)

    decided.ignored.append(("Fix the version.", "a duplicate"))
    reasons = corpus.build_reasons(1, texts, decided)

    assert [(r["rule"], r["url"]) for r in reasons] == [("target-declared", "u1")]
