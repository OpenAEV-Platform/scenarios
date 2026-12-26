"""Rebuild the review replay corpus from GitHub.

The corpus holds, for every pull request the bot account opened that a maintainer reviewed, the
entry as the bot first pushed it, the entry as merged, and the reasons the maintainers gave, each
mapped to one candidate rule (see ``tests/data/review-replay/README.md``). It is the data the
candidate checks of ``scenario-tools validate`` are measured on.

What comes from GitHub, through ``gh api`` (read-only): the pull requests, their reviews, review
comments, commits and files, and the entry's files at a commit. What a person decided is
``tests/data/review-replay/classification.yaml``: for each pull request, the rule of each reason,
by a verbatim excerpt of the review text. This script finds the excerpt in the reviews, so the
quote, the reviewer and the commit of a reason are never typed twice, and it stops when an excerpt
is not found or when a review text is neither classified nor set aside with a reason.

Run it from the repository's root, signed in to ``gh``::

    uv run python scripts/review_replay_corpus.py

It rewrites every ``pr-<number>/`` directory of the corpus.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

REPO = "OpenAEV-Platform/scenarios"
BOT = "Filigran-Automation"
MAINTAINERS = frozenset({"laugiov", "Seb-MIGUEL", "RomuDeuxfois"})
RULES = frozenset(
    {
        "target-declared",
        "version-stated",
        "placeholder",
        "outcome-promise",
        "internal-term",
        "cut-text",
        "other",
    }
)
MAX_QUOTE = 200
_ATTEMPTS = 6
_ENTRY = re.compile(r"^(scenarios/[^/]+/[^/]+)/")
_SPACES = re.compile(r"\s+")
_DEFAULT_OUT = Path("tests/data/review-replay")


class CorpusError(Exception):
    """The corpus cannot be built as the classification describes it."""


class NotFoundError(CorpusError):
    """GitHub answered 404: the path does not exist at that commit."""


REDACTED = "[internal term]"


def _gh(*args: str) -> bytes:
    """One ``gh`` call, repeated when GitHub answers that no server is available."""
    for attempt in range(1, _ATTEMPTS + 1):
        done = subprocess.run(["gh", *args], capture_output=True, check=False)
        if done.returncode == 0:
            return done.stdout
        if b"HTTP 404" in done.stderr:
            raise NotFoundError(f"gh {' '.join(args)}: not found")
        if attempt == _ATTEMPTS:
            raise CorpusError(f"gh {' '.join(args)}: {done.stderr.decode(errors='replace')}")
        time.sleep(2 * attempt)
    raise AssertionError("unreachable")  # pragma: no cover


def _api_list(path: str) -> list[dict[str, Any]]:
    """Every item of a paginated list endpoint."""
    pages = json.loads(_gh("api", "--paginate", "--slurp", path))
    return [item for page in pages for item in page]


def _api_object(path: str) -> dict[str, Any]:
    loaded = json.loads(_gh("api", path))
    if not isinstance(loaded, dict):
        raise CorpusError(f"{path}: not an object")
    return loaded


def normalise(text: str) -> str:
    """The text with every run of white space (line breaks included) made one space."""
    return _SPACES.sub(" ", text).strip()


@dataclass(frozen=True)
class Text:
    """What a maintainer wrote in a review or in a review comment."""

    reviewer: str
    source: str  # "review" or "review_comment"
    body: str
    commit: str
    url: str
    approval: bool = False


@dataclass
class Classification:
    """What a person decided for one pull request."""

    reasons: list[tuple[str, str]] = field(default_factory=list)  # (rule, quote)
    ignored: list[tuple[str, str]] = field(default_factory=list)  # (quote, why)


def load_classification(path: Path) -> dict[int, Classification]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    result: dict[int, Classification] = {}
    for number, entry in raw.items():
        item = Classification()
        for reason in entry.get("reasons", []):
            if reason["rule"] not in RULES:
                raise CorpusError(f"#{number}: unknown rule {reason['rule']!r}")
            item.reasons.append((reason["rule"], normalise(reason["quote"])))
        for ignored in entry.get("ignored", []):
            item.ignored.append((normalise(ignored["quote"]), ignored["why"]))
        result[int(number)] = item
    return result


def find_text(texts: list[Text], quote: str) -> Text:
    """The text a quote is taken from: the first one that holds it, spaces aside."""
    if not 0 < len(quote) <= MAX_QUOTE:
        raise CorpusError(f"a quote is {len(quote)} characters long, at most {MAX_QUOTE}: {quote}")
    for text in texts:
        if quote in normalise(text.body):
            return text
    raise CorpusError(f"no maintainer text holds the quote: {quote}")


def build_reasons(
    number: int, texts: list[Text], classification: Classification
) -> list[dict[str, str]]:
    """The reasons of one pull request, checked against its texts.

    Every text that is not an approval is covered by a reason or set aside with a why; the
    approvals say no more than yes.
    """
    covered: set[Text] = set()
    reasons = []
    for rule, quote in classification.reasons:
        text = find_text(texts, quote)
        covered.add(text)
        reasons.append(
            {
                "reviewer": text.reviewer,
                "rule": rule,
                "quote": quote,
                "source": text.source,
                "commit": text.commit,
                "url": text.url,
            }
        )
    for quote, _why in classification.ignored:
        covered.add(find_text(texts, quote))
    loose = [text.url for text in texts if not text.approval and text not in covered]
    if loose:
        raise CorpusError(f"#{number}: not classified, not set aside: {', '.join(loose)}")
    return reasons


def maintainer_texts(number: int) -> list[Text]:
    """Every review with a body and every review comment of the three maintainers."""
    base = f"repos/{REPO}/pulls/{number}"
    texts = [
        Text(
            review["user"]["login"],
            "review",
            review["body"],
            review["commit_id"],
            review["html_url"],
            approval=review["state"] == "APPROVED",
        )
        for review in _api_list(f"{base}/reviews")
        if review["user"]["login"] in MAINTAINERS and review["body"].strip()
    ]
    texts += [
        Text(
            comment["user"]["login"],
            "review_comment",
            comment["body"],
            comment["commit_id"],
            comment["html_url"],
        )
        for comment in _api_list(f"{base}/comments")
        if comment["user"]["login"] in MAINTAINERS
    ]
    return texts


def has_maintainer_review(number: int) -> bool:
    """Whether a maintainer reviewed the pull request: a review with a body, or a comment."""
    base = f"repos/{REPO}/pulls/{number}"
    reviews = _api_list(f"{base}/reviews")
    if any(r["user"]["login"] in MAINTAINERS and r["body"].strip() for r in reviews):
        return True
    return any(c["user"]["login"] in MAINTAINERS for c in _api_list(f"{base}/comments"))


def entry_of(number: int) -> str | None:
    """The entry directory the pull request adds, or ``None`` when it adds none."""
    files = _api_list(f"repos/{REPO}/pulls/{number}/files")
    entries = {m.group(1) for f in files if (m := _ENTRY.match(f["filename"]))}
    if len(entries) > 1:
        raise CorpusError(f"#{number} touches several entries: {sorted(entries)}")
    return next(iter(entries), None)


def entry_files(entry: str, ref: str) -> dict[str, bytes] | None:
    """The files of an entry at a commit, by their path under the entry, or ``None`` if absent."""
    try:
        listing = json.loads(_gh("api", f"repos/{REPO}/contents/{entry}?ref={ref}"))
    except NotFoundError:
        return None
    files: dict[str, bytes] = {}
    for item in listing:
        relative = item["path"].removeprefix(f"{entry}/")
        if item["type"] == "file":
            files[relative] = _gh(
                "api",
                "-H",
                "Accept: application/vnd.github.raw",
                f"repos/{REPO}/contents/{item['path']}?ref={ref}",
            )
        elif item["type"] == "dir":
            for name, data in (entry_files(item["path"], ref) or {}).items():
                files[f"{relative}/{name}"] = data
    return files


def first_entry_commit(number: int, entry: str) -> tuple[str, dict[str, bytes]]:
    """The first commit of the pull request whose tree holds the entry, and the entry there.

    The bot first stages an export and a request; the entry is written by the next commit of the
    release bot on the bot's behalf. Either way, the first commit that holds the entry is the entry
    as the bot first pushed it.
    """
    for commit in _api_list(f"repos/{REPO}/pulls/{number}/commits"):
        files = entry_files(entry, commit["sha"])
        if files:
            return commit["sha"], files
    raise CorpusError(f"#{number}: no commit holds {entry}")


def private_terms() -> re.Pattern[str]:
    """The private terms the hygiene test refuses, from ``SCENARIOS_HYGIENE_TERMS`` or the file
    ``SCENARIOS_HYGIENE_TERMS_FILE`` names: the bot's first versions sometimes held one, and
    none may enter the repository. Without them, nothing is written."""
    text = os.environ.get("SCENARIOS_HYGIENE_TERMS", "")
    if not text.strip() and (path := os.environ.get("SCENARIOS_HYGIENE_TERMS_FILE")):
        text = Path(path).read_text(encoding="utf-8")
    terms = [line.strip() for line in text.splitlines()]
    terms = [term for term in terms if term and not term.startswith("#")]
    if not terms:
        raise CorpusError("give the private terms (SCENARIOS_HYGIENE_TERMS_FILE): none is copied")
    return re.compile("|".join(f"(?:{term})" for term in terms), re.IGNORECASE)


def redacted(text: str, terms: re.Pattern[str]) -> str:
    """``text`` with each private term replaced."""
    return terms.sub(REDACTED, text)


def write_files(directory: Path, files: dict[str, bytes], terms: re.Pattern[str]) -> None:
    """Write the files; one that is not UTF-8 text is stored gzipped, ``.gz`` appended.

    The bot once pushed a platform export (a zip archive) under the name ``scenario.json``: kept as
    it was, its bytes would be a binary file that looks like text. ``gunzip`` restores them.
    """
    for name, data in files.items():
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = redacted(data.decode("utf-8"), terms).encode("utf-8")
        except UnicodeDecodeError:
            target = target.with_name(f"{target.name}.gz")
            data = gzip.compress(data, mtime=0)
        target.write_bytes(data)


def build_pull_request(
    out: Path, pr: dict[str, Any], classification: Classification | None, terms: re.Pattern[str]
) -> dict[str, Any] | None:
    """Write one pull request's directory; ``None`` when it has no entry to replay."""
    number = pr["number"]
    entry = entry_of(number)
    if entry is None:
        return None
    if classification is None:
        raise CorpusError(f"#{number}: no classification, add it to classification.yaml")
    state = "merged" if pr["mergedAt"] else pr["state"].lower()
    texts = maintainer_texts(number)
    reasons = build_reasons(number, texts, classification)

    first_sha, first = first_entry_commit(number, entry)
    directory = out / f"pr-{number}"
    write_files(directory / "first", first, terms)
    document: dict[str, Any] = {
        "pull_request": number,
        "state": state,
        "entry": entry,
        "first_commit": first_sha,
    }
    if state == "merged":
        merge_sha = _api_object(f"repos/{REPO}/pulls/{number}")["merge_commit_sha"]
        merged = entry_files(entry, merge_sha)
        if not merged:
            raise CorpusError(f"#{number}: the merge commit holds no {entry}")
        write_files(directory / "merged", merged, terms)
        document["merge_commit"] = merge_sha
    document["reasons"] = reasons
    (directory / "reasons.yaml").write_text(
        redacted(yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=100), terms),
        encoding="utf-8",
    )
    return document


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=_DEFAULT_OUT)
    parser.add_argument("--classification", type=Path, default=None)
    args = parser.parse_args(argv)
    out: Path = args.out
    classes = load_classification(args.classification or out / "classification.yaml")
    terms = private_terms()

    listing = json.loads(
        _gh(
            "pr",
            "list",
            "-R",
            REPO,
            "--author",
            BOT,
            "--state",
            "all",
            "--limit",
            "500",
            "--json",
            "number,state,headRefName,mergedAt",
        )
    )
    reviewed = [
        pr
        for pr in sorted(listing, key=lambda p: p["number"])
        if has_maintainer_review(pr["number"])
    ]

    for stale in out.glob("pr-*"):
        shutil.rmtree(stale)
    built, skipped = [], []
    for pr in reviewed:
        document = build_pull_request(out, pr, classes.get(pr["number"]), terms)
        (built if document else skipped).append(pr["number"])
        print(f"#{pr['number']}: {'built' if document else 'skipped, no entry'}")

    unknown = sorted(set(classes) - set(built))
    if unknown:
        raise CorpusError(f"classified but not built: {unknown}")
    print(f"{len(built)} built, {len(skipped)} skipped ({skipped})")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CorpusError as error:
        sys.exit(f"review_replay_corpus: {error}")
