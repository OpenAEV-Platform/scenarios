# Review replay corpus

The pull requests the bot account `Filigran-Automation` opened to add CVE scenario entries, and
what the maintainers (`laugiov`, `Seb-MIGUEL`, `RomuDeuxfois`) said about them. It is the data the
candidate mechanical checks of `scenario-tools validate` are measured on: run a check on the
entry as first pushed, and see whether it finds what a reviewer asked to change; run it on the
entry as merged, and see that it stays quiet.

The 24 catalogue entries in `scenarios/` are the negatives: their content was approved, they are
used as they are and are not copied here.

## Layout

```
tests/data/review-replay/
  classification.yaml     what a person decided: the rule of each reason (the script's input)
  pr-<number>/
    first/                the entry's files as the bot first pushed them
    merged/               the entry's files at the merge commit (merged pull requests only)
    reasons.yaml          the pull request, its state, its entry and the maintainers' reasons
```

`reasons.yaml`:

| Key | Meaning |
|---|---|
| `pull_request` | The number |
| `state` | `merged`, `open` or `closed` |
| `entry` | The entry directory, `scenarios/<domain>/<slug>` |
| `first_commit` | The first commit of the pull request whose tree holds the entry |
| `merge_commit` | The merge commit (merged only) |
| `reasons` | A list of `reviewer`, `rule`, `quote`, `source`, `commit`, `url` |

A reason's `quote` is a verbatim excerpt (white space aside, at most 200 characters) of a review
or a review comment. `source` is `review` or `review_comment`, `commit` the commit the review was
made on, `url` its link. A pull request approved without a reason has `reasons: []`.

The rules, one of:

* `target-declared`: a manual target of a Nuclei inject that the entry's `targets` do not declare;
* `version-stated`: an OpenAEV version stated in the text that differs from `requires.openaev`;
* `placeholder`: a placeholder left in the text;
* `outcome-promise`: a promise of a score or a detection outcome;
* `internal-term`: an internal or private term in public content, judged only from what the
  reviewers said;
* `cut-text`: a description or text cut short;
* `other`: a reason none of them covers, for example a wrong security claim.

## How it was built

`scripts/review_replay_corpus.py` rebuilds everything from GitHub (read-only `gh api`, signed in
to `gh`), from the repository's root:

```sh
uv run python scripts/review_replay_corpus.py
```

It runs, for the repository `OpenAEV-Platform/scenarios`:

```sh
gh pr list -R OpenAEV-Platform/scenarios --author Filigran-Automation --state all --limit 500 \
  --json number,state,headRefName,mergedAt
gh api --paginate --slurp repos/OpenAEV-Platform/scenarios/pulls/<n>/reviews
gh api --paginate --slurp repos/OpenAEV-Platform/scenarios/pulls/<n>/comments
gh api --paginate --slurp repos/OpenAEV-Platform/scenarios/pulls/<n>/files
gh api --paginate --slurp repos/OpenAEV-Platform/scenarios/pulls/<n>/commits
gh api repos/OpenAEV-Platform/scenarios/pulls/<n>
gh api repos/OpenAEV-Platform/scenarios/contents/<entry>?ref=<sha>
gh api -H "Accept: application/vnd.github.raw" repos/OpenAEV-Platform/scenarios/contents/<path>?ref=<sha>
```

* A pull request is kept when a maintainer left a review with a body, or a review comment.
  Copilot and bots are ignored.
* The entry is the one directory under `scenarios/` the pull request adds. A pull request that
  adds none is skipped (#441: only a staged export, no entry yet).
* `first/` is the entry at the first commit of the pull request whose tree holds it. The bot first
  stages an export and a request; the entry itself is written by the next commit of the release
  bot on the bot's behalf (or by the bot, for #336).
* `merged/` is the entry at `merge_commit_sha`.
* Reasons come from `classification.yaml`: each reason names a rule and a verbatim excerpt. The
  script finds the excerpt in the maintainers' texts and takes the reviewer, the commit and the
  link from there, and stops if an excerpt is missing or if a review text is neither classified
  nor set aside (`ignored`, with a why). Approvals are not reasons.

## Counts

* 32 reviewed pull requests, 31 kept (1 skipped: #441).
* 19 merged, 11 open, 1 closed.
* 4 approved at once with no reason (#355, #357, #378, #380): their `first/` and `merged/` are
  positives for what a check must not flag, with the catalogue.
* 89 reasons over 27 pull requests: `other` 29, `target-declared` 23, `version-stated` 22,
  `outcome-promise` 8, `placeholder` 6, `internal-term` 1, `cut-text` 0.

| Pull request | State | Rules |
|---|---|---|
| 336 | closed | `other` |
| 353 | merged | `other`, `placeholder`, `target-declared`, `version-stated` |
| 355 | merged | none (approved) |
| 357 | merged | none (approved) |
| 378 | merged | none (approved) |
| 380 | merged | none (approved) |
| 386 | merged | `target-declared`, `version-stated` |
| 388 | merged | `outcome-promise`, `target-declared`, `version-stated` |
| 390 | merged | `other`, `target-declared` |
| 392 | merged | `other`, `target-declared` |
| 394 | open | `other`, `target-declared`, `version-stated` |
| 397 | merged | `target-declared`, `version-stated` |
| 399 | merged | `other`, `target-declared`, `version-stated` |
| 401 | open | `other` |
| 403 | merged | `placeholder`, `target-declared`, `version-stated` |
| 405 | merged | `outcome-promise`, `target-declared`, `version-stated` |
| 407 | merged | `other`, `target-declared`, `version-stated` |
| 409 | merged | `outcome-promise`, `target-declared`, `version-stated` |
| 411 | merged | `outcome-promise`, `placeholder`, `target-declared`, `version-stated` |
| 413 | merged | `target-declared`, `version-stated` |
| 415 | merged | `target-declared`, `version-stated` |
| 417 | merged | `other`, `target-declared`, `version-stated` |
| 419 | open | `other`, `target-declared`, `version-stated` |
| 424 | open | `other`, `target-declared`, `version-stated` |
| 426 | open | `other`, `outcome-promise`, `target-declared`, `version-stated` |
| 428 | open | `outcome-promise`, `placeholder`, `target-declared`, `version-stated` |
| 430 | open | `outcome-promise`, `target-declared` |
| 432 | open | `outcome-promise`, `placeholder`, `target-declared`, `version-stated` |
| 434 | open | `other`, `placeholder`, `version-stated` |
| 437 | open | `other`, `version-stated` |
| 439 | open | `internal-term`, `other`, `version-stated` |
## Limits to know

* A review is made on the commit the reviewer saw, which is not always `first_commit`. For
  #336 (the review came after maintainer fixes), #353 (the entry was exported again before the
  review) and #428, compare `reasons[].commit` with `first_commit`; `first/` may not show
  everything the reviewer saw. Reasons raised on a later export of the same entry (#394) are
  regressions of that export, and `first/` may not hold them.
* Many reasons were first raised by Copilot and adopted by a maintainer in a reply (for example
  Seb-MIGUEL's replies on #353). They are kept when the maintainer's text is the only one stating
  the point; replies that only confirm a fix of a point already listed are `ignored`.
* The reasons that need a check of the platform's behaviour (a wrong security claim, a wrong tag)
  are `other` on purpose: they are what the six rules do not cover.
* `internal-term` has a single case (a build note in a payload name, #439) and `cut-text` none:
  neither can be measured for recall on this corpus.
* #336's first `scenario.json` is not JSON: the bot pushed the platform export, a zip archive,
  under that name. A file that is not UTF-8 text is stored gzipped with `.gz` appended
  (`first/scenario.json.gz`; `gunzip` restores the bytes), so that it stays byte for byte what the
  bot pushed and the repository's hidden-character test does not read it as text.
* The entries are copied as the pull requests held them, and may hold characters or wording the
  repository's own style avoids; they are data, not content to edit.

## Private terms

Some first versions held an internal term the hygiene test refuses. The script replaces each with
`[internal term]`, and writes nothing unless the private list is given
(`SCENARIOS_HYGIENE_TERMS_FILE`, as for the hygiene test).

