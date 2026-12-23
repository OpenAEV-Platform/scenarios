# Auto-merge

The agent opens a pull request for each new CVE scenario. Most of them are the same kind of
entry: one Nuclei template, pinned to a commit, run against a target the user names. Auto-merge
merges those without a person, when nothing in them needs one, so that they reach the
platforms in minutes. Everything else waits for a code owner, as before.

**Status:** the check, the workflow and the release's approval of an auto-merged scenario
are in place, and the switch is off. It is turned on by a pull request, once what
[Before it is turned on](#before-it-is-turned-on) lists is done.

## What is merged without a person

A pull request is merged only when every condition holds. `scenario-tools auto-merge-check`
says which do not, each with its code (`AUT-*`, in [`findings.md`](findings.md#auto-merge-aut)):

- **It is the agent's own:** open, opened by its account, from a `scenario-publish/` branch of
  this repository into `main`, and every commit is by the agent or the publish app, verified
  by GitHub.
- **Nobody objected:** no review, comment or review comment by any account but the agent, the
  publish app, the release app and GitHub Actions, and no `hold` label. A person who writes in
  the pull request keeps it for a code owner, and so does another bot, such as a review bot.
- **It adds one new entry** under `scenarios/vulnerabilities/`, named as a slug: its four files,
  regular files, and nothing else. An update, a payload or any other file goes to a person.
- **It runs Nuclei only:** each inject is a Nuclei templates scan of a template fetched from a
  link, which `POL-012` requires to be an allowed repository at a commit, and none is a
  workflow's step.
- **`validate` reports nothing,** information included. In particular, the text never claims
  the test is harmless, nor says what it does not do to its target (`POL-017`).

The check runs with the tools and rules of the default branch, never the pull request's: the
entry's files are read through GitHub's API as data. Its files and commits are read at the pull
request's last commit, as GitHub compares it with `main`, and the merge names that commit: a
push while the check runs is never merged unchecked.

The command exits 0 when it wrote a verdict. It exits 3 when GitHub's answer cannot be used, for
example a pull request whose branch moved during the check: no verdict is written, and the
workflow skips that pull request until its next run.

## Why the text decides

A scenario runs against the user's own systems. The harm to avoid is a scenario published as
harmless that changes its target. No check can prove a test leaves its target as it was: a plain
request can exploit a server. What the reviews show is that every text found wrong about what a
test does claimed it was harmless. So an auto-merged scenario makes no such claim: it says what
it sends and what it does on a vulnerable target, and the user decides where to run it.

`POL-017` catches a text that drifts into such a claim, not one written to slip past it. What
a test may send is held by other rules: `POL-012` allows only templates of known repositories,
pinned to a commit, and the inject must be a Nuclei scan of such a template.

## How it runs

The Auto-merge workflow runs every ten minutes, from the default branch only.

1. It reads `policy/data/auto-merge.yaml`. Off, it does nothing.
2. For each open pull request of the agent, it runs `auto-merge-check`.
   A pull request it cannot judge gets no verdict and is skipped; the others are judged.
3. An eligible draft is marked ready, which runs the checks again. On a later run, if it is
   still eligible on the same commit, still targets `main`, is not labelled `hold`, and every
   check passed, the required ones among them, it is merged, with that commit named so that
   nothing pushed since is merged. A pull request that cannot be merged is said in the run's
   summary, and the others are still merged. The squash commit
   has a fixed title: none of the pull request's text reaches `main`'s history.

It merges as the release app, whose key only the default branch's workflows can use, and reads
the checks with the workflow's own token. The
release then publishes the scenario with the switch's `owner` as its approver.

## Pause, stop, and a wrong scenario

- **Pause at once:** disable the Auto-merge workflow in the Actions tab.
- **Stop:** a pull request sets `enabled: false`.
- **Keep one pull request for a person:** comment on it, or label it `hold`.
- **A wrong scenario was merged:** withdraw it with a new version (see
  [`runbook.md`](runbook.md)), pause auto-merge, and fix the cause before turning it on again.

## Before it is turned on

- The release app may write pull requests (`pull_requests: write`), to mark one ready and merge
  it.
- The organisation's ruleset lets the release app merge without a code owner's approval. The
  workflow then requires the checks itself, since a ruleset's bypass skips them too.
- Only the agent and the publish app may push to `scenario-publish/` branches, through a
  ruleset on them. `AUT-002` reads who wrote each commit as GitHub resolves it, which another
  writer of the repository could imitate on such a branch.
