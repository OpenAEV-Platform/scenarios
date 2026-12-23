# Releases

A release of the catalogue is every entry's import archive, the file of every payload version of
`payloads/`, and a manifest that lists them, with the hash of each, so that a platform can check
what it imports. This page is for the
maintainers who build releases; what a platform checks of a release is in
[`consumers.md`](consumers.md). Releases are published as GitHub releases of this repository,
named `MAJOR.YYMMDD.N` as the other OpenAEV products name theirs, each channel's pointer on the
`channels` branch. The major is the manifest's `schema_version`, `YYMMDD` the day of the release
in UTC, and `N` its rank that day, from 0: `1.261030.0`, then `1.261030.1`. The first releases,
up to `2026.10.29.2`, keep their names, `YYYY.MM.DD.N` with `N` from 1, and come before every
name of the new form.

## How a release is built

The **Release** workflow (`.github/workflows/release.yml`) is run by hand, from the Actions
tab, for a channel (`edge` for now; `stable` comes with promotion). It stops unless it runs on
the head of the default branch, whose changes were reviewed. Who starts it approves the release.

It also runs on each push to the default branch, and a first job, `scenario-tools
release-gate`, decides whether that run publishes on `edge`. It does only when:

- `policy/data/release-automation.yaml` says `enabled: true`, a file changed through a
  reviewed pull request like any policy;
- the commit is still the head of the default branch (a later push has its own run);
- `scenarios/` or `payloads/` changed since the commit the channel's release was built from.

Otherwise the run ends green, publishing nothing, and its summary says why: `switched-off`,
`superseded` or `no-change`. When it publishes, the release's `release_mode` is `automatic` and
its approver is the one who merged: merging a scenario approves its publication. A merge by
the release app while auto-merge is on is approved by the owner its switch names
([`auto-merge.md`](auto-merge.md)). A merge by anyone else who is not a code owner, a bot
included, fails the run (`REL-006`): what it merged is
released by the next run a code owner starts by hand or by merging, and each new scenario still
needs its own valid approval. A run started by hand is `manual`, approved by who started it.

In both modes, `build --new-approvals-required` refuses a new scenario version without a valid
approval (`REL-004`); in automatic mode, `build --hold-new-payloads` also leaves a new payload
version for a release started by hand (`REL-005`). A failed automatic run opens one issue,
labelled `release-alert` and assigned to Laurent, Romuald and Sébastien (`laugiov`,
`RomuDeuxfois`, `Seb-MIGUEL`), or comments on the one open; a run whose commit is no longer the
head opens none, since the run for the head releases it. Pause: disable the Release workflow in
the Actions tab. Stop: a pull request sets `enabled: false`. Before switching it on,
`scenario-tools approvals --pending` lists what it would hold back, as
[`runbook.md`](runbook.md#the-automatic-release) shows. One run waits at a time, and a
newer one replaces it: a run started by hand while a release runs can be replaced by the next
push's run, without an alert; start it again.

0. **The previous release.** The channel's pointer is read on the `channels` branch, and the
   manifest of the release it names is downloaded; `scenario-tools channel previous` checks that
   the pointer names that manifest. With no pointer, it is the first release, only while the
   repository has none; otherwise the workflow stops.

1. **Approvals.** `scenario-tools approvals` finds, for each entry, the pull request merged into
   the default branch as the last commit that changed it, and those who approved what it merged:
   an approval of its last commit, that no later request for changes or dismissal of theirs
   withdrew, by an active member of the code owners' team (`scenarios-maintainers`, the team
   `CODEOWNERS` names) who wrote or committed none of the pull request's commits. Neither a bot,
   the pull request's author nor the agent's account approves. A pull request with a commit
   GitHub has not verified, or of an address no account holds, has no approver: who wrote it
   cannot be told. One with 250 commits or more, the most GitHub lists, stops the run. The team
   is asked at the release, not at the review, and a team the token cannot read stops the run.
   The role GitHub shows a reviewer is not asked: it shows a private member of the organisation
   as a contributor. The approvals name the commit they were collected at. It is the only job
   that reads more than the code: the pull requests, their reviews and their commits, read only.
   It also gives each entry its origin: it finds the pull request merged as the first commit
   that changed the entry, and asks GitHub whether its author is a member of the organisation
   (`filigran`) or not (`community`, with the author as the `contributor`). Most members are
   private, and `GITHUB_TOKEN` cannot read them: it asks with a token of the release app that
   can only read the organisation's members, and asks the code owners' team with it too. Any
   answer but "member" or "not a member" stops the run: an origin, or an approval, is never
   guessed.
2. **Two builds.** `scenario-tools build` runs on two runners, each from its own checkout of the
   commit, with those approvals; it refuses approvals collected at another commit. It runs the
   checks of `validate-payloads` on the catalogue first, then lists every payload version with
   its file, used by a scenario or not; against the previous release, a payload version it
   published with another content or file, or that the catalogue no longer holds, is `VER-021`.
3. **Comparison.** The two releases must be the same bytes, file for file.
4. **Verification.** `scenario-tools verify <manifest> --schemas schemas` checks the release as its
   consumers will: each archive against the manifest, by its size and its SHA-256; safe extraction,
   and nothing in an archive, or in its scenario's parts, but what `build` writes; each payload an
   archive embeds, inside an inject's contract and listed with the canonical hash its content has;
   one hash for each payload ID at each version across the release, the versions of a payload
   sharing its ID; each payload file against
   the manifest, by its bytes, its content hash and its ID, and every reference of a scenario to
   a listed version; and nothing beside the archives and payload files, but the manifest
   verified, that the manifest does not list. `--archives` gives another
   directory for the archives, and `--approved` also requires the release approver, once the
   release is approved.

5. **Publication.** The one job allowed to write approves the release with the login of who
   started the run (`scenario-tools approve`, which also names the mode, `manual`), verifies it again as approved
   (`verify --approved`), writes the channel's next pointer (`scenario-tools channel pointer`,
   refused unless it moves the channel forward), publishes the release, refused when its tag
   exists, reads it back and checks it against that pointer and as its consumers will, and then
   moves the channel to it, refused if the pointer changed since the run read it. Both the
   release and the move use a token of the release app: the organisation's tag rule lets that
   app create the release's tag, which the workflow's own token cannot. The run's summary
   names the release and each scenario whose last change was merged without approval.

The two builds are kept as the run's artifacts for seven days. Published releases are immutable
on GitHub. The publication runs in the `release` environment, which only the default branch can
deploy to and which keeps the key of the release app, a GitHub App installed on this repository
only. The rule on `channels` lets that app alone update it, so only a run of the reviewed
workflow moves a pointer. The app also holds the organisation permission **Members: read**,
which an organisation owner grants, for the approvals job to tell the origin of each entry; that
job runs in the same environment. The environment asks for no reviewer: starting the run stands for the
approval.

**What it assumes.** A change of the catalogue goes through a pull request that is squash-merged:
the last commit that changed an entry is then the one the pull request was merged as. An entry
last changed by a commit pushed straight to the default branch, or merged another way, stops
the workflow, and no list can admit it: change the entry again through a reviewed pull request.
A pull request or a review whose account was deleted cannot be read as approved: it stops the
workflow, naming the pull request; change the entry again through a reviewed pull request. The
same holds for the first commit that changed an entry, which gives its origin. To run
`approvals` by hand, `GITHUB_TOKEN` must hold a token that can read the pull requests,
`MEMBERS_TOKEN` one that can read the organisation's private members, and the checkout its whole
history.

## What `build` checks

- The checkout has no uncommitted change under `scenarios/`, `payloads/`, `policy/` and `schemas/`. The
  release is dated by the commit's time, so two builds of one commit give the same bytes.
- Every directory two levels under `scenarios/` is an entry, and each passes `validate` and the
  archive's checks.
- With `--new-approvals-required`, an entry whose version no release holds yet and whose last
  pull request has no valid approval stops the release (`REL-004`); an entry already released is
  not judged again, and the list of pull requests merged before review does not exempt a new
  version. With `--hold-new-payloads`, a payload version the previous release does not list
  stops the release (`REL-005`) until a maintainer starts one by hand.
- Each entry's last pull request is named with its approvers. A pull request of the agent that
  the release app merged while auto-merge is on is approved automatically: no approver, its
  mode `automatic`, never said and never held back. One with no approver otherwise is said
  (`REL-002`, information) and still released, with an empty list of approvers; one listed in
  `policy/data/merged-before-review.yaml` is not said. That list holds the pull requests merged
  before reviews were required, each with why; it is reviewed as any change of the rules is.
- Against the previous release of the channel: a released version never changes, neither its
  archive nor what the manifest says of it (`VER-020`); a version never decreases (`VER-002`);
  and a released scenario stays in the catalogue (`REL-003`).

The findings are described in [`findings.md`](findings.md).

## Channels

Every release is published on the `edge` channel; one recommended to everyone is promoted to
`stable`, with the same archives. Each channel has a pointer, `edge.json` or `stable.json`,
which [`schemas/channel.schema.json`](../schemas/channel.schema.json) describes: the channel's
release, by its name, and the SHA-256 of that release's manifest. A consumer reads the pointer,
then the manifest of the release it names, and checks that it has that hash, that repository,
that channel and that name. The releases themselves never change, and a channel moves to a later
release, never back: publishing the same release again leaves it as it is, and a channel is
never rolled back, a later release is published instead. The release workflow writes the pointers
on the `channels` branch: `scenario-tools channel previous` checks that a pointer names a given
manifest, and `scenario-tools channel pointer` writes the pointer to an approved release, refused
unless it moves the channel forward.

## When the format changes

The manifest and the pointers each carry a `schema_version`, 1 today. Collectors and platforms are
installed at customers and upgraded later than the repository changes, so a release keeps to what
an installed reader understands:

- **Within a format, fields are only added.** A later release may add a field to the manifest or
  to a pointer, never rename or remove one, nor change what one means. Readers ignore the fields
  they do not know, so an installed collector keeps syncing.
- **A field a reader must understand to stay safe is a break.** If ignoring it would let a reader
  accept what it should refuse (a revocation, an expiry, a minimum reader version, a signature),
  it is not added: it comes with a new `schema_version`.
- **A break is published beside the old format.** A new format has a pointer of its own on the
  `channels` branch, and the pointer of format 1 keeps moving to releases in format 1 while readers
  upgrade. Readers refuse a `schema_version` they do not read, so none reads a new format as the
  old one. Its releases carry the new `schema_version` as their major: `2.YYMMDD.N`.

The schemas in [`schemas/`](../schemas) stay closed: they describe exactly what the checkout
builds, and `build` refuses a field they do not name. A schema is therefore read with the release
it describes, the one at the release's tag: a copy taken earlier refuses a field added since.

## Release fixtures

[`conformance/releases`](../conformance/README.md) holds one release `verify` accepts, and one for
each way it refuses one, with what verifying each must give. A consumer can run its own verifier
on them. The tests check that they are what `scenario-tools conformance build` writes, and that
each gives what it expects; after a change to `verify` or to the fixtures, `make fixtures` writes
them again.

## Withdrawing a scenario

A released scenario is never removed from the catalogue: a new version sets its `status` to
`DEPRECATED` (replaced, or no longer maintained) or `REVOKED` (must no longer run). The manifest
then tells the platforms.
