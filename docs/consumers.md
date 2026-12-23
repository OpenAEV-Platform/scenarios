# Consuming a release

This page is for those who build what consumes the catalogue: a collector that installs
scenarios on a platform, a marketplace, an offline import. It says what a release holds, what to
check before any of its content is used, and how to test those checks.

Releases are published as GitHub releases of this repository, named `MAJOR.YYMMDD.N`: the
manifest's `schema_version`, the day in UTC and the rank that day, from 0 (`1.261030.0`). The first
releases, up to `2026.10.29.2`, are named `YYYY.MM.DD.N`, the rank from 1; order them before every name of the new form, then by major, day and rank,
each as a number. Each channel's pointer is `<channel>.json` on the `channels` branch: read it,
then the release it names.

## What a release holds

A release is a `manifest.json` and, beside it, one import archive per scenario, named
`<external_id>-<version>.zip`, and one file per payload version of the catalogue, named
`<payload>-<version>.json`. The manifest follows
[`schemas/manifest.schema.json`](../schemas/manifest.schema.json). It names its `repository`, its
`channel` (`edge` for every release, `stable` for those recommended to everyone), its name
`release` (`MAJOR.YYMMDD.N`), `issued_at` (the time of the commit it is built from) and, once the
release is approved, its `release_approver` and its `release_mode`: `manual` when a maintainer
started the release, `automatic` when it was published on a merge: a code owner's, who is then
its approver, or auto-merge's, whose switch names its owner as the approver: that owner
answers for auto-merge, and did not review the scenario. Releases made before the mode was added carry none. The mode informs: never rely on
it to accept or refuse a release. For each scenario it gives:

- its `external_id`, which never changes from one version to the next, its `version` and its
  `status`;
- its archive: `name`, `size` and `sha256`;
- every payload its archive embeds, as `id`, `version` and `sha256`; the versions of a payload
  share its `id`, and the hash is the canonical hash of the payload's content, which identifies
  the version;
- what a platform needs to run it, in `requires`: the OpenAEV versions (`openaev`), the edition
  (`CE` or `EE`), the injectors and the executors;
- the facets a catalogue shows, and who approved its change, in which pull request (possibly
  no one: the release names a pull request merged without approval with no approver). A pull
  request of the agent that auto-merge merged without a person has no approver and its
  approvals say `"mode": "automatic"`: it met every condition of
  [`auto-merge.md`](auto-merge.md). Releases made before auto-merge carry no mode;
- its `origin`: `filigran` when the author of the pull request that brought its first version
  is a member of the organisation, `community` otherwise, with that author's GitHub login as its
  `contributor`. The release asks GitHub; an entry never says it of itself. A release built
  before the origin was said has none: never take its absence for Filigran.

Under `payloads`, the manifest lists every payload version of the catalogue at the commit the
release is built from, used by a scenario or not: its `payload` (the folder it lives in), its
`version`, its content hash `sha256`, its `openaev_id` (the ID it has on the platform: its
payload's, the same for all its versions, but for two earlier versions, `1.1.0` of
`create-local-account` and of `process-discovery-ps`, which keep the ID of their own content, so
that one payload may be listed under two IDs) and its
`file` (`name`, `sha256` of the file's bytes, `size`). The two hashes differ on purpose: the
content hash is what a platform recomputes; the file hash also covers the payload's domains, which
the content hash leaves out. Every payload a scenario's item lists is one of these versions.

A scenario's `type` says how its injects run: at set times (`time-based`), or in chaining
(`chained`), where each step runs once the steps it depends on have run. A scenario in chaining
needs the Enterprise edition; its `scenario.json` holds a `scenario_workflow`, whose steps each
carry their inject, and its manifest item lists the payloads of its steps as it lists those of
injects.

The repository builds every release against the channel's previous one, and guarantees that:

- a released version never changes: neither its archive nor what the manifest says of it, but
  for its approvals, its origin and its test report; a correction is a new version;
- a version never decreases;
- a released scenario stays in every later release: it is withdrawn by a new version, never
  removed;
- a released payload version never changes, neither its content nor its file.

## What to check before using a release

A release with any finding below is not used at all.

1. **Source.** Download releases over HTTPS, from the repository's release location by default.
   Make changing that location an administrator's action, and log it.
2. **Manifest.** Read it as strict JSON, as every JSON document of a release is read: UTF-8, at
   most 20 MiB and 64 levels deep, no key twice in an object, no `NaN` nor infinite number, no
   integer beyond ±(2^53 − 1), no unpaired surrogate. Its `schema_version` is one you read, 1
   today. Then check it against the manifest schema at the release's tag, which cannot see a key
   a parser already dropped; a copy of the schema taken earlier refuses a field added since (see
   [When the format changes](releases.md#when-the-format-changes)). If you read only the fields
   you use instead, ignore the others. Its `repository` and `channel` are the ones
   you follow, and it names its `release_approver`: a manifest without one was built, never
   approved. A scenario listed twice, or an archive named after another scenario or version than
   its item's, refuses the release.
3. **Versions.** If a version you already installed comes with another archive hash, or with
   anything else the manifest says of it but its approvals, its origin and its test report, the release
   breaks the repository's guarantee: refuse it. So with a version lower than one you installed,
   or a scenario you installed that the release no longer lists.
4. **Integrity, before opening.** The size and the SHA-256 of every archive match the manifest.
   Nothing beside the archives goes unlisted.
5. **Safe extraction.** Before extracting anything, refuse an archive over 20 MiB, whose entries
   declare over 100 MiB in total, of more than 1,000 entries, or whose encrypted entries take
   over 10 MiB as stored. Refuse an entry whose stream inflates beyond the size it declares; an
   entry name that is empty, absolute or on a drive, or holds a `..` component, a backslash or a
   null character; two entry names that differ only by their case or their Unicode form; any
   link. The archive itself is checked whole: only stored and deflate entries, no unsupported
   flag, entries lying end to end with no byte that belongs to none, each local header agreeing
   with the central directory, each CRC right.
6. **Content.** An archive holds `scenario.json`, the entry whose comment is `Scenario`, and
   possibly `attachments.zip`, with no comment: itself an archive, under the same rules, whose
   entries open with the shared password `infected` (an entry that is not encrypted is read as
   it is). Nothing else. `scenario.json` is read as strict JSON, as the manifest is, is
   structured as an export and holds only the parts of a stored scenario, `scenario_workflow`
   among them.
7. **Payloads.** Every payload the scenario embeds sits in the contract of an inject or of a
   step, carries its ID, can be hashed, and is listed once by that ID with the canonical hash of
   its content; every listed payload is embedded; one payload ID at one version has one hash
   across the release. Two scenarios may embed two versions of one payload, under its one ID; a
   scenario embeds one version of a payload.
   When an import would reuse a payload the platform already holds under an ID the manifest
   lists, the content it holds must have the hash the scenario's item lists for that ID and
   version: otherwise do not use it,
   and report the conflict. Check 9 says how to tell what an import would reuse.
   Every payload file the manifest lists is present, has the size and the SHA-256 listed and the
   name `<payload>-<version>.json`, holds the `openaev_id` listed, and its content has the hash
   `sha256` listed (computed as for an embedded payload, its techniques taken from
   `payload_attack_patterns`); a version is listed once, an ID with one payload, an ID at one
   version with one hash, a content at one version of one ID, and every payload an item lists is
   a listed version.
   Before installing a payload file, compare that hash with what the platform holds under its
   `openaev_id` and `version`. A platform that holds a payload by its ID alone keeps one version
   under it: its import and collectors replace a payload that has the same ID, so a payload
   written there by hand, or another version of that payload, would be overwritten: two
   scenarios that embed two versions of one payload cannot both be installed there.
8. **Status and requirements.** A `REVOKED` scenario must no longer run; a `DEPRECATED` one is
   replaced or no longer maintained. Install only scenarios whose `requires` the platform meets.
9. **Scenarios in chaining.** Import one only where the import does both of these:
   - once it has created the steps, and before any run, it rewrites the value of every
     `DEPEND_ON` condition, which is the `step_id` the archive gives the awaited step, to the
     identifier the platform gave that step. The repository refuses a dependency on a step the
     scenario does not have, so every such value names a step of the archive. Without this, a
     step that waits for another never starts;
   - when it would reuse an injector contract, or a payload, that the platform already holds
     under the identifier the archive gives it, it compares what it holds with what the archive
     embeds: the contract with its payload, and each payload by its canonical hash. When they
     differ, it refuses the import and creates nothing. The identifiers of a release can be
     computed in advance, so a contract placed first under one of them would otherwise run
     something other than what was reviewed. Checking the payloads against the manifest
     (check 7) is not enough: the contract decides what a step runs.
     Where the platform's import does not compare them, compare them before importing.
     `scenario-tools openaev check ARCHIVE` does, reading the platform only. It reads the
     contract the platform holds under each contract ID the archive gives, then every payload
     the platform holds, for those under a payload external ID the archive gives. It compares
     each with the payload the archive embeds there, by the canonical hash, the techniques taken
     from the archive on both sides, and reports each one that differs (`OAV-002`). It reads any
     export, a step's inject given as JSON text included. A platform's answer it cannot read
     stops it, importing nothing: before OpenAEV 3.261009.0, the platform could cut short the
     answer for a contract whose payload has a collector type.
     `openaev import` runs the same check first. The token it uses must read every contract
     and every payload of the platform, as an administrator's does: what it cannot see, it
     cannot compare. What the platform gains between the check and the import is not seen
     either: check and import from one place, on a platform that others do not change meanwhile.

   A consumer that lacks either of these must not import an archive whose scenario is in
   chaining. A step may fill a field with values the run found on its targets (a mapper), which
   no review saw: the repository accepts a mapper only for hosts (a domain, an address or a
   network), into an argument or a field the step has, each with an allowlist scope rule of its
   kind, so that the platform enters in the run only a host of strict format that the allowlist
   allows. It also refuses, on a best effort basis only, a payload that may run the argument as
   code (see [`intake.md`](intake.md#scenarios-in-chaining)). Before importing one, replace the
   scope's example hosts with an allowlist of the hosts the scenario may reach: the allowlist,
   not the payload check, is what keeps a mapped value to hosts you allowed, and with no
   allowlist rule of a host's kind the platform accepts any host a target reports.

The canonical hash of a payload, with test vectors, is described in
[`conformance/payload-hash.json`](../conformance/payload-hash.json).

## Testing your checks

The repository's own verifier runs checks 2 (but for which repository and channel you follow),
4, 5, 6 and 7 (but for the reuse of a payload a platform holds). Checks 1, 3, 8 and 9 depend on
where you download from, on what is installed and on how it is imported, and are yours alone.

For a scenario in chaining, the verifier proves what it proves for any scenario: the archive is
the one the manifest lists, safe to open, and embeds exactly the payloads the manifest vouches
for, steps included. It does not check again that the workflow's graph and conditions are sound
(no loop, every dependency on a step of the scenario, only the condition types the repository
accepts): `build` checks them before it writes an archive, and the archive's hash then stands for
them. Nor does it run check 9: it cannot see what a platform holds, nor how it imports;
`openaev check` runs the part that compares what a platform holds.

From the repository's root:

```sh
uv run scenario-tools verify <manifest.json> --schemas schemas [--archives <dir>] [--approved]
```

`--approved` requires the `release_approver`; `--archives` gives the archives' directory, the
manifest's by default; `--schemas` gives the schemas of the release's tag. The findings are explained in
[`findings.md`](findings.md#verifying-a-release-vrf). The release workflow runs it, without
`--approved`, on every release it builds.

[`conformance/releases`](../conformance/README.md) holds one release that must be accepted, and
one for each way the verifier refuses a release, but for an archive over 20 MiB, with the
findings expected for each. A consumer can run its own checks on them; the archives of the
refused releases are hostile on purpose, and are opened only by a verifier.

## What releases do not give yet

- **No signature.** A release is trusted through its hashes and the location it comes from;
  what stands between an attacker and a platform is the repository's review and release
  rules. Signed releases may come later.
- **Chaining on recent platforms only.** A scenario in chaining requires OpenAEV 3.261024.0 or
  later, the first release whose import rewrites the `DEPEND_ON` conditions, as check 9 asks: do
  not install it on an earlier one (check 8).
- **No revocation list.** A scenario is withdrawn by a new version whose `status` is `REVOKED`;
  a platform learns it from the next release it reads.
