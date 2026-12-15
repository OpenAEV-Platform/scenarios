# Adding or updating an entry from a platform export

`scenario-tools intake` turns an OpenAEV scenario export and a short request into an entry of
this repository, written in place, and writes the plan of the pull request that proposes it.
The command never copies the export into the repository. Keep the export, the request and the
plan outside the checkout, so that a later `git add` cannot take them either.

```sh
scenario-tools intake export.zip --request request.yaml --repo . --plan ../plan.json
scenario-tools --format json intake export.zip --request request.yaml --repo . --plan ../plan.json
```

- `export.zip`: the scenario as the platform exports it: a `.zip`, or else its JSON.
- `--request`: what the export cannot say (below).
- `--repo`: the root of a checkout of this repository, at the commit the change starts from,
  with nothing left to commit under `scenarios/`, `payloads/`, `policy/` or `schemas/`, untracked, ignored
  or skipped files and submodules included, and no file there that git converts by
  `.gitattributes`: the plan describes what that commit gives. The rest of the checkout does
  not count.
- `--plan`: where the plan is written. Nothing may be there yet, its directory must exist and
  not be a link, and it may not be inside `scenarios/`, `payloads/`, `policy/` or `schemas/`, which stay as
  committed. Neither may the export nor the request, wherever the path they are given by leads.
- `--format json` goes before `intake`, as for every command.

## The request

A YAML file of at most 64 KiB, checked against `schemas/intake-request.schema.json`.

A new entry:

```yaml
mode: new
external_id: 5b9a2c84-3a0e-4c55-9a8c-2a6f0d7e1b42   # chosen once, lower case
domain: techniques          # one of policy/data/domains.yaml
slug: easm                  # kebab-case, at most 64 characters
threat:
  ttps: [T1595]             # cves, intrusion_sets or ttps, as in scenario.yaml
sources:
  - url: https://attack.mitre.org/techniques/T1595/
    tlp: "TLP:CLEAR"
generated_by: run 42        # optional
targets:                    # optional: what a user provides on their own platform
  - placeholder: internet-facing-assets
    description: The hosts to scan, each by IP address or FQDN.
executors: [openaev]        # optional: the executors its injects need on the endpoints
issue: 12                   # the issue the pull request closes, a whole number
severity: high              # optional: only for an export without a severity
category: attack-scenario   # optional: only for an export without a category
main_focus: endpoint-protection  # optional: only for an export without a main focus
payloads:                   # optional: hints about the payloads the export embeds
  - name: Process Discovery - ps          # the payload's name, as the export holds it
    based_on: {payload: process-discovery-ps}   # the catalogue payload it was copied from
  - name: Create local account
    based_on: {payload: create-local-account, version: 1.0.0}   # the version copied
    version: 2.0.0                        # optional: the number wanted, higher than the highest
```

An update of an existing entry:

```yaml
mode: update
external_id: 5b9a2c84-3a0e-4c55-9a8c-2a6f0d7e1b42
domain: techniques
slug: easm
issue: 13
rewrite: true               # only when the scenario was renamed on the platform
```

An update gives no `threat`, `sources`, `generated_by`, `targets` or `executors`, and a new entry
no `rewrite`. The schema bounds the rest: a new entry needs `threat` and `sources`, `threat` holds
at most its three lists, `sources` at most 50 entries, `generated_by` 1 to 200 characters,
`targets` at most 100 (each a kebab-case `placeholder` and a `description` of at most 300
characters), `executors` at most 50 distinct names, and `issue` is from 1 to 2^53-1. `domain`
and `slug` are names, never a path, whatever the schema says.

`targets` are written into `scenario.yaml` as they are, and the sheet lists them under "Targets to
fill in": give one for each manual target of the export (such as `host.example.com`) that a user
replaces on their own platform.

`executors` are written into `requires.executors` of `scenario.yaml`, the rest of `requires` as
intake starts it: give them when an inject runs through an executor on an endpoint (a payload or
a command run by the agent), such as `[openaev]` for the OpenAEV agent.

`severity`, `category` and `main_focus` are the scenario's catalogue facets. The export holds
them, and the platform imports them from it, so they are read there first. For an export that
lacks one (absent, null or blank, as a scenario built through the API may be), the request gives
it: intake writes it in the stored scenario, so the platform imports it, and in `scenario.yaml`.
An update that lacks one keeps the entry's own, unless the request gives another, which changes
it (a patch version). A facet given nowhere, or given in the request with another value than the
export's, is refused (`ITK-010`) before anything is written. `severity` is one of `low`,
`medium`, `high` and `critical`; the others are 1 to 64 characters, on one line, with no blank at
either end. A facet the export holds as something other than text is refused as the export's
(`IO-014`).

A new entry starts its `CHANGELOG.md` with the section of its version and the day of the run,
`## 1.0.0 — <YYYY-MM-DD>`, to complete before the pull request, and gets its sheet, `README.md`,
which `scenario-tools render` writes from `scenario.yaml` and `scenario.json`.

Intake gives each payload the scenario embeds its ID, written in the payload's
`payload_external_id` and in a reference of `scenario.yaml` with its version and its hash, as
`scenario-tools payloads --assign` does. A payload a version file of the catalogue holds takes
that payload's ID, the same for all its versions. Any other content is a new payload: its ID is
derived from the hash of its content, unless `policy/data/payload-ids.yaml` agrees another ID for
that very content. A scenario embeds one version of a payload: two would carry one ID
(`PAY-002`).

Each payload is also looked up in the payload catalogue, `payloads/`, by its hash, and intake
says what it found (`PAY-010`): `already there: <payload> <version>` when a version file has that
content, or `new payload: <payload> 1.0.0`, when intake writes the first version file of a new
payload folder, its slug proposed from the payload's name, and lists the file in the plan with
its hash. A new payload whose name or slug the catalogue, or another new payload of the export,
already has, whose name gives no slug or carries a version suffix, or whose file the payload
schema would refuse, is refused before anything is written (`PAY-009`): rename or complete it
in OpenAEV and export again. A payload without a description is given its name as one, in the
scenario and in its version file alike, so that both keep one hash. Nothing under `payloads/`
may differ from the commit when intake runs, as for `scenarios/`, `payloads/`, `policy/` and `schemas/`.

A payload copied from a catalogue payload on the platform and changed there keeps that payload's
name, which the catalogue already holds. The request then says so in `payloads`, by the copy's
name: `based_on.payload` is the catalogue payload's slug, `based_on.version` the version copied
(the latest when absent), and `version` the number wanted (the next minor version of the
highest when absent; it must be higher). A scenario embeds one version of a payload, so the
claims of one export give a payload one version: a second, held or new, is refused
(`ITK-009`) before any file is written. Intake writes the copy as that payload's new version,
`payloads/<payload>/<version>.json`, named `<base name> (<version>)` in the version file and in
the stored scenario, with that payload's ID (`PAY-010`, `new version: ...`), and the plan's
body lists the fields that differ from the version it is based on, never a value. The copy
takes its name in the export before it is normalised, so what normalisation derives from a
payload's name follows it; an undescribed copy keeps its first name as its description. Run again on
the same export once that file is in the checkout, intake finds the copy already there under
that version's name and writes nothing more. A claim is a hint, never a decision: a payload
the catalogue already holds is already there, and a claim on it is ignored (`PAY-011`); any
other claim that cannot hold is refused (`ITK-009`). A hint about a payload is `PAY-011`. A
`version` needs `based_on`, and a request holds at most 100 claims.

An update rewrites `scenario.json`, and `scenario.yaml` only when the references of its payloads
change: it is then written in the tools' layout, so a comment added to it by hand is not kept.
Raise its `version`, add the section to `CHANGELOG.md`, and, after a rename, align its `name`,
`category` and `main_focus` with the export; then render the sheet again with
`scenario-tools render`, since it shows what changed. Each inject the export no longer has is
listed (`VER-012`).

## What is refused

Nothing is written when the request is refused:

| Code | Why |
|---|---|
| `SCH-001` | a request outside its schema, a domain not in `policy/data/domains.yaml`, a `domain` or `slug` that is not a kebab-case name, an `issue` that is not a whole number, or an export whose scenario has no name, or a blank one |
| `IO-*` | an export or a request that cannot be read safely: too large, malformed, a link |
| `IO-017` | a hidden character in the request, or in what would be stored |
| `IO-013` | a link on the entry's path inside the checkout, `scenarios/` included |
| `SCH-008` | an update of an entry that has no `scenario.json` |
| `ITK-001` | a new entry whose `external_id` another entry has, or an update of one several entries have |
| `ITK-002` | a new entry whose place is taken: anything already there |
| `ITK-003` | an export whose scenario name another entry has; for an update, only with `rewrite: true` |
| `ITK-004` | an update whose `external_id` no entry has |
| `ITK-005` | an update whose `domain` and `slug` are not the entry's place |
| `ITK-006` | an update with another scenario name, without `rewrite: true` |
| `ITK-007` | `threat` or `sources` that make `scenario.yaml` break its schema |
| `ITK-008` | an entry of the catalogue, or a domain, that is a link, a hidden name a cut run left (`.scenario-tools-<hex>`) or a name a finding cannot show (a backslash, a drive), an entry holding such a name, or an entry whose `scenario.yaml` cannot be read or is not a mapping: what it holds is unknown, so is what is taken, and every request is refused until it is fixed |
| `ITK-009` | a claim of `payloads` that names no embedded payload or one already claimed, whose `based_on` names no catalogue payload or version, or whose `version` is not higher than the payload's highest, that gives a payload a second version in the export, or that names two contents |
| `ITK-010` | an export without a severity, category or main focus that the request does not give, or a request that gives another one than the export |

The export is also refused as `normalize` refuses it.

Scenario names are compared in their Unicode compatibility form, without case, outer blanks or
runs of blanks, without the hidden characters the checks find and without soft hyphens: names
that look the same to a reader are the same name. A joiner where emoji or a script puts one
changes what is shown, so it stays, and letters of other scripts that merely look alike stay
different. An export without a name takes no other's. `validate` compares the names of all the
entries of the repository the same way (`SCH-012`), so that two branches cannot each bring in the
same name: rename one of the scenarios, or update the existing entry instead.

## Scenarios in chaining

A scenario in chaining runs its injects as the steps of a workflow, each step starting once the
platform has started the step it waits for, instead of at set times. The platform does not wait
for that step to end: two steps that run on one agent run in order, as an agent runs its jobs one
after the other, but steps on different agents may run at once. Export it from the platform as any other
scenario, with the same options: the export holds a `scenario_workflow` part and no
`scenario_injects`. A scenario holds injects or a workflow, never both. The tools read only a
subset of what the platform can export, and refuse the rest (`IO-014`), pointing at the node at
fault:

- the workflow holds from 1 to 50 steps, and its settings stay within their bounds: the delay on
  and between 60 and 3600 seconds, safe mode on, and the pace off, or on with 1 to 99 attempts per
  1 to 5940 seconds;
- the workflow's scope holds only rules typed by hand: an `ALLOWLIST` or `DENYLIST` rule of
  source `MANUAL` on a `DOMAIN`, an `IP` or an `IP_SUBNET`, with a text value and no label, 50 at
  most. Their values name example hosts only (`POL-003`): a network, written without host bits,
  lies within an allowed one. The operator replaces them after import with the hosts the
  scenario may reach, and the sheet lists them. Scope variables and team members are refused,
  not removed, so empty them in the export;
- each step runs the inject of a command payload on the platform's implant, or a built-in
  contract with no payload on its own injector, as an inject of a time-based scenario does: the
  contract is one the tools recorded (`SCH-005`), its copy the recorded one (`SCH-006`), and the
  inject's type is the contract's. The stored step names no injector for such a contract, since
  its identifier is the instance's: the platform takes the contract's at import. A step holds no
  run state, no input, and no target, asset, team or document: a target selector set to
  `manual` is accepted while no target is typed;
- a step holds no condition, or one dependency, or filters, and beside them any mappers. A
  dependency (`DEPEND_ON`) is the only condition of its step but its mappers and names a step of
  the scenario, and steps never wait for each other, directly or through others. Filters (`EQ`, `NEQ`, `GT`, `GTE`, `LT`, `LTE`, `IN`,
  `NIN`, `IS_NULL`, `IS_NOT_NULL`) stand alone or grouped under `AND` and `OR`: a group holds at
  least one condition and a filter none, an `IN` or `NIN` list names at least one value, and a
  filter compares with a text or nothing, never with the identifier of a step or a condition. No
  condition names a step to read from: `condition_step_from_id` is empty on every condition;
- a mapper (`MAPPER`) fills a field of its step, when the step runs, with each value the run
  found of its types, values no review saw. It is a root of its step that holds no condition and
  no value of its own, and reads the run's values (`GLOBAL` or `LOCAL`), never a value it sets.
  It reads only hosts, whose format and scope the platform checks before a value enters the run:
  `domain`, `ipv4`, `ipv6` or `ip_subnet`, never free text, which could carry an option or a
  command, and not yet a `port` or a `number`, which a command may read as an address where a
  host goes (curl reads `65535` as `0.0.255.255`). Its key names an argument of the step's
  payload or a field of the step's contract. Each host type needs an `ALLOWLIST` scope rule of
  its kind: `DOMAIN` for a domain, `IP` or `IP_SUBNET` for an address, `IP_SUBNET` for a network.
  The platform then enters a value in the run only when it has the strict format of its type and
  lies in the scope (a domain the allowlist names exactly, an address or a network within an
  allowed network), so a mapped value is always a host the operator allowed, never text a target
  chose: that, not a reading of the payload, is the guarantee. As defence in depth, the checks
  also refuse, on a best effort basis, a payload that may run a mapped argument as code: as the
  command of a line, a group or a command substitution, through a command that runs another
  (`exec`, `env`, `sudo`, `xargs`, `find -exec`, `nohup`, `timeout`, `command` and the like), or
  in a payload that evaluates text (`eval`, `source`, `iex`, `Invoke-Expression`,
  `Start-Process`, a script block, a shell or an interpreter, given a command string or fed from
  a pipe or a here-string). They read the payload's words, quotes taken off, and a shell has more
  ways to run text than such a reading sees. The platform gives an argument to the shell as a
  variable, never as command text, from OpenAEV 3.260805.0, and checks the format of these types
  and a host against the scope from 3.260921.0, both before the release a scenario in chaining
  requires.

The metadata says what the scenario is: for an export holding a workflow, the `scenario.yaml`
that `intake` starts writes `type: chained` and `requires.edition: EE`, since chaining needs the
Enterprise edition. `scenario-tools validate` blocks an entry whose type does not agree with its
stored scenario, either way, and an entry whose stored scenario holds a workflow without
`requires.edition: EE` (`SCH-013`); a time-based scenario may still require the Enterprise
edition. It also writes `requires.openaev` as at least `>=3.261024.0`, the first OpenAEV release
whose import points each step's dependency at the step it creates, and `validate` blocks a
scenario in chaining that allows an earlier release (`SCH-015`).

A scenario in chaining enters the catalogue as any other. The platform's import points each
step's dependency at the step it creates from OpenAEV 3.261024.0, which its `requires.openaev`
states; check 9 of [the consumers' checks](consumers.md), on the payloads a platform already
holds, is the installer's: `scenario-tools openaev import` runs it.

## Checking the payloads first

`intake --check` gives the verdict on each payload an export embeds, and the findings on the
claims, as `intake` gives them, from the same code, without git and writing nothing:

```sh
scenario-tools --format json intake export.zip --check --payloads payloads --rules rules \
  --claims claims.yaml --external-id 5b9a2c84-3a0e-4c55-9a8c-2a6f0d7e1b42
```

- `--payloads` is a checkout's `payloads/`, or the version files of a release laid out as
  `<slug>/<version>.json`: the manifest lists each file with its payload and its version.
- `--rules` is a directory that holds the repository's `policy/data/` and `schemas/`: a
  checkout, or a copy of those two folders. The export is normalised as `intake` normalises it,
  and these are the rules it reads.
- `--claims`, optional, is a YAML document holding the request's `payloads` list alone.
- `--external-id` is the entry's. Normalisation derives the identifiers of the injects from it,
  orders them by these, and rewrites the identifiers a payload's command holds: the verdicts and
  their pointers are `intake`'s only with it.
- `--previous`, for an update, is the entry's stored `scenario.json`: as `intake` does, the
  export is normalised against it, so that an inject keeps the identifier the entry gave it.

A facet the export lacks is not asked for: the verdicts never read it. Where `intake` would
refuse, it says only what refuses; the check also gives the verdict on every other payload.
Findings name the export and the claims by their file names. The exit code is `1` when a claim
or a payload is refused, `0` otherwise.

## The plan

`plan.json` holds:

- `base`: the commit the change starts from.
- `blocking`: how many blocking findings are left, each counted once.
- `body`: the pull request's body. It closes the issue, then lists what is left to complete or
  review, each finding once. An informative one is left out when it asks for nothing, or when a
  blocking one names the same file and field.
- `changed`: whether there is anything to propose.
- `entry`: the entry's directory.
- `files`: each file written, with its SHA-256.
- `mode`: `new` or `update`.
- `title`: the pull request's title.

The same inputs always give the same plan, wherever the export and the request are. An update
whose export gives the stored `scenario.json` again writes nothing, but still has its plan and
its checks, and a blocking finding on the stored entry still gives exit code `1`.

## Opening the pull request

Once the plan is written, complete what its body lists, then propose the entry from the
plan's `base`. Review the entry as any contribution first: what the export holds, commands and
addresses included, becomes public, and the issue the body closes is the one the request
names.

1. create a branch from `base`, and add the files the plan lists under `files`, with what
   completing the list changed: for a new entry, the starting section of its `CHANGELOG.md`, which
   says what the version holds; for an update, `scenario.yaml` with its raised `version` and
   `CHANGELOG.md` with its new section, which the run never writes;
2. render the sheet again with `scenario-tools render`, since completing the entry changes it,
   then run `scenario-tools validate` on the entry, with `--previous-root` pointing at a checkout
   of the base branch for an update: nothing may block;
3. commit them, signed, and push the branch;
4. open the pull request with the plan's `title` and `body`.

The plan names no branch: whoever pushes chooses it. Before the next intake, come back to the
commit it starts from: the entry just proposed is a change of the checkout until then, and the
run refuses it. For instance:

```sh
git switch -c add-easm <base>      # the plan's base
git add scenarios/techniques/easm  # the whole entry: what the run wrote, and what was completed
git add payloads                   # the version files of its new payloads, if the plan lists any
git commit -S -m "feat(scenarios): add easm (#12)" && git push -u origin add-easm
git switch main                    # back to where the next intake starts
```

To drop an entry rather than propose it, remove its directory (`git clean -fd <entry>`) for a
new one, or restore its file (`git restore <entry>/scenario.json`) for an update, and remove its
plan.

## Exit codes

- `0`: the entry and its plan are written; what the plan lists is left to complete.
- `1`: the request is refused, and nothing is written, no plan included. Or the entry and its
  plan are written but a check blocks the entry, for instance a description cut to its length
  bound and marked with `…`: fix the files in place, then run `scenario-tools validate` on the
  entry. To start again from the export instead, remove the plan, and either the entry's
  directory for a new entry, or the change to `scenario.json` for an update
  (`git checkout -- <entry>/scenario.json`, which also drops any change made to it by hand).
- `2`: a usage error, and nothing is run: the options, a plan already there, or a plan, an export
  or a request inside `scenarios/`, `payloads/`, `policy/` or `schemas/`.
- `3`: the environment stops the run. Nothing is kept, except in the last case below, which the
  run names. This covers:
  - the checkout has changes that are not committed under `scenarios/`, `payloads/`, `policy/` or
    `schemas/`, untracked, ignored or skipped files and submodules included, files git converts
    there, or a commit that changes while it is checked: commit or remove them first;
  - the export or the request cannot be read, or the paths given cannot be resolved;
  - the checkout, its rules, its commit, or the plan's place cannot be used;
  - another `intake` run holds the checkout;
  - the checkout, the entry, a file written or the plan's place was changed meanwhile;
  - the run was asked to stop before it started writing, or once all was written (then the
    entry and its plan stand, and the run says so).

  What the run wrote is taken back. When that cannot be done, the run says what is left and
  where.
- `4`: a defect of the tool.

The findings are printed on standard output, one per line, or as one JSON document with
`--format json` (`{command, ok, findings}`, with `error` when the code is `3`). A script tells
the two cases of exit code `1` apart by the plan: none is written when the request is refused,
and when one is, its `blocking` count says how many findings are left. The plan must not exist
before the run, so that a plan left by another run is never taken for this one's.

## What a run guarantees

- **Links:** a run never follows a link inside the checkout, nor at the plan's place: the plan
  file and its directory. It writes from the descriptors of the directories it holds, and reads
  the catalogue and a file to update by paths it checks first. The directories above the plan's
  directory are the caller's path, and their links are followed.
- **One run at a time:** a run holds the checkout from the catalogue's check to the plan, so
  that no other `intake` run writes in it meanwhile. Other commands do not take this lock.
- **What is written:**
  - The plan's place is reserved first.
  - The entry is written from the checkout held, never from its path again.
  - A new entry's files are created where nothing is. The directories it needs, when
    missing, are made and set so that all can read them, whatever the umask.
  - An update sets `scenario.json` aside at once, and replaces it only if what was set aside
    still holds what the checks read; a file another puts in its place meanwhile is never
    overwritten, and what the run puts back goes only where nothing is (on a file system
    without hard links, by its name, which leaves a tiny window).
  - The plan is published only if the checkout, the entry and each file written, or read for
    an update that writes nothing, are still what the run wrote or read, nothing else under
    `scenarios/`, `payloads/`, `policy/` or `schemas/` differs from the plan's `base`, which is still the
    checkout's commit, and the plan's own place is still the one reserved.
- **All or nothing:** the entry is kept only once its plan is published. A run that fails before
  then takes back what it wrote: a new entry's files, the entry and the directories made for it
  are removed, an updated `scenario.json` gets its previous bytes back, and the plan's place is
  freed. Anything another process put or changed there meanwhile is never removed nor
  overwritten: a file put or changed in a new entry stays, and the entry with it. A file or
  directory the run made, but that it cannot open or whose identity it cannot read, or that a
  stop leaves before its identity is read, cannot be told from another's: it is left, and the run
  says so; such a directory may be open to its owner alone. A directory made for the entry that
  another has since filled, moved or replaced is left too, and said.
- **Asked to stop:** a request to stop (Ctrl-C, SIGTERM as a CI job is cancelled, SIGHUP as a
  terminal closes, or SIGQUIT) while the run writes waits until the writing is done, then is
  dropped, never acted on later: a run never stops half way, and ends as usual. Asked before it
  writes, while it reads
  the commit included, the run stops with nothing written, with exit code `3`. A request the
  caller already ignores, as `nohup` does, stays ignored.
- **What it does not prevent:** another process that moves or replaces files or directories of
  the checkout, or the plan's place, while a run is writing. Such a process could change the
  repository directly anyway. What the run wrote is checked before the plan is published: the
  checkout, the entry, each file written and the plan's place. A change there stops the run,
  which takes back what it wrote. A file another adds to the entry is not looked for. git
  finds the checkout by its path as it starts, then works from the directory it found, as far
  as git 2.43 shows; once git has read it, the run checks that the path still names the
  checkout it holds, before anything is written, and again before the plan is published. A
  checkout swapped for another and back while git starts is not seen.

A run killed outright (SIGKILL), with no chance to take anything back, may leave an incomplete
entry, whose directories may be open to their owner alone, an empty or partly written plan, or
hidden names `.scenario-tools-<hex>` in or next to the entry, or next to the plan. Remove them
before running again; an update cut short may have left `scenario.json` itself under such a
name: restore it from the commit (`git restore <entry>/scenario.json`). Until they are removed,
such a name is a change of the checkout (exit code `3`), and once committed by mistake, it
refuses every request (`ITK-008`). Such a name never belongs in a pull request: `validate`
refuses it as an entry (`SCH-008`), but not as a file inside one, so look for it before adding
the entry to a commit.

The command runs on Linux, and is meant to run on macOS too, which its tests do not cover yet,
with git 2.40 or later: the attributes of the checkout's
commit are read too, so that a change to them outside the four directories cannot hide a
conversion. The git a macOS release ships may be older: install a recent one first.
