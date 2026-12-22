"""Auto-merge's class: what keeps a pull request from being merged without a person."""

from typing import Any

import pytest

from scenario_tools.domain.release.auto_merge import (
    ELIGIBLE,
    FILE_LIMIT,
    HUMAN,
    NUCLEI_TEMPLATES,
    REASONS,
    PullFacts,
    Switch,
    entry_of,
    merged_by,
    nuclei_only,
    objected,
    own_commits,
    pinned,
    pull_facts,
    reasons,
    regular_files,
    switch_from_document,
    verdict_document,
)

REPOSITORY = "OpenAEV-Platform/scenarios"
HEAD = "a" * 40
ENTRY = "scenarios/vulnerabilities/cve-2026-1-x"
NAMES = ("scenario.yaml", "scenario.json", "README.md", "CHANGELOG.md")


def _pull(**changes: Any) -> dict[str, Any]:
    pull: dict[str, Any] = {
        "number": 7,
        "draft": True,
        "user": {"login": "Filigran-Automation"},
        "head": {"sha": HEAD, "ref": "scenario-publish/x", "repo": {"full_name": REPOSITORY}},
        "labels": [{"name": "scenario"}],
        "base": {"ref": "main"},
        "state": "open",
    }
    pull.update(changes)
    return pull


def _facts(**changes: Any) -> PullFacts:
    return pull_facts(_pull(**changes), REPOSITORY)


def _reasons(pull: PullFacts | None = None, **changes: Any) -> tuple[str, ...]:
    given: dict[str, Any] = {
        "commits_own": True,
        "objection": False,
        "entry": ENTRY,
        "files_regular": True,
        "nuclei": True,
        "findings": 0,
    }
    given.update(changes)
    return reasons(pull or _facts(), **given)


class TestPullFacts:
    def test_the_facts_are_read_in_lower_case(self) -> None:
        facts = _facts(labels=[{"name": "Hold"}])

        assert facts == PullFacts(
            7,
            HEAD,
            "filigran-automation",
            "scenario-publish/x",
            "main",
            True,
            True,
            True,
            frozenset({"hold"}),
        )

    @pytest.mark.parametrize("state", ["closed", "OPEN", ""])
    def test_only_an_open_pull_request_is_open(self, state: str) -> None:
        assert not _facts(state=state).open

    @pytest.mark.parametrize(
        "head", [{"sha": HEAD, "ref": "x", "repo": None}, {"sha": HEAD, "ref": "x", "repo": {}}]
    )
    def test_a_pull_request_from_no_known_repository_is_not_its_own(
        self, head: dict[str, Any]
    ) -> None:
        assert not _facts(head=head).own

    def test_a_fork_is_not_its_own(self) -> None:
        fork = {"sha": HEAD, "ref": "x", "repo": {"full_name": "someone/scenarios"}}

        assert not _facts(head=fork).own

    @pytest.mark.parametrize(
        ("changes", "why"),
        [
            ({"number": 0}, "gives them: no number"),
            ({"number": True}, "no number"),
            ({"head": {"sha": "abc", "ref": "x"}}, "#7 without its last commit"),
            ({"head": {"sha": HEAD}}, "#7 without its branch or draft state"),
            ({"draft": None}, "#7 without its branch or draft state"),
            ({"head": {"sha": HEAD, "ref": "x", "repo": {"full_name": 1}}}, "comes from"),
            ({"labels": None}, "#7 without its labels"),
            ({"base": None}, "#7 without its target or state"),
            ({"base": {"ref": 1}}, "#7 without its target or state"),
            ({"state": None}, "#7 without its target or state"),
            ({"labels": [{"name": 1}]}, "#7 without its labels"),
            ({"user": {"login": "not a login"}}, "gives them: an account without its login"),
            ({"user": None}, "an account without its login"),
        ],
    )
    def test_a_pull_request_out_of_its_shape_is_refused(
        self, changes: dict[str, Any], why: str
    ) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            _facts(**changes)

        assert str(error.value).startswith("pull request: not as GitHub gives them: ")
        assert why in str(error.value)

    def test_the_first_number_is_a_number(self) -> None:
        assert _facts(number=1).number == 1

    def test_what_is_no_pull_request_is_refused(self) -> None:
        with pytest.raises(ValueError, match="no number"):
            pull_facts("text", REPOSITORY)


def _files(*names: str, status: str = "added") -> list[dict[str, str]]:
    return [{"filename": f"{ENTRY}/{name}", "status": status} for name in names]


class TestEntryOf:
    def test_the_four_files_of_one_new_entry_are_that_entry(self) -> None:
        assert entry_of(_files(*NAMES)) == ENTRY

    @pytest.mark.parametrize(
        "files",
        [
            _files(*NAMES[:3]),
            _files(*NAMES, "attachments.zip"),
            _files(*NAMES, "README.md"),
            _files(*NAMES, status="modified"),
            [*_files(*NAMES[:3]), {"filename": f"{ENTRY}/CHANGELOG.md", "status": "renamed"}],
            [*_files(*NAMES[:3]), {"filename": "payloads/x/1.0.0.json", "status": "added"}],
            [*_files(*NAMES[:3]), {"filename": f"{ENTRY}x/CHANGELOG.md", "status": "added"}],
            [{"filename": f"scenarios/techniques/x/{name}", "status": "added"} for name in NAMES],
            [{"filename": f"{ENTRY}/deep/{name}", "status": "added"} for name in NAMES],
            [{"filename": f".github/{name}", "status": "added"} for name in NAMES],
            [
                {"filename": f"scenarios/vulnerabilities/CVE x\u00e9/{name}", "status": "added"}
                for name in NAMES
            ],
            [
                {"filename": f"scenarios/vulnerabilities/{'a' * 65}/{name}", "status": "added"}
                for name in NAMES
            ],
            [],
        ],
    )
    def test_anything_else_is_no_new_entry(self, files: list[dict[str, str]]) -> None:
        assert entry_of(files) is None

    def test_a_name_of_the_longest_slug_is_an_entry(self) -> None:
        entry = f"scenarios/vulnerabilities/{'a' * 64}"
        files = [{"filename": f"{entry}/{name}", "status": "added"} for name in NAMES]

        assert entry_of(files) == entry

    @pytest.mark.parametrize(
        ("files", "why"),
        [
            (None, "a list is needed"),
            ([{"filename": "x"}], "one without its name or status"),
            ([{"status": "added"}], "one without its name or status"),
            (["x"], "one without its name or status"),
        ],
    )
    def test_files_out_of_their_shape_are_refused(self, files: object, why: str) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            entry_of(files)

        assert str(error.value) == f"files: not as GitHub gives them: {why}"


def _listing(**kinds: tuple[str, int]) -> list[dict[str, Any]]:
    items = dict.fromkeys(NAMES, ("file", 10)) | kinds
    return [{"name": name, "type": kind, "size": size} for name, (kind, size) in items.items()]


ITEM = "an item without its name, type or size"


class TestRegularFiles:
    @pytest.mark.parametrize("size", [0, FILE_LIMIT])
    def test_four_regular_files_within_the_limit_are_regular(self, size: int) -> None:
        assert regular_files(_listing(**{"README.md": ("file", size)}))

    @pytest.mark.parametrize(
        "listing",
        [
            _listing(**{"README.md": ("symlink", 10)}),
            _listing(**{"README.md": ("submodule", 10)}),
            _listing(**{"README.md": ("file", FILE_LIMIT + 1)}),
            _listing(**{"README.md": ("file", -1)}),
            _listing(**{"other.md": ("file", 10)}),
            _listing()[:3],
        ],
    )
    def test_anything_else_is_not(self, listing: list[dict[str, Any]]) -> None:
        assert not regular_files(listing)

    @pytest.mark.parametrize(
        ("listing", "why"),
        [
            ({"name": "README.md"}, "a list is needed"),
            ([{"name": "x", "type": "file"}], ITEM),
            ([{"name": "x", "type": "file", "size": True}], ITEM),
            ([{"name": 1, "type": "file", "size": 1}], ITEM),
            ([{"name": "x", "type": None, "size": 1}], ITEM),
        ],
    )
    def test_a_listing_out_of_its_shape_is_refused(self, listing: object, why: str) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            regular_files(listing)

        assert str(error.value) == f"directory: not as GitHub gives them: {why}"


def _commit(
    author: str | None, committer: str | None = "web-flow", verified: object = True
) -> dict[str, Any]:
    return {
        "author": None if author is None else {"login": author},
        "committer": None if committer is None else {"login": committer},
        "commit": {"verification": {"verified": verified}},
    }


class TestOwnCommits:
    def test_commits_by_the_agent_and_the_publish_app_verified_are_its_own(self) -> None:
        commits = [
            _commit("Filigran-Automation"),
            _commit("openaev-scenario-release-bot[bot]", "Filigran-Automation"),
            _commit("filigran-automation", "openaev-scenario-release-bot[bot]"),
        ]

        assert own_commits(commits)

    @pytest.mark.parametrize(
        "commit",
        [
            _commit("laugiov"),
            _commit("Filigran-Automation", "laugiov"),
            _commit("Filigran-Automation", verified=False),
            _commit(None),
            _commit("Filigran-Automation", None),
            _commit("openaev-scenarios-release[bot]"),
            _commit("web-flow"),
        ],
    )
    def test_any_other_commit_is_not(self, commit: dict[str, Any]) -> None:
        assert not own_commits([_commit("Filigran-Automation"), commit])

    def test_a_commit_not_its_own_is_found_whatever_follows(self) -> None:
        assert not own_commits([_commit("laugiov"), _commit("Filigran-Automation")])

    @pytest.mark.parametrize(
        ("commits", "why"),
        [
            (None, "a list of at least one is needed"),
            ([], "a list of at least one is needed"),
            ([_commit("Filigran-Automation", verified=None)], "one without its verification"),
            ([_commit("not a login", None)], "an account without its login"),
            ([_commit("Filigran-Automation", "not a login")], "an account without its login"),
        ],
    )
    def test_commits_out_of_their_shape_are_refused(self, commits: object, why: str) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            own_commits(commits)

        assert str(error.value) == f"commits: not as GitHub gives them: {why}"


def _by(*logins: str) -> list[dict[str, Any]]:
    return [{"user": {"login": login}} for login in logins]


class TestObjected:
    def test_the_automation_accounts_object_to_nothing(self) -> None:
        automation = _by(
            "Filigran-Automation",
            "openaev-scenario-release-bot[bot]",
            "openaev-scenarios-release[bot]",
            "github-actions[bot]",
        )

        assert objected(automation, [], automation, labels=frozenset({"scenario"})) is False

    @pytest.mark.parametrize("thread", [0, 1, 2])
    def test_a_person_in_any_thread_objects(self, thread: int) -> None:
        threads: list[list[dict[str, Any]]] = [[], [], []]
        threads[thread] = _by("Filigran-Automation", "seb-miguel")

        assert objected(*threads, labels=frozenset())

    def test_another_bot_objects_too(self) -> None:
        assert objected(_by("copilot-pull-request-reviewer[bot]"), labels=frozenset())

    def test_the_hold_label_objects(self) -> None:
        assert objected([], [], [], labels=frozenset({"hold"}))

    @pytest.mark.parametrize(
        ("thread", "why"),
        [
            (None, "a list is needed"),
            ([{"user": None}], "an account without its login"),
            ([{"user": {"login": "a b"}}], "an account without its login"),
        ],
    )
    def test_threads_out_of_their_shape_are_refused(self, thread: object, why: str) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            objected([], thread, labels=frozenset())

        assert str(error.value) == f"reviews and comments: not as GitHub gives them: {why}"


def _inject(contract: object = NUCLEI_TEMPLATES, **content: object) -> dict[str, Any]:
    held: dict[str, object] = {
        "expectations": [],
        "obfuscator": "plain-text",
        "target_property_selector": "hostname",
        "target_selector": "manual",
        "targets": "host.example.com",
        "template_url": "https://raw.githubusercontent.com/o/r/" + "b" * 40 + "/t.yaml",
    }
    held.update(content)
    return {"inject_injector_contract": {"injector_contract_id": contract}, "inject_content": held}


class TestNucleiOnly:
    @pytest.mark.parametrize(
        "workflow", [None, {}, {"workflow_steps": []}, {"workflow_steps": [{}]}]
    )
    def test_nuclei_templates_scans_of_a_link_and_no_workflow_are_nuclei_only(
        self, workflow: object
    ) -> None:
        stored: dict[str, Any] = {"scenario_injects": [_inject(), _inject()]}
        if workflow is not None:
            stored["scenario_workflow"] = workflow

        assert nuclei_only(stored)

    @pytest.mark.parametrize(
        "stored",
        [
            None,
            {"scenario_injects": []},
            {"scenario_injects": "x"},
            {"scenario_injects": [_inject(), _inject("2e7fc079-4444-4531-4444-928fe4a1fc0b")]},
            {"scenario_injects": [_inject(None)]},
            {"scenario_injects": [{"inject_content": {}}]},
            {"scenario_injects": [{**_inject(), "inject_content": "x"}]},
            {"scenario_injects": [_inject(template_url="")]},
            {"scenario_injects": [_inject(template_url=None)]},
            {"scenario_injects": [_inject(template="id: x")]},
            {"scenario_injects": [_inject(options="-u x")]},
            {
                "scenario_injects": [_inject()],
                "scenario_workflow": {"workflow_steps": [{"step_data": _inject()}]},
            },
            {"scenario_workflow": {"workflow_steps": [{"step_data": _inject()}]}},
        ],
    )
    def test_anything_else_is_not(self, stored: object) -> None:
        assert not nuclei_only(stored)


def _compared(**changes: Any) -> dict[str, Any]:
    compared: dict[str, Any] = {
        "files": _files(*NAMES),
        "commits": [{"sha": "b" * 40}, {"sha": HEAD}],
        "total_commits": 2,
    }
    compared.update(changes)
    return compared


class TestPinned:
    def test_the_files_and_commits_up_to_the_last_one_are_given(self) -> None:
        assert pinned(_compared(), HEAD) == (_files(*NAMES), [{"sha": "b" * 40}, {"sha": HEAD}])

    def test_the_last_of_many_commits_is_the_one_read(self) -> None:
        commits = [{"sha": "b" * 40}, {"sha": "d" * 40}, {"sha": HEAD}]

        assert pinned(_compared(commits=commits, total_commits=3), HEAD)[1] == commits

    @pytest.mark.parametrize(
        ("changes", "why"),
        [
            ({"files": None}, "no files, commits or count of commits"),
            ({"commits": None}, "no files, commits or count of commits"),
            ({"total_commits": None}, "no files, commits or count of commits"),
            ({"total_commits": True}, "no files, commits or count of commits"),
            ({"total_commits": 3}, "not every commit, up to the last one"),
            ({"commits": [], "total_commits": 0}, "not every commit, up to the last one"),
            (
                {"commits": [{"sha": HEAD}, {"sha": "b" * 40}]},
                "not every commit, up to the last one",
            ),
            ({"commits": [{"sha": HEAD}, "x"]}, "not every commit, up to the last one"),
            (
                {
                    "commits": [{"sha": "b" * 40}, {"sha": HEAD}, {"sha": "d" * 40}],
                    "total_commits": 3,
                },
                "not every commit, up to the last one",
            ),
        ],
    )
    def test_a_comparison_not_of_the_last_commit_is_refused(
        self, changes: dict[str, Any], why: str
    ) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            pinned(_compared(**changes), HEAD)

        assert str(error.value) == f"comparison: not as GitHub gives them: {why}"

    def test_what_is_no_comparison_is_refused(self) -> None:
        with pytest.raises(ValueError, match="no files") as error:
            pinned("text", HEAD)

        assert str(error.value) == (
            "comparison: not as GitHub gives them: no files, commits or count of commits"
        )


class TestReasons:
    def test_a_pull_request_that_meets_every_condition_is_eligible(self) -> None:
        assert _reasons() == ()

    @pytest.mark.parametrize(
        "pull",
        [
            {"user": {"login": "laugiov"}},
            {"head": {"sha": HEAD, "ref": "feat/x", "repo": {"full_name": REPOSITORY}}},
            {"head": {"sha": HEAD, "ref": "scenario-publish/x", "repo": None}},
            {"state": "closed"},
            {"base": {"ref": "channels"}},
            {"base": {"ref": "scenario-publish/y"}},
        ],
    )
    def test_a_pull_request_not_the_agent_s(self, pull: dict[str, Any]) -> None:
        assert _reasons(_facts(**pull)) == ("AUT-001",)

    def test_each_condition_has_its_code(self) -> None:
        assert _reasons(commits_own=False) == ("AUT-002",)
        assert _reasons(objection=True) == ("AUT-003",)
        assert _reasons(entry=None) == ("AUT-004",)
        assert _reasons(files_regular=False) == ("AUT-005",)
        assert _reasons(nuclei=False) == ("AUT-006",)
        assert _reasons(findings=1) == ("AUT-007",)

    def test_every_reason_is_given_in_order(self) -> None:
        pull = _facts(user={"login": "laugiov"})
        found = _reasons(pull, commits_own=False, objection=True, nuclei=False, findings=2)

        assert found == ("AUT-001", "AUT-002", "AUT-003", "AUT-006", "AUT-007")

    def test_what_is_read_of_the_entry_counts_only_for_a_new_entry(self) -> None:
        assert _reasons(entry=None, files_regular=False, nuclei=False, findings=1) == ("AUT-004",)
        assert _reasons(files_regular=False, nuclei=False, findings=1) == ("AUT-005",)


class TestVerdictDocument:
    def test_an_eligible_pull_request(self) -> None:
        assert verdict_document(_facts(), (), enabled=True) == {
            "enabled": True,
            "pull_request": 7,
            "head": HEAD,
            "draft": True,
            "verdict": ELIGIBLE,
            "reasons": [],
        }

    def test_a_pull_request_for_a_person_with_its_reasons(self) -> None:
        document = verdict_document(_facts(draft=False), ("AUT-003", "AUT-007"), enabled=False)

        assert document["enabled"] is False
        assert document["verdict"] == HUMAN
        assert document["draft"] is False
        assert document["reasons"] == [
            {"code": "AUT-003", "message": REASONS["AUT-003"]},
            {"code": "AUT-007", "message": REASONS["AUT-007"]},
        ]

    def test_each_reason_is_one_fixed_sentence(self) -> None:
        assert sorted(REASONS) == [f"AUT-00{n}" for n in range(1, 8)]
        assert REASONS["AUT-007"] == (
            "validate reports a finding on the entry, information included"
        )


class TestSwitch:
    def test_the_switch_file_of_the_repository_is_read(self) -> None:
        assert switch_from_document({"enabled": True, "owner": "laugiov"}) == Switch(
            True, "laugiov"
        )

    @pytest.mark.parametrize(
        ("document", "message"),
        [
            (None, "must hold enabled and owner, alone"),
            ({"enabled": True}, "must hold enabled and owner, alone"),
            ({"enabled": True, "owner": "a", "x": 1}, "must hold enabled and owner, alone"),
            ({"enabled": "yes", "owner": "a"}, "enabled must be true or false"),
            ({"enabled": True, "owner": "Laugiov"}, "owner must be a GitHub login in lower case"),
            ({"enabled": True, "owner": None}, "owner must be a GitHub login in lower case"),
        ],
    )
    def test_a_switch_file_out_of_its_shape_is_refused(
        self, document: object, message: str
    ) -> None:
        with pytest.raises(ValueError, match="auto-merge") as error:
            switch_from_document(document)

        assert str(error.value) == f"auto-merge: {message}"


class TestMergedBy:
    def test_who_merged_is_read_in_lower_case(self) -> None:
        merger = {"login": "openaev-scenarios-release[bot]"}

        assert merged_by({"merged_by": merger}) == "openaev-scenarios-release[bot]"
        assert merged_by({"merged_by": {"login": "Seb-MIGUEL"}}) == "seb-miguel"

    def test_a_pull_request_not_merged_names_no_one(self) -> None:
        assert merged_by({"merged_by": None}) is None
        assert merged_by({}) is None

    def test_a_merger_without_its_login_is_refused(self) -> None:
        with pytest.raises(ValueError, match="not as GitHub gives them") as error:
            merged_by({"merged_by": {"id": 1}})

        assert str(error.value) == (
            "pull request: not as GitHub gives them: an account without its login"
        )
