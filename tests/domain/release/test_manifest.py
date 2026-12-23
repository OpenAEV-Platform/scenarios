"""The release manifest: what each item says, and how the release is named and approved."""

import datetime
import hashlib
import re
import time
from collections.abc import Iterator
from typing import Any

import pytest

from scenario_tools.domain.release.manifest import (
    SCHEMA_VERSION,
    Approval,
    Approvals,
    ArchiveFacts,
    BuiltEntry,
    PayloadFile,
    PreviousRelease,
    approval_findings,
    approvals_document,
    approvals_from_document,
    approved_manifest,
    archive_name,
    held_payload_findings,
    is_github_login,
    issued_at_text,
    manifest,
    manifest_item,
    merged_before_review_from_document,
    new_entries,
    payload_entry,
    previous_release,
    release_name,
    released_item_findings,
    released_payload_findings,
    unapproved_new_findings,
    withdrawn_findings,
)
from scenario_tools.domain.shared.finding import Severity

ID = "0b5c1a6e-4f0e-4b8e-9d2a-1c3e5f7a9b0d"
OTHER = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
ENTRY = "scenarios/techniques/easm"
SHA = "a" * 64
METADATA: dict[str, Any] = {
    "schema_version": 1,
    "external_id": ID,
    "version": "1.2.3",
    "status": "VERIFIED",
    "name": "EASM",
    "description": "Scans the exposed surface.",
    "severity": "medium",
    "category": "attack-scenario",
    "main_focus": "endpoint-protection",
    "type": "time-based",
    "platforms": ["Generic"],
    "threat": {"ttps": ["T1595"]},
    "sources": [{"url": "https://example.org"}],
    "requires": {"openaev": ">=3.261005.0", "edition": "CE", "injectors": ["x"], "executors": []},
    "payloads": [{"id": "p1", "version": "1.0.0", "sha256": SHA}],
    "targets": [],
}
ARCHIVE = ArchiveFacts(f"{ID}-1.2.3.zip", "b" * 64, 1234)
APPROVAL = Approval(122, ("alice", "bob"), "filigran", None)
MOMENT = datetime.datetime(2026, 10, 30, 9, 15, 2, tzinfo=datetime.UTC)


def test_an_item_copies_the_catalogue_facets_and_says_what_was_built_and_approved() -> None:
    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)

    assert item == {
        "external_id": ID,
        "version": "1.2.3",
        "status": "VERIFIED",
        "name": "EASM",
        "description": "Scans the exposed surface.",
        "severity": "medium",
        "category": "attack-scenario",
        "main_focus": "endpoint-protection",
        "platforms": ["Generic"],
        "threat": {"ttps": ["T1595"]},
        "type": "time-based",
        "tabletop": False,
        "requires": METADATA["requires"],
        "archive": {"name": f"{ID}-1.2.3.zip", "sha256": "b" * 64, "size": 1234},
        "payloads": [{"id": "p1", "version": "1.0.0", "sha256": SHA}],
        "approvals": {"pull_request": 122, "approvers": ["alice", "bob"]},
        "origin": "filigran",
    }


def test_an_item_of_the_community_names_its_contributor() -> None:
    approval = Approval(122, ("alice",), "community", "jdoe")

    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=approval)

    assert (item["origin"], item["contributor"]) == ("community", "jdoe")


@pytest.mark.parametrize(
    ("origin", "contributor", "why"),
    [
        ("filigran", "jdoe", "a Filigran origin names no contributor"),
        ("community", None, "a community origin names its contributor's GitHub login"),
        ("community", "JDoe", "a community origin names its contributor's GitHub login"),
        ("someone", None, "the origin 'someone' is neither filigran nor community"),
    ],
)
def test_an_origin_is_filigran_or_a_contributor_of_the_community(
    origin: str, contributor: str | None, why: str
) -> None:
    with pytest.raises(ValueError, match="origin") as error:
        Approval(1, (), origin, contributor)

    assert str(error.value) == why


def test_an_item_shares_nothing_with_the_metadata_it_copies() -> None:
    item = manifest_item(METADATA, tabletop=True, archive=ARCHIVE, approval=APPROVAL)

    item["threat"]["ttps"].append("T0000")
    item["requires"]["injectors"].append("y")

    assert METADATA["threat"] == {"ttps": ["T1595"]}
    assert METADATA["requires"]["injectors"] == ["x"]
    assert item["tabletop"] is True


def test_an_archive_is_named_by_the_scenario_and_its_version() -> None:
    assert archive_name(ID, "1.2.3") == f"{ID}-1.2.3.zip"


def test_the_manifest_lists_the_items_by_external_id() -> None:
    first = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    second = dict(first, external_id=OTHER)

    document = manifest(
        channel="edge",
        issued_at="2026-10-30T09:15:02Z",
        release="2026.10.30.1",
        items=[second, first],
        payloads=[],
    )

    assert document == {
        "schema_version": 1,
        "repository": "OpenAEV-Platform/scenarios",
        "channel": "edge",
        "issued_at": "2026-10-30T09:15:02Z",
        "release": "2026.10.30.1",
        "items": [first, second],
        "payloads": [],
    }


def test_two_items_of_one_scenario_have_no_manifest() -> None:
    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)

    with pytest.raises(ValueError, match=f"two entries have the external_id {ID}"):
        manifest(channel="edge", issued_at="x", release="y", items=[item, dict(item)], payloads=[])


@pytest.mark.parametrize("channel", ["", "beta", "EDGE"])
def test_a_channel_is_edge_or_stable(channel: str) -> None:
    with pytest.raises(ValueError, match="channel"):
        manifest(channel=channel, issued_at="x", release="y", items=[], payloads=[])


def test_the_issue_time_is_the_moment_in_utc_to_the_second() -> None:
    paris = datetime.timezone(datetime.timedelta(hours=2))
    moment = datetime.datetime(2026, 10, 30, 11, 15, 2, 999_999, tzinfo=paris)

    assert issued_at_text(moment) == "2026-10-30T09:15:02Z"


def test_a_moment_without_its_offset_has_no_issue_time() -> None:
    with pytest.raises(ValueError, match="offset"):
        issued_at_text(datetime.datetime(2026, 10, 30, 9, 15, 2))


@pytest.mark.parametrize(
    ("previous", "name"),
    [
        (None, "1.261030.0"),
        ("1.261029.4", "1.261030.0"),
        ("1.261030.0", "1.261030.1"),
        ("1.261030.9", "1.261030.10"),
        ("1.251231.3", "1.261030.0"),
        ("2026.10.29.2", "1.261030.0"),  # a name of the old form, before every new one
        ("2026.10.30.4", "1.261030.0"),
        ("2026.10.31.1", "1.261030.0"),
    ],
)
def test_a_release_is_named_by_its_format_its_day_and_its_rank_that_day(
    previous: str | None, name: str
) -> None:
    assert release_name(MOMENT, previous) == name


def test_the_major_of_a_release_name_is_the_manifest_s_schema_version() -> None:
    assert release_name(MOMENT, None).split(".")[0] == str(SCHEMA_VERSION)


def test_the_day_of_a_release_is_its_day_in_utc() -> None:
    late = datetime.datetime(
        2026, 10, 31, 1, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=2))
    )

    assert release_name(late, "1.261030.0") == "1.261030.1"


@pytest.mark.parametrize("previous", ["1.261031.0", "1.270101.0"])
def test_a_previous_release_dated_after_the_commit_is_refused(previous: str) -> None:
    with pytest.raises(ValueError, match=f"the previous release {previous} is dated after"):
        release_name(MOMENT, previous)


def test_a_previous_release_of_a_later_format_is_refused() -> None:
    with pytest.raises(ValueError, match=r"the previous release 2\.250101\.0 is of a later format"):
        release_name(MOMENT, "2.250101.0")


def test_a_day_s_last_rank_is_followed_by_none() -> None:
    assert release_name(MOMENT, "1.261030.999999998") == "1.261030.999999999"
    with pytest.raises(ValueError, match="is the day's last") as error:
        release_name(MOMENT, "1.261030.999999999")
    assert str(error.value) == (
        "the previous release 1.261030.999999999 is the day's last: no release can follow it "
        "on 2026-10-30"
    )


@pytest.mark.parametrize(
    "previous",
    [
        "2026.10.30",
        "2026.10.30.0",
        "2026.13.01.1",
        "x",
        "1.261030",
        "1.261030.01",
        "0.261030.0",
        "01.261030.0",
        "1.261330.0",
        "1.260230.0",
        "1.2610300.0",
    ],
)
def test_a_previous_release_name_that_is_none_is_refused(previous: str) -> None:
    with pytest.raises(ValueError, match="is not a release name"):
        release_name(MOMENT, previous)


COMMIT = "c" * 40


def _approvals(**entries: Any) -> dict[str, Any]:
    return {"schema_version": 1, "commit": COMMIT, "entries": entries}


def test_the_approvals_file_gives_each_entry_its_pull_request_and_its_approvers() -> None:
    document = _approvals(
        **{ENTRY: {"pull_request": 122, "approvers": ["bob", "alice"], "origin": "filigran"}},
        **{"scenarios/x/y": {"pull_request": 7, "approvers": [], "origin": "filigran"}},
    )

    assert approvals_from_document(document) == Approvals(
        COMMIT,
        {
            ENTRY: Approval(122, ("alice", "bob"), "filigran", None),
            "scenarios/x/y": Approval(7, (), "filigran", None),
        },
    )


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"entries": {}},
        {"schema_version": 2, "commit": COMMIT, "entries": {}},
        {"schema_version": 1, "commit": COMMIT, "entries": []},
        {"schema_version": 1, "commit": COMMIT, "entries": {}, "more": 1},
        {"schema_version": 1, "entries": {}},
        {"schema_version": 1, "commit": "HEAD", "entries": {}},
        _approvals(**{ENTRY: {"pull_request": 0, "approvers": [], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": True, "approvers": [], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": "122", "approvers": [], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": 1, "approvers": ["Alice"], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": 1, "approvers": ["a" * 40], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": 1, "approvers": ["-a"], "origin": "filigran"}}),
        _approvals(**{ENTRY: {"pull_request": 1, "approvers": ["a", "a"], "origin": "filigran"}}),
        _approvals(
            **{
                ENTRY: {
                    "pull_request": 1,
                    "approvers": [f"u{n}" for n in range(11)],
                    "origin": "filigran",
                }
            }
        ),
        _approvals(**{ENTRY: {"pull_request": 1}}),
        _approvals(
            **{ENTRY: {"pull_request": 1, "approvers": [], "origin": "filigran", "more": 1}}
        ),
        _approvals(**{"scenarios/x": {"pull_request": 1, "approvers": [], "origin": "filigran"}}),
        _approvals(**{"elsewhere/x/y": {"pull_request": 1, "approvers": [], "origin": "filigran"}}),
    ],
)
def test_an_approvals_file_out_of_its_shape_is_refused(document: Any) -> None:
    with pytest.raises(ValueError, match="approvals"):
        approvals_from_document(document)


def test_every_entry_needs_its_approvals_and_one_without_an_approver_is_said() -> None:
    approvals = {
        ENTRY: Approval(122, ("alice",), "filigran", None),
        "scenarios/x/unapproved": Approval(9, (), "filigran", None),
        "scenarios/x/early": Approval(73, (), "filigran", None),
    }
    entries = [ENTRY, "scenarios/x/unapproved", "scenarios/x/early", "scenarios/x/missing"]

    findings = approval_findings(entries, approvals, frozenset({73}))

    assert [(f.code, f.path, f.severity.value, f.message) for f in findings] == [
        (
            "REL-002",
            "scenarios/x/unapproved",
            "info",
            "pull request #9, the last to change this entry, has no approval, and is not listed "
            "as merged before reviews were required",
        ),
        (
            "REL-001",
            "scenarios/x/missing",
            "blocking",
            "the approvals file names no pull request for this entry",
        ),
    ]


def test_the_pull_requests_merged_before_review_are_listed_with_why() -> None:
    document = {"pull_requests": [{"number": 73, "reason": "merged before the rules"}]}

    assert merged_before_review_from_document(document) == frozenset({73})
    assert merged_before_review_from_document({"pull_requests": []}) == frozenset()


@pytest.mark.parametrize(
    "document",
    [
        None,
        {},
        {"pull_requests": {}},
        {"pull_requests": [73]},
        {"pull_requests": [{"number": 73}]},
        {"pull_requests": [{"number": 73, "reason": ""}]},
        {"pull_requests": [{"number": 0, "reason": "r"}]},
        {"pull_requests": [{"number": 73, "reason": "r"}, {"number": 73, "reason": "s"}]},
        {"pull_requests": [], "more": 1},
    ],
)
def test_a_list_of_pull_requests_merged_before_review_out_of_its_shape_is_refused(
    document: Any,
) -> None:
    with pytest.raises(ValueError, match="merged-before-review"):
        merged_before_review_from_document(document)


def test_the_previous_release_gives_its_channel_name_and_archives() -> None:
    first = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    document = manifest(
        channel="edge", issued_at="x", release="2026.10.29.4", items=[first], payloads=[]
    )

    released = previous_release(document)

    assert (released.channel, released.release) == ("edge", "2026.10.29.4")
    assert released.archives == {(ID, "1.2.3"): "b" * 64}


def test_a_scenario_of_the_previous_release_that_no_entry_has_is_refused() -> None:
    previous = PreviousRelease("edge", "2026.10.29.1", {(ID, "1.0.0"): SHA, (OTHER, "2.0.0"): SHA})

    (finding,) = withdrawn_findings(previous, {ID})

    assert (finding.code, finding.severity, finding.path, finding.field) == (
        "REL-003",
        Severity.BLOCKING,
        "",
        "",
    )
    assert finding.message == (
        f"the previous release lists the scenario {OTHER}, which no entry has: a released "
        "scenario is deprecated or revoked by a new version, never removed"
    )
    assert withdrawn_findings(previous, {ID, OTHER}) == ()


def test_what_an_entry_gives_a_release_is_its_metadata_its_kind_and_its_archive() -> None:
    built = BuiltEntry(METADATA, True, b"zip")

    assert (built.metadata, built.tabletop, built.archive) == (METADATA, True, b"zip")


PREFIX = "approvals: the file is not as the release workflow writes it: "
NEEDED = "schema_version 1 and an object of entries are needed"


@pytest.mark.parametrize(
    ("document", "why"),
    [
        ([], "it needs a schema_version, a commit and entries, and nothing else"),
        ({"schema_version": 2, "commit": COMMIT, "entries": {}}, NEEDED),
        ({"schema_version": 1, "commit": COMMIT, "entries": []}, NEEDED),
        ({"schema_version": 1, "commit": "HEAD", "entries": {}}, "'HEAD' is not a commit ID"),
        (_approvals(x={"pull_request": 1, "approvers": [], "origin": "filigran"}),
         "'x' is not the path of an entry"),
        (_approvals(**{ENTRY: {"pull_request": 1}}),
         f"{ENTRY} needs a pull request, its approvers and its origin, and nothing else"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": [], "origin": "someone"}}),
         f"{ENTRY} has an origin that is neither filigran nor community"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": [], "origin": "community"}}),
         f"{ENTRY} is of the community and names no contributor"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": [], "origin": "filigran",
                               "contributor": "jdoe"}}),
         f"{ENTRY} is Filigran's and names a contributor"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": [], "origin": "community",
                               "contributor": "J_Doe"}}),
         f"{ENTRY} has a contributor that is no GitHub login in lower case"),
        (_approvals(**{ENTRY: {"pull_request": 0, "approvers": [], "origin": "filigran"}}),
         f"{ENTRY} has no pull request number"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": [f"u{n}" for n in range(11)],
                               "origin": "filigran"}}),
         f"{ENTRY} needs a list of at most 10 approvers"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": ["a" * 40], "origin": "filigran"}}),
         f"{ENTRY} has an approver that is no GitHub login in lower case"),
        (_approvals(**{ENTRY: {"pull_request": 1, "approvers": ["a", "a"], "origin": "filigran"}}),
         f"{ENTRY} names an approver twice"),
    ],
)  # fmt: skip
def test_an_approvals_file_out_of_its_shape_says_where(document: Any, why: str) -> None:
    with pytest.raises(ValueError, match="approvals: ") as error:
        approvals_from_document(document)

    assert str(error.value) == PREFIX + why


def test_the_approvals_file_takes_its_bounds_whole() -> None:
    """The first pull request, ten approvers and a login of 39 characters are all GitHub's."""
    approvers = ["a" * 39, *(f"u{n}" for n in range(9))]
    document = _approvals(
        **{ENTRY: {"pull_request": 1, "approvers": approvers, "origin": "filigran"}}
    )

    assert approvals_from_document(document).entries == {
        ENTRY: Approval(1, tuple(sorted(approvers)), "filigran", None)
    }


def test_the_first_pull_request_may_be_merged_before_review() -> None:
    document = {"pull_requests": [{"number": 1, "reason": "the first"}]}

    assert merged_before_review_from_document(document) == frozenset({1})


def test_a_list_merged_before_review_out_of_its_shape_says_what_it_needs() -> None:
    with pytest.raises(ValueError, match="merged-before-review: ") as error:
        merged_before_review_from_document({})

    assert str(error.value) == (
        "merged-before-review: must list pull_requests, each a number with a reason, once"
    )


def test_a_channel_out_of_the_list_is_named_with_the_list() -> None:
    with pytest.raises(ValueError, match="channel") as error:
        manifest(channel="beta", issued_at="x", release="y", items=[], payloads=[])

    assert str(error.value) == "the channel 'beta' is not one of edge, stable"


def test_a_moment_without_its_offset_says_so() -> None:
    with pytest.raises(ValueError, match="offset") as error:
        issued_at_text(datetime.datetime(2026, 10, 30))

    assert str(error.value) == "a moment without its offset from UTC is no time of issue"


@pytest.fixture
def far_from_utc(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The machine's zone fourteen hours ahead of UTC, where the day often differs."""
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.usefixtures("far_from_utc")
def test_the_issue_time_and_the_day_are_utc_s_whatever_the_machine_s_zone() -> None:
    late = datetime.datetime(2026, 10, 30, 21, 0, tzinfo=datetime.UTC)  # the 31st in Kiritimati

    assert issued_at_text(late) == "2026-10-30T21:00:00Z"
    assert release_name(late, None) == "1.261030.0"
    assert release_name(late, "1.261030.0") == "1.261030.1"


def _released(item: dict[str, Any]) -> PreviousRelease:
    return previous_release(
        manifest(channel="edge", issued_at="x", release="r", items=[item], payloads=[])
    )


def test_a_released_version_that_says_otherwise_of_the_scenario_is_refused() -> None:
    before = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    now = manifest_item(
        dict(METADATA, status="DEPRECATED", name="EASM again"),
        tabletop=False,
        archive=ARCHIVE,
        approval=APPROVAL,
    )

    (finding,) = released_item_findings(ENTRY, now, _released(before))

    assert (finding.code, finding.severity, finding.path, finding.field) == (
        "VER-020",
        Severity.BLOCKING,
        f"{ENTRY}/scenario.yaml",
        "/version",
    )
    assert finding.message == (
        "version 1.2.3 was released saying otherwise of name, status, and a released version "
        "never changes: raise the version"
    )


def test_a_released_version_built_again_as_it_was_is_no_finding() -> None:
    before = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    approved_again = manifest_item(
        METADATA,
        tabletop=False,
        archive=ARCHIVE,
        approval=Approval(200, ("carol",), "filigran", None),
    )
    raised = manifest_item(
        dict(METADATA, version="1.3.0", status="DEPRECATED"),
        tabletop=False,
        archive=ARCHIVE,
        approval=APPROVAL,
    )

    assert released_item_findings(ENTRY, approved_again, _released(before)) == ()
    assert released_item_findings(ENTRY, raised, _released(before)) == ()


def test_a_version_released_before_its_origin_was_said_is_no_finding() -> None:
    """The origin is the release's to compute, as the approvals are: a version released before
    it was said gains it without changing."""
    now = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    before = {key: value for key, value in now.items() if key != "origin"}

    assert released_item_findings(ENTRY, now, _released(before)) == ()


def test_a_previous_release_listing_a_scenario_twice_is_refused() -> None:
    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    document = {"channel": "edge", "release": "r", "items": [item, dict(item, version="2.0.0")]}

    with pytest.raises(ValueError, match=f"the previous release lists {ID} twice"):
        previous_release(document)


def test_what_only_one_release_says_of_a_version_is_a_change() -> None:
    now = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)
    said = {key: value for key, value in now.items() if key not in {"archive", "approvals"}}
    previous = PreviousRelease("edge", "r", {}, {(ID, "1.2.3"): dict(said, more=1)})

    (finding,) = released_item_findings(ENTRY, now, previous)

    assert "saying otherwise of more," in finding.message


def test_the_approvals_document_is_what_build_reads() -> None:
    entries = {
        "scenarios/x/b": Approval(12, ("bob",), "filigran", None),
        "scenarios/x/a": Approval(7, (), "community", "jdoe"),
    }

    document = approvals_document(Approvals(COMMIT, entries))

    assert document == {
        "schema_version": 1,
        "commit": COMMIT,
        "entries": {
            "scenarios/x/a": {
                "pull_request": 7,
                "approvers": [],
                "origin": "community",
                "contributor": "jdoe",
            },
            "scenarios/x/b": {"pull_request": 12, "approvers": ["bob"], "origin": "filigran"},
        },
    }
    assert list(document["entries"]) == ["scenarios/x/a", "scenarios/x/b"]
    assert approvals_from_document(document) == Approvals(COMMIT, entries)


@pytest.mark.parametrize(
    ("login", "fit"),
    [("alice", True), ("a-b", True), ("a" * 39, True), ("a" * 40, False), ("Alice", False),
     ("-a", False), ("a--b", False), ("a_b", False), ("", False), (1, False)],
)  # fmt: skip
def test_a_github_login_is_one_in_lower_case_as_github_allows(login: object, fit: bool) -> None:
    assert is_github_login(login) is fit


def _version(payload: str, version: str, data: bytes = b"{}\n", sha256: str = SHA) -> PayloadFile:
    return PayloadFile(payload, version, sha256, f"id-{payload}-{version}", data)


def test_a_payload_version_is_listed_with_its_two_hashes_and_its_file() -> None:
    entry = payload_entry(_version("process-discovery-ps", "1.1.0", b'{"a": 1}\n'))

    assert entry == {
        "payload": "process-discovery-ps",
        "version": "1.1.0",
        "sha256": SHA,
        "openaev_id": "id-process-discovery-ps-1.1.0",
        "file": {
            "name": "process-discovery-ps-1.1.0.json",
            "sha256": hashlib.sha256(b'{"a": 1}\n').hexdigest(),
            "size": 9,
        },
    }


def test_the_manifest_lists_the_payload_versions_by_slug_then_by_semantic_version() -> None:
    later, first, other = (
        payload_entry(_version("ps", "1.10.0")),
        payload_entry(_version("ps", "1.9.0")),
        payload_entry(_version("a-first", "2.0.0")),
    )

    document = manifest(
        channel="edge", issued_at="x", release="y", items=[], payloads=[later, other, first]
    )

    assert document["payloads"] == [other, first, later]


def test_an_empty_catalogue_is_listed_as_no_payload() -> None:
    document = manifest(channel="edge", issued_at="x", release="y", items=[], payloads=[])

    assert document["payloads"] == []


def test_a_payload_version_given_twice_has_no_manifest() -> None:
    entry = payload_entry(_version("ps", "1.0.0"))

    with pytest.raises(ValueError, match=r"two payload versions are ps 1\.0\.0"):
        manifest(channel="edge", issued_at="x", release="y", items=[], payloads=[entry, entry])


def _previous_with(*entries: dict[str, Any]) -> PreviousRelease:
    return previous_release(
        manifest(channel="edge", issued_at="x", release="r", items=[], payloads=list(entries))
    )


def test_a_released_payload_version_with_another_hash_or_file_is_refused() -> None:
    released = payload_entry(_version("ps", "1.0.0"))
    previous = _previous_with(released)
    other_hash = payload_entry(_version("ps", "1.0.0", sha256="c" * 64))
    other_file = payload_entry(_version("ps", "1.0.0", data=b'{"b": 2}\n'))
    message = (
        "the previous release lists ps 1.0.0 with another hash or another file, and a released "
        "version never changes: add a new version"
    )

    assert released_payload_findings(previous, [released]) == ()
    for changed in (other_hash, other_file):
        (found,) = released_payload_findings(previous, [changed])
        assert (found.code, found.severity, found.path, found.field, found.message) == (
            "VER-021",
            Severity.BLOCKING,
            "payloads/ps/1.0.0.json",
            "",
            message,
        )


def test_a_payload_version_the_previous_release_does_not_list_is_new() -> None:
    previous = _previous_with(payload_entry(_version("ps", "1.0.0")))

    released, later = payload_entry(_version("ps", "1.0.0")), payload_entry(_version("ps", "1.1.0"))

    assert released_payload_findings(previous, [released, later]) == ()


def test_a_released_payload_version_the_catalogue_no_longer_holds_is_refused() -> None:
    previous = _previous_with(payload_entry(_version("ps", "1.0.0")))

    (found,) = released_payload_findings(previous, [payload_entry(_version("ps", "1.1.0"))])

    assert (found.code, found.severity, found.path, found.message) == (
        "VER-021",
        Severity.BLOCKING,
        "payloads/ps/1.0.0.json",
        "the previous release lists ps 1.0.0, which the catalogue no longer holds, and a "
        "released version never goes: put its file back",
    )
    assert released_payload_findings(previous, []) == (found,)


def test_every_released_payload_version_is_compared_after_an_unchanged_one() -> None:
    first, second = payload_entry(_version("a", "1.0.0")), payload_entry(_version("b", "1.0.0"))
    previous = _previous_with(first, second)
    changed = payload_entry(_version("b", "1.0.0", sha256="c" * 64))

    (found,) = released_payload_findings(previous, [first, changed])

    assert (found.path, "with another hash or another file" in found.message) == (
        "payloads/b/1.0.0.json",
        True,
    )


def test_a_previous_release_listing_a_payload_version_twice_is_refused() -> None:
    entry = payload_entry(_version("ps", "1.0.0"))
    document = manifest(channel="edge", issued_at="x", release="r", items=[], payloads=[entry])
    document["payloads"].append(payload_entry(_version("ps", "1.0.0", sha256="c" * 64)))

    with pytest.raises(ValueError, match=r"the previous release lists ps 1\.0\.0 twice"):
        previous_release(document)


def _unapproved() -> dict[str, Any]:
    return {"schema_version": 1, "repository": "OpenAEV-Platform/scenarios", "release": "x"}


def test_approving_a_manifest_names_its_approver_and_changes_nothing_else() -> None:
    document = _unapproved()

    approved = approved_manifest(document, "laugiov", "manual")

    assert approved == {**_unapproved(), "release_approver": "laugiov", "release_mode": "manual"}
    assert document == _unapproved()


def test_an_automatic_release_says_so() -> None:
    approved = approved_manifest(_unapproved(), "laugiov", "automatic")

    assert approved["release_mode"] == "automatic"


@pytest.mark.parametrize("mode", ["", "Manual", "auto", None])
def test_a_release_mode_is_manual_or_automatic(mode: Any) -> None:
    with pytest.raises(ValueError, match=r"^cannot approve it: the mode is manual or automatic$"):
        approved_manifest(_unapproved(), "laugiov", mode)


@pytest.mark.parametrize(
    ("document", "why"),
    [
        ([], "a manifest is an object"),
        ({**_unapproved(), "repository": "someone/else"}, "it is a manifest of another repository"),
        ({**_unapproved(), "release_approver": "alice"}, "it is already approved"),
        ({**_unapproved(), "release_mode": "manual"}, "it is already approved"),
    ],
)
def test_a_manifest_that_cannot_be_approved_is_refused(document: Any, why: str) -> None:
    with pytest.raises(ValueError, match=f"^cannot approve it: {re.escape(why)}$"):
        approved_manifest(document, "laugiov", "manual")


@pytest.mark.parametrize("login", ["", "Laugiov", "-alice", "alice--bob", "a" * 40, "al ice"])
def test_the_approver_is_a_github_login_in_lower_case(login: str) -> None:
    with pytest.raises(ValueError, match="no GitHub login in lower case"):
        approved_manifest(_unapproved(), login, "manual")


def test_a_new_version_without_an_approver_is_refused_with_its_pull_request() -> None:
    approvals = {
        "scenarios/a/none": Approval(9, (), "filigran", None),
        "scenarios/a/approved": Approval(10, ("alice",), "filigran", None),
    }

    found = unapproved_new_findings(
        ["scenarios/a/approved", "scenarios/a/unlisted", "scenarios/a/none"], approvals
    )

    assert [(f.code, f.severity, f.path, f.field, f.message) for f in found] == [
        (
            "REL-004",
            Severity.BLOCKING,
            "scenarios/a/none",
            "",
            "pull request #9, the last to change this entry, has no valid approval, and its "
            "version is new: it is not published without one; approve a new pull request that "
            "changes it",
        )
    ]


def test_an_entry_is_new_when_no_previous_release_holds_its_version() -> None:
    previous = PreviousRelease("edge", "r", {(ID, "1.2.3"): SHA, (OTHER, "1.0.0"): SHA})
    versions = {
        "scenarios/a/released": (ID, "1.2.3"),
        "scenarios/a/changed": (OTHER, "1.1.0"),
        "scenarios/a/added": ("c" * 8, "1.0.0"),
    }

    assert new_entries(versions, previous) == ("scenarios/a/changed", "scenarios/a/added")


def test_every_entry_is_new_on_a_first_release() -> None:
    assert new_entries({"scenarios/a/x": (ID, "1.2.3")}, None) == ("scenarios/a/x",)


def test_a_payload_version_no_previous_release_lists_waits_for_a_person() -> None:
    listed = [{"payload": "ps", "version": "1.0.0"}, {"payload": "ps", "version": "1.1.0"}]
    previous = PreviousRelease("edge", "r", {}, payloads={("ps", "1.0.0"): ("a", "b")})

    found = held_payload_findings(listed, previous)

    assert [(f.code, f.severity, f.path, f.field, f.message) for f in found] == [
        (
            "REL-005",
            Severity.BLOCKING,
            "payloads/ps/1.1.0.json",
            "",
            "ps 1.1.0 is a new payload version: it waits for a manual release",
        )
    ]
    assert [f.path for f in held_payload_findings(listed, None)] == [
        "payloads/ps/1.0.0.json",
        "payloads/ps/1.1.0.json",
    ]


def test_an_item_auto_merge_approved_says_its_mode() -> None:
    approval = Approval(122, (), "filigran", None, automatic=True)

    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=approval)

    assert item["approvals"] == {"pull_request": 122, "approvers": [], "mode": "automatic"}


def test_an_item_a_person_approved_says_no_mode() -> None:
    item = manifest_item(METADATA, tabletop=False, archive=ARCHIVE, approval=APPROVAL)

    assert item["approvals"] == {"pull_request": 122, "approvers": ["alice", "bob"]}


def test_an_automatic_approval_leaves_the_next_entries_judged() -> None:
    approvals = {
        "scenarios/x/a": Approval(1, (), "filigran", None, automatic=True),
        "scenarios/x/b": Approval(2, (), "filigran", None),
    }

    found = approval_findings(["scenarios/x/a", "scenarios/x/b"], approvals, frozenset())

    assert [(f.code, f.path) for f in found] == [("REL-002", "scenarios/x/b")]
