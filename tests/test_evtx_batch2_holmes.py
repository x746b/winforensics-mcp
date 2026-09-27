"""Opt-in batch 2 checks against external Holmes evidence; no evidence in Git.

The expected match stream comes directly from Rust record JSON, independently
of the production normalization, predicate, correlation, and export helpers.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from tests.test_evtx_holmes import evidence
from tests.test_evtx_transport import assert_structured, run, sdk_call


WINDOW = {"start_time": "2026-09-09T00:00:00Z", "end_time": "2026-09-10T00:00:00Z"}


@pytest.fixture(scope="module")
def security_raw(evidence):
    evtx = pytest.importorskip("evtx")
    rows = []
    for ordinal, record in enumerate(evtx.PyEvtxParser(evidence["security"]).records_json(), 1):
        event = json.loads(record["data"])["Event"]
        rows.append((ordinal, event["System"], event.get("EventData") or {}))
    return rows


def ref_ordinal(row):
    value = row["event_ref"]
    decoded = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    assert decoded["v"] == 1
    assert len(decoded["s"]) == 64
    return decoded["r"]


def call(name, arguments):
    return assert_structured(run(sdk_call(name, arguments)), arguments.get("max_chars", 12000))


def traverse(name, arguments):
    rows = []
    for _ in range(200):
        page = call(name, arguments)
        assert page["scan_complete"] is True
        assert page["total_matched_exact"] is True
        assert page["returned"] == len(page["events"])
        rows.extend(page["events"])
        if page["next_cursor"] is None:
            assert len(rows) == page["total_matched"]
            break
        assert page["returned"] > 0
        assert page["next_offset"] == len(rows)
        arguments = {**arguments, "cursor": page["next_cursor"]}
    else:
        pytest.fail("Holmes query continuation did not terminate")
    return rows


def test_subject_neq_keeps_administrator_targets(evidence, security_raw):
    ids = {4723, 4724, 4738}
    expected = [(ordinal, system, data) for ordinal, system, data in security_raw
                if system["EventID"] in ids
                and "SubjectUserName" in data
                and data["SubjectUserName"] != "Administrator"]
    rows = traverse("evtx_search", {
        "evtx_path": evidence["security"], "event_ids": sorted(ids),
        "where": {"EventData.SubjectUserName": {"neq": "Administrator"}},
        "fields": ["EventID", "EventRecordID", "EventData.SubjectUserName", "EventData.TargetUserName"],
        "compact": True, "max_chars": 4000,
    })
    assert [ref_ordinal(row) for row in rows] == [ordinal for ordinal, _, _ in expected]
    assert [row["EventRecordID"] for row in rows] == [s["EventRecordID"] for _, s, _ in expected]
    assert len({row["event_ref"] for row in rows}) == len(rows)
    retained = [row for row in rows if row.get("EventData.TargetUserName") == "Administrator"]
    assert len(retained) == 9
    assert all(row["EventData.SubjectUserName"] != "Administrator" for row in retained)
    # Raw substring exclusion loses these valid subject-filter matches.
    raw_filtered = traverse("evtx_search", {
        "evtx_path": evidence["security"], "event_ids": sorted(ids),
        "not_contains": ["Administrator"], "compact": True,
        "fields": ["EventRecordID"],
    })
    assert not ({row["event_ref"] for row in retained} & {row["event_ref"] for row in raw_filtered})


def expected_roles(raw, logon_id, ids):
    expected = []
    for ordinal, system, data in raw:
        if system["EventID"] not in ids:
            continue
        when = system["TimeCreated"]["#attributes"]["SystemTime"]
        if not (WINDOW["start_time"] <= when <= WINDOW["end_time"]):
            continue
        for role, field in (("subject", "SubjectLogonId"), ("target", "TargetLogonId")):
            value = data.get(field)
            if value is not None and int(str(value), 16) == logon_id:
                expected.append((ordinal, role, value))
    return expected


def test_rbcd_subject_correlates_to_network_logon(evidence, security_raw):
    rows = traverse("evtx_correlate_logon_id", {
        "evtx_path": evidence["security"], "logon_id": "0x3f213b",
        "event_ids": [5136, 4624], **WINDOW, "max_chars": 4000,
    })
    assert [(ref_ordinal(r), r["role"], r["logon_id"]) for r in rows] == expected_roles(
        security_raw, 0x3f213b, {5136, 4624})
    assert {(r["EventID"], r["role"]) for r in rows} == {(5136, "subject"), (4624, "target")}
    logon = next(r for r in rows if r["EventID"] == 4624)
    assert str(logon["logon_type"]) == "3"
    assert {r["normalized_logon_id"] for r in rows} == {"0x3f213b"}
    assert len({r["Computer"] for r in rows}) == 1


def test_password_chain_retains_distinct_logon_ids(evidence, security_raw):
    results = {}
    for logon_id, event_ids in (("0x17c514", [4738]), ("0x17c569", [4723])):
        rows = traverse("evtx_correlate_logon_id", {
            "evtx_path": evidence["security"], "logon_id": logon_id,
            "event_ids": event_ids, **WINDOW,
        })
        assert [(ref_ordinal(r), r["role"], r["logon_id"]) for r in rows] == expected_roles(
            security_raw, int(logon_id, 16), set(event_ids))
        assert rows
        assert {r["normalized_logon_id"] for r in rows} == {logon_id}
        assert {r["role"] for r in rows} == {"subject"}
        results[logon_id] = rows
    assert len(results["0x17c514"]) == 2
    assert len(results["0x17c569"]) == 1
    assert not ({r["event_ref"] for r in results["0x17c514"]}
                & {r["event_ref"] for r in results["0x17c569"]})


def test_complete_account_change_export_matches_raw_stream(evidence, security_raw, tmp_path):
    ids = {4723, 4724, 4738}
    expected = [(ordinal, system) for ordinal, system, _ in security_raw if system["EventID"] in ids]
    args = {"evtx_path": evidence["security"], "output_dir": str(tmp_path),
            "event_ids": sorted(ids), "max_chars": 4000}
    result = call("evtx_export", args)
    exported_path = Path(result["path"])
    assert exported_path.parent == tmp_path
    blob = exported_path.read_bytes()
    rows = [json.loads(line) for line in blob.splitlines()]
    assert result["sha256"] == hashlib.sha256(blob).hexdigest()
    assert result["exported_bytes"] == len(blob)
    assert result["exported_rows"] == len(rows) == len(expected) == 185
    assert [ref_ordinal(row) for row in rows] == [ordinal for ordinal, _ in expected]
    assert [row["EventRecordID"] for row in rows] == [s["EventRecordID"] for _, s in expected]
    assert len({row["event_ref"] for row in rows}) == len(rows)
    assert result["export_complete"] is True
    assert result["scan_complete"] is True
    assert result["total_matched_exact"] is True
    assert result["export_limit_hit"] is False
    assert result["total_matched"] == 185
    assert result["preview_returned"] == len(result["preview"]) <= 10
    assert result["preview"] == rows[:len(result["preview"])]
    assert result["preview_clipped"] is True
    # Varying the preview and response budget must not change persisted evidence.
    no_preview = call("evtx_export", {**args, "preview_rows": 0, "max_chars": 12000})
    assert no_preview["preview"] == []
    assert no_preview["sha256"] == result["sha256"]
    assert no_preview["exported_rows"] == 185
    assert no_preview["path"] != result["path"]
