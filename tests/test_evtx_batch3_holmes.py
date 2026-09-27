"""Batch 3 against hash-verified external Holmes artifacts, never checked in."""
from __future__ import annotations

from collections import Counter
import json

import pytest

from tests.test_evtx_holmes import evidence
from tests.test_evtx_transport import assert_structured, run, sdk_call


def call(name, args):
    return assert_structured(run(sdk_call(name, args)), args.get("max_chars", 12000))


@pytest.fixture(scope="module")
def raw_ntlm(evidence):
    evtx = pytest.importorskip("evtx")
    return [json.loads(row["data"])["Event"]
            for row in evtx.PyEvtxParser(evidence["ntlm"]).records_json()]


def collect(args):
    rows = []
    for _ in range(100):
        page = call("evtx_ntlm_operational_summary", args)
        assert page["returned"] == len(page["events"])
        assert page["scan_complete"] is True
        assert page["total_matched_exact"] is True
        rows.extend(page["events"])
        if page["next_cursor"] is None:
            assert len(rows) == page["total_matched"]
            return rows, page
        assert page["returned"] > 0
        assert page["next_offset"] == len(rows)
        args = {**args, "cursor": page["next_cursor"]}
    pytest.fail("Holmes NTLM continuation failed to terminate")


def test_default_bounded_summary_surfaces_control_and_detail(evidence):
    data = call("evtx_ntlm_operational_summary", {"evtx_path": evidence["ntlm"]})
    assert data["matched_events"] == 46
    control = next(row for row in data["events"]
                   if row["process"] == "winupdate" and row["user"] == "afenwick")
    assert control["count"] == 1
    assert control["EventID"] == 4021
    assert control["first_timestamp"] == control["last_timestamp"] == "2026-09-09T20:44:11.745044Z"
    assert control["status"] is None
    assert control["status_outcome"] == "unknown"
    detail = call("evtx_get_event", {
        "evtx_path": evidence["ntlm"], "event_ref": control["event_ref"],
    })["event"]
    assert detail["EventRecordID"] == 44
    assert detail["TimeCreated"] == control["first_timestamp"]
    assert detail["EventData"]["ProcessName"] == "winupdate"
    assert detail["EventData"]["Username"] == "afenwick"
    assert "Status" not in detail["EventData"]


def test_all_ntlm_group_counts_and_bounds_match_raw_backend(evidence, raw_ntlm):
    groups, page = collect({"evtx_path": evidence["ntlm"], "limit": 2, "max_chars": 12000})
    assert sum(group["count"] for group in groups) == page["matched_events"] == len(raw_ntlm) == 46
    totals = Counter()
    for group in groups:
        totals[group["EventID"]] += group["count"]
        assert group["first_timestamp"] <= group["last_timestamp"]
    assert totals == Counter(row["System"]["EventID"] for row in raw_ntlm) == {4021: 5, 4022: 10, 4023: 31}
    assert len({group["event_ref"] for group in groups}) == len(groups)
    timestamps = [row["System"]["TimeCreated"]["#attributes"]["SystemTime"] for row in raw_ntlm]
    assert min(group["first_timestamp"] for group in groups) == min(timestamps)
    assert max(group["last_timestamp"] for group in groups) == max(timestamps)
    assert page["overview"]["event_id_counts"] == {"4021": 5, "4022": 10, "4023": 31}
    assert page["overview"]["first_timestamp"] == min(timestamps)
    assert page["overview"]["last_timestamp"] == max(timestamps)
    assert any(group["process"] == "svchost (WinRM)" for group in groups)


def test_unaggregated_all_records_and_explicit_rarity(evidence, raw_ntlm):
    rows, page = collect({"evtx_path": evidence["ntlm"], "aggregate": False,
                          "order": "chronological", "limit": 5})
    assert len(rows) == 46
    assert [row["EventRecordID"] for row in rows] == [row["System"]["EventRecordID"] for row in raw_ntlm]
    assert len({row["event_ref"] for row in rows}) == 46
    expected_pairs = Counter((row["System"]["Computer"],
                              row["EventData"].get("DomainName"),
                              row["EventData"].get("ProcessName"),
                              row["EventData"].get("Username")) for row in raw_ntlm)
    rare, unusual = collect({"evtx_path": evidence["ntlm"], "aggregate": False,
                            "unusual_only": True, "rarity_threshold": 1})
    assert 0 < len(rare) < len(rows)
    assert unusual["matched_events"] == 46
    assert any(row["process"] == "winupdate" and row["user"] == "afenwick" for row in rare)
    for row in rare:
        assert expected_pairs[(row["Computer"], row["domain"], row["process"], row["user"])] == 1
        assert row["pair_frequency"] == 1


def test_actual_malformed_descriptor_is_source_placeholder(evidence):
    page = call("evtx_search", {
        "evtx_path": evidence["security"], "event_ids": [5136],
        "contains": ["msDS-AllowedToActOnBehalfOfOtherIdentity"],
        "fields": ["EventID", "EventRecordID", "TimeCreated", "EventData.AttributeValue"],
        "compact": True,
    })
    assert page["returned"] == 1
    row = page["events"][0]
    assert row["EventData.AttributeValue"] == "Malformed Security Descriptor"
    result = call("evtx_describe_security_descriptor", {
        "evtx_path": evidence["security"], "event_ref": row["event_ref"], "encoding": "hex",
    })
    assert result["event_ref"] == row["event_ref"]
    assert result["event"]["EventRecordID"] == row["EventRecordID"]
    assert result["raw_value"] == "Malformed Security Descriptor"
    assert result["parse_complete"] is False
    assert result["parse_status"] == "source_placeholder"
    assert result["owner"] is None
    assert result["group"] is None
    assert not (result.get("dacl") or {}).get("aces")
    assert "S-1-" not in json.dumps(result)
