"""Bounded LUID correlation keeps subject/target and host context distinct."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from .test_evtx_query import source, record
from winforensics_mcp.parsers.evtx_correlation import correlate_evtx_logon_id, normalize_logon_id

START = datetime(2026, 9, 9, tzinfo=timezone.utc)
END = START + timedelta(days=1)


def query(path, **kwargs):
    return correlate_evtx_logon_id(path, "0x12", START, END, **kwargs)


def test_roles_hosts_original_ids_and_paginated_rows(source):
    path, state = source
    first = record(1, data={"SubjectLogonId": "0x0012", "TargetLogonId": "18", "SubjectUserName": "admin",
                            "TargetUserName": "alice", "LogonType": "3", "IpAddress": "10.0.0.2"})
    second = json.loads(record(2, data={"TargetLogonId": "0X12", "TargetUserName": "bob"})["data"])
    second["Event"]["System"]["Computer"] = "OTHER"
    state.records = [first, {"data": json.dumps(second)}]
    page1 = query(path, limit=1)
    page2 = query(path, limit=1, cursor=page1["next_cursor"])
    page3 = query(path, limit=1, cursor=page2["next_cursor"])
    rows = [p["events"][0] for p in (page1, page2, page3)]
    assert [r["role"] for r in rows] == ["subject", "target", "target"]
    assert [r["user"] for r in rows] == ["admin", "alice", "bob"]
    assert [r["logon_id"] for r in rows] == ["0x0012", "18", "0X12"]
    assert {r["normalized_logon_id"] for r in rows} == {"0x12"}
    assert rows[0]["event_ref"] == rows[1]["event_ref"] != rows[2]["event_ref"]
    assert rows[0]["Computer"] != rows[2]["Computer"]
    assert rows[1]["logon_type"] == "3" and rows[1]["ip"] == "10.0.0.2"
    assert page1["total_matched"] == 3 and page3["result_set_complete"] and state.calls == 1
    assert query(path, computer="other")["total_matched"] == 1


@pytest.mark.parametrize("bad", [True, -1, 2**64, 1.5, "-1", "0x", "xyz", "18446744073709551616", "0x10000000000000000"])
def test_invalid_luid(bad):
    with pytest.raises(ValueError, match="logon_id"):
        normalize_logon_id(bad)


@pytest.mark.parametrize("good", [18, "18", "00018", "0x0012", "0X12"])
def test_equivalent_luid_forms(good):
    assert normalize_logon_id(good) == "0x12"


@pytest.mark.parametrize("start,end", [(None, END), (START, None), (START.replace(tzinfo=None), END),
    (END, START), (START, START + timedelta(days=7, seconds=1)), ("bad", END)])
def test_invalid_time_window(source, start, end):
    with pytest.raises(ValueError):
        correlate_evtx_logon_id(source[0], "18", start, end)


def test_scan_cap_errors_and_time_filter_diagnostics(source):
    path, state = source
    badtime = json.loads(record(1, data={"TargetLogonId": "18"})["data"])
    badtime["Event"]["System"]["TimeCreated"] = None
    state.records = [{"data": json.dumps(badtime)}, record(2, data={"TargetLogonId": "18"}), ValueError("bad slot")]
    capped = query(path, max_scan=2)
    assert capped["returned"] == 1 and capped["scan_limit_hit"]
    assert capped["time_filter_errors"] == 1 and not capped["result_set_complete"]
    full = query(path)
    assert full["scan_complete"] and full["parse_errors"] == 1 and not full["total_matched_exact"]
    assert query(path, computer="other")["time_filter_errors"] == 0


def test_changed_correlation_options_reject_cursor_and_time_bounds_include_edges(source):
    path, state = source
    state.records = [record(1, data={"SubjectLogonId": "18", "TargetLogonId": "18"})]
    first = query(path, limit=1)
    for options in ({"computer": "other"}, {"max_scan": 2}, {"event_ids": [4625]}):
        with pytest.raises(ValueError, match="changed"):
            query(path, cursor=first["next_cursor"], **options)
    with pytest.raises(ValueError, match="changed"):
        correlate_evtx_logon_id(path, "19", START, END, cursor=first["next_cursor"])
    instant = datetime(2026, 9, 9, 20, 44, 11, 745044, tzinfo=timezone.utc)
    assert correlate_evtx_logon_id(path, 18, instant, instant)["total_matched"] == 2
    assert correlate_evtx_logon_id(path, 18, START, instant - timedelta(microseconds=1))["total_matched"] == 0
