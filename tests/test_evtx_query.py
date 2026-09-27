"""Synthetic contracts for EVTX scan scopes, projection, and source identity."""
import base64
import json
import os
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from winforensics_mcp.parsers import evtx_parser as evtx


def record(number, *, event_id=4624, data=None, user_data=None):
    return {"data": json.dumps({"Event": {
        "System": {"EventRecordID": str(number), "EventID": event_id,
                   "TimeCreated": {"#attributes": {"SystemTime": "2026-09-09T20:44:11.7450447Z"}},
                   "Computer": "dc.example.test", "Provider": {"#attributes": {"Name": "Security"}}},
        "EventData": data or {"ProcessName": "a.exe", "TargetLogonId": "0x003f213b"},
        "UserData": user_data or {},
    }})}


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "source.evtx"
    path.write_bytes(b"synthetic records supplied by backend")
    state = SimpleNamespace(records=[record(i) for i in range(1, 6)], calls=0, reads=0)

    class Parser:
        def __init__(self, path):
            state.calls += 1

        def records_json(self):
            for item in state.records:
                state.reads += 1
                yield item

    monkeypatch.setattr(evtx, "_evtx_rust", SimpleNamespace(PyEvtxParser=Parser), raising=False)
    monkeypatch.setattr(evtx, "EVTX_AVAILABLE", True)
    monkeypatch.setattr(evtx, "EVTX_RUST_AVAILABLE", True)
    evtx.evtx_clear_cache()
    yield path, state
    evtx.evtx_clear_cache()


def ids(page):
    return [row["EventRecordID"] for row in page["events"]]


def test_scan_prefix_cache_never_poisoned(source):
    path, state = source
    capped = evtx.get_evtx_events(path, max_scan=2)
    assert ids(capped) == ["1", "2"]
    assert capped["scanned_records"] == 2
    assert state.reads == 3  # One raw lookahead, not counted or normalized.
    assert capped["scan_limit_hit"] and capped["truncated"]
    assert not capped["scan_complete"] and not capped["total_matched_exact"]
    assert not capped["result_set_complete"]
    assert capped["next_offset"] is None and capped["next_cursor"] is None
    complete = evtx.get_evtx_events(path, max_scan=9)
    assert ids(complete) == ["1", "2", "3", "4", "5"]
    assert complete["scan_complete"] and complete["total_matched_exact"]
    assert complete["result_set_complete"] and not complete["truncated"]
    assert state.calls == 2
    assert ids(evtx.get_evtx_events(path, max_scan=2)) == ["1", "2"]
    assert state.calls == 2
    assert ids(evtx.get_evtx_events(path, max_scan=1)) == ["1"]


def test_exact_scan_boundary_and_empty_source(source):
    path, state = source
    boundary = evtx.get_evtx_events(path, max_scan=5)
    assert boundary["scan_complete"] and not boundary["scan_limit_hit"]
    assert boundary["scanned_records"] == 5
    state.records = []
    evtx.evtx_clear_cache()
    empty = evtx.get_evtx_events(path, offset=100)
    assert empty["events"] == [] and empty["returned"] == empty["scanned_records"] == 0
    assert empty["result_set_complete"] and empty["total_matched_exact"]
    assert empty["next_cursor"] is None


def test_errors_count_toward_scan_and_survive_cache(source):
    path, state = source
    state.records = [record(1), ValueError("bad slot"), {"data": "{"}, record(4)]
    capped = evtx.get_evtx_events(path, max_scan=3)
    assert ids(capped) == ["1"]
    assert capped["parse_errors"] == 2 and capped["scanned_records"] == 3
    assert capped["scan_limit_hit"]
    complete = evtx.get_evtx_events(path, max_scan=4)
    assert ids(complete) == ["1", "4"]
    assert complete["scan_complete"] and not complete["total_matched_exact"]
    assert complete["parse_errors"] == 2 and not complete["result_set_complete"]
    assert evtx.get_evtx_events(path, max_scan=4)["parse_errors"] == 2
    assert evtx.get_evtx_event(path, complete["events"][1]["event_ref"])["EventRecordID"] == "4"


def test_cursor_traversal_limit_may_change(source):
    path, _ = source
    first = evtx.get_evtx_events(path, limit=2)
    second = evtx.get_evtx_events(path, limit=1, cursor=first["next_cursor"])
    third = evtx.get_evtx_events(path, limit=9, cursor=second["next_cursor"])
    assert ids(first) + ids(second) + ids(third) == ["1", "2", "3", "4", "5"]
    assert second["offset"] == 2 and third["offset"] == 3
    assert first["query_ref"] == second["query_ref"] == third["query_ref"]
    assert third["next_cursor"] is None and third["result_set_complete"]
    assert not first["result_set_complete"]
    recomputed = evtx.make_evtx_cursor(first["query_ref"], 1)
    assert ids(evtx.get_evtx_events(path, limit=2, cursor=recomputed)) == ["2", "3"]


@pytest.mark.parametrize("change", [{"event_ids": [4625]}, {"contains": ["a"]},
    {"not_contains": ["z"]}, {"provider": "Other"}, {"fields": ["Computer"]},
    {"compact": True}, {"timestamp_precision": "both"}, {"max_scan": 12},
    {"start_time": datetime(2026, 1, 1, tzinfo=timezone.utc)}])
def test_cursor_rejects_changed_query(source, change):
    path, _ = source
    first = evtx.get_evtx_events(path, limit=1)
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_events(path, cursor=first["next_cursor"], **change)


def test_cursor_and_detail_reject_same_size_nanosecond_source_change(source):
    path, state = source
    first = evtx.get_evtx_events(path, limit=1)
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1))
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_events(path, cursor=first["next_cursor"])
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_event(path, first["events"][0]["event_ref"])
    evtx.get_evtx_events(path)
    assert state.calls == 2


@pytest.mark.parametrize("cursor", ["", "%%%", "a", "a" * 2049,
    base64.urlsafe_b64encode(b'[]').decode().rstrip("="),
    base64.urlsafe_b64encode(b'{"v":2}').decode().rstrip("=")])
def test_malformed_cursor(source, cursor):
    with pytest.raises(ValueError, match="cursor"):
        evtx.get_evtx_events(source[0], cursor=cursor)


def test_conflicting_offset_and_cursor(source):
    first = evtx.get_evtx_events(source[0], limit=1)
    with pytest.raises(ValueError, match="conflicts"):
        evtx.get_evtx_events(source[0], cursor=first["next_cursor"], offset=2)


def test_projection_aliases_precision_and_cache_immutability(source):
    path, state = source
    state.records = [record(1, user_data={"Log": {"ClientIP": "10.0.0.1"}}),
                     record(2, data={"Other": "x"})]
    page = evtx.get_evtx_events(path, fields=["EventRecordID", "System.TimeCreated", "ProcessName",
                                             "UserData.Log.ClientIP", "EventData.Missing"],
                                timestamp_precision="both")
    row = page["events"][0]
    assert row["System.TimeCreated"] == "2026-09-09T20:44:11.7450447Z"
    assert row["timestamp_second"] == "2026-09-09 20:44:11"
    assert row["ProcessName"] == "a.exe" and row["UserData.Log.ClientIP"] == "10.0.0.1"
    assert "EventData.Missing" not in row and "ProcessName" not in page["events"][1]
    compact = evtx.get_evtx_events(path, compact=True)
    assert "EventData" not in compact["events"][0]
    assert compact["events"][0]["EventData.TargetLogonId"] == "0x003f213b"
    full = evtx.get_evtx_events(path)
    full["events"][0]["EventData"]["ProcessName"] = "MUTATED"
    assert evtx.get_evtx_events(path)["events"][0]["EventData"]["ProcessName"] == "a.exe"
    detail = evtx.get_evtx_event(path, row["event_ref"])
    assert "_raw_xml" not in detail and "timestamp_second" not in detail
    detail["UserData"].clear()
    assert evtx.get_evtx_event(path, row["event_ref"])["UserData"]
    assert evtx.get_evtx_event(path, row["event_ref"], include_raw=True)["_raw_xml"] == state.records[0]["data"]
    evtx.evtx_clear_cache()
    assert evtx.get_evtx_event(path, row["event_ref"])["EventRecordID"] == "1"


def test_unknown_and_ambiguous_fields(source):
    path, state = source
    state.records = [record(1, user_data={"Log": {"ProcessName": "b.exe"}})]
    with pytest.raises(ValueError, match="Ambiguous"):
        evtx.get_evtx_events(path, fields=["ProcessName"])
    with pytest.raises(ValueError, match="Unknown"):
        evtx.get_evtx_events(path, fields=["NoSuchAlias"])
    assert evtx.get_evtx_events(path, event_ids=[123], fields=["EventData.Absent"])["events"] == []
    assert evtx.get_evtx_events(path, fields=["UserData.Log.ProcessName"])["events"][0]["UserData.Log.ProcessName"] == "b.exe"


@pytest.mark.parametrize("option", [{"limit": 0}, {"limit": True}, {"offset": -1},
    {"max_scan": 0}, {"max_scan": 1.5}, {"fields": []}, {"fields": "Computer"},
    {"compact": "true"}, {"timestamp_precision": "second"}])
def test_invalid_options(source, option):
    with pytest.raises(ValueError):
        evtx.get_evtx_events(source[0], **option)


def test_filters_and_security_wrapper(source):
    path, state = source
    state.records = [record(1, event_id=4625), record(2), record(3, data={"ProcessName": "b.exe"})]
    page = evtx.search_security_events(path, "logon", compact=True, fields=["EventRecordID"], limit=1)
    assert ids(page) == ["2"] and page["total_matched"] == 2
    assert ids(evtx.search_security_events(path, "logon", compact=True, fields=["EventRecordID"],
                                          cursor=page["next_cursor"])) == ["3"]
    assert ids(evtx.get_evtx_events(path, contains=["A.EXE"], not_contains=["4625"])) == ["2"]


def test_python_backend_records_and_refs(source, monkeypatch):
    path, _ = source
    xml = '<Event><System><EventID>4624</EventID><EventRecordID>0007</EventRecordID><TimeCreated SystemTime="2026-09-09T22:44:11.7450447+02:00"/><Computer>host</Computer></System><EventData><Data Name="TargetLogonId">0x0012</Data></EventData><UserData><Log><UserName>user</UserName></Log></UserData></Event>'

    class Backend:
        def __init__(self, path):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def records(self):
            for text in [xml, "<invalid", xml]:
                yield SimpleNamespace(xml=lambda text=text: text)

    monkeypatch.setattr(evtx, "EVTX_RUST_AVAILABLE", False)
    monkeypatch.setattr(evtx, "Evtx", Backend, raising=False)
    page = evtx.get_evtx_events(path, timestamp_precision="both")
    assert ids(page) == ["0007", "0007"]
    assert page["parse_errors"] == 1 and page["scanned_records"] == 3
    assert page["scan_complete"] and not page["total_matched_exact"]
    assert page["events"][0]["timestamp_second"] == "2026-09-09 20:44:11"
    assert page["events"][0]["TimeCreated"].endswith("+02:00")
    assert page["events"][0]["event_ref"] != page["events"][1]["event_ref"]
    detail = evtx.get_evtx_event(path, page["events"][1]["event_ref"])
    assert detail["EventData"]["TargetLogonId"] == "0x0012"
    assert detail["UserData"]["Log.UserName"] == "user"


def test_absent_standard_alias_does_not_create_false_ambiguity(source):
    path, state = source
    page = evtx.get_evtx_events(path, fields=["Status", "NtlmVersion", "NtlmUsageReason"])
    assert set(page["events"][0]) == {"event_ref"}
    state.records = [record(1, user_data={"Log": {"Status": "OK"}})]
    evtx.evtx_clear_cache()
    assert evtx.get_evtx_events(path, fields=["Status"])["events"][0]["Status"] == "OK"


def test_time_bounds_reject_naive_and_reversed(source):
    path, _ = source
    naive = datetime(2026, 9, 9, 20, 44, 11)
    aware = naive.replace(tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="timezone"):
        evtx.get_evtx_events(path, start_time=naive)
    with pytest.raises(ValueError, match="after"):
        evtx.get_evtx_events(path, start_time=aware, end_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
    with pytest.raises(ValueError, match="datetime"):
        evtx.get_evtx_events(path, start_time="2026-01-01")


def test_detail_lookup_cannot_scan_unbounded_forged_reference(source):
    path, state = source
    forged = evtx._event_ref(evtx._cache_key(path), 1_000_001)
    with pytest.raises(ValueError, match="limit"):
        evtx.get_evtx_event(path, forged)
    assert state.calls == 0


def test_changed_source_between_query_fingerprint_and_cache_lookup(source, monkeypatch):
    path, _ = source
    original = evtx._get_cached

    def mutate(*args):
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1))
        return original(*args)

    monkeypatch.setattr(evtx, "_get_cached", mutate)
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_events(path)


def test_backend_iterator_failure_never_claims_complete(source, monkeypatch):
    def broken(path):
        yield record(1)
        raise RuntimeError("backend interrupted")

    monkeypatch.setattr(evtx, "_raw_records", broken)
    page = evtx.get_evtx_events(source[0])
    assert page["scanned_records"] == 1 and page["parse_errors"] == 1
    assert not page["scan_complete"] and not page["scan_limit_hit"]
    assert not page["total_matched_exact"] and not page["result_set_complete"]
