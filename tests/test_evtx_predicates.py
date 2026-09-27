"""Field predicates preserve evidence types and query completeness."""
import json
import os
from datetime import datetime, timezone

import pytest
from .test_evtx_query import source, record
from winforensics_mcp.parsers import evtx_parser as evtx


def selected(path, where, **options):
    return evtx.get_evtx_events(path, where=where, **options)


def test_subject_neq_does_not_search_target_and_preserves_missing_null(source):
    path, state = source
    state.records = [record(1, data={"SubjectUserName": "alice", "TargetUserName": "Administrator"}),
                     record(2, data={"SubjectUserName": "Administrator"}),
                     record(3, data={"Other": "x"}),
                     record(4, data={"SubjectUserName": None}),
                     record(5, data={"SubjectUserName": ""})]
    page = selected(path, {"SubjectUserName": {"neq": "Administrator"}})
    assert [r["EventRecordID"] for r in page["events"]] == ["1", "4", "5"]
    assert selected(path, {"SubjectUserName": {"exists": False}})["events"][0]["EventRecordID"] == "3"
    assert selected(path, {"SubjectUserName": {"eq": None}})["events"][0]["EventRecordID"] == "4"
    assert selected(path, {"SubjectUserName": {"eq": ""}})["events"][0]["EventRecordID"] == "5"
    assert selected(path, {"SubjectUserName": {"exists": True}})["total_matched"] == 4


def test_case_numeric_relations_and_strict_boolean_equality(source):
    path, state = source
    state.records = [record(1, data={"SubjectUserName": "ALICE", "LogonType": "3"}, user_data={"Flag": True}),
                     record(2, data={"SubjectUserName": "alice", "LogonType": "10"}, user_data={"Flag": 1})]
    where = {"SubjectUserName": {"in": ["alice"]}, "LogonType": {"gte": 3, "lt": 10}}
    assert selected(path, where)["total_matched"] == 0
    assert selected(path, where, where_case_sensitive=False)["total_matched"] == 1
    assert selected(path, {"UserData.Flag": {"eq": True}})["events"][0]["EventRecordID"] == "1"
    assert selected(path, {"UserData.Flag": {"eq": 1}})["events"][0]["EventRecordID"] == "2"
    assert selected(path, {"LogonType": {"eq": 3}})["total_matched"] == 0
    assert selected(path, {"LogonType": {"eq": "3"}})["total_matched"] == 1


@pytest.mark.parametrize("where", [[], {"EventID": {}}, {"EventID": {"invalid": 1}},
    {"EventID": {"exists": 1}}, {"EventID": {"in": []}}, {"EventID": {"eq": {}}},
    {"EventID": {"gte": True}}, {"EventID": {"gte": "3"}},
    {"TimeCreated": {"lt": "2026-09-09"}}, {"System.TimeCreated": {"gt": "2026-09-09T00:00:00"}},
    {"EventData": {"neq": "x"}}, {"NoSuchAlias": {"exists": True}},
    {"EventID": {"gt": float("inf")}}])
def test_validation_even_empty_source(source, where):
    path, state = source
    state.records = []
    with pytest.raises(ValueError):
        selected(path, where)


@pytest.mark.parametrize("value", [None, "three", True, "0x3"])
def test_present_incompatible_ordering_errors_even_other_predicate_false(source, value):
    path, state = source
    state.records = [record(1, user_data={"Value": value})]
    with pytest.raises(ValueError, match="nonnumeric"):
        selected(path, {"EventID": {"eq": 0}, "UserData.Value": {"gt": 2}})
    assert selected(path, {"EventData.Absent": {"gt": 2}})["total_matched"] == 0


def test_timestamp_order_is_aware_and_only_system_time_is_typed(source):
    path, _ = source
    assert selected(path, {"System.TimeCreated": {"gt": "2026-09-09T22:44:11+02:00", "lt": "2026-09-09T20:44:12Z"}})["total_matched"] == 5
    with pytest.raises(ValueError, match="numeric"):
        selected(path, {"EventData.SomeDate": {"lt": "2026-09-09T20:44:12Z"}})


def test_alias_ambiguity_cursor_binding_security_and_prepared_iterator(source):
    path, state = source
    where = {"LogonType": {"exists": False}}
    first = selected(path, where, limit=1, fields=["EventRecordID"])
    second = selected(path, where, limit=2, fields=["EventRecordID"], cursor=first["next_cursor"])
    assert [r["EventRecordID"] for r in second["events"]] == ["2", "3"]
    for change in ({"where": {"EventID": {"eq": 4624}}}, {"where_case_sensitive": False}):
        opts = {"where": where, "fields": ["EventRecordID"], "cursor": first["next_cursor"], **change}
        with pytest.raises(ValueError, match="changed"):
            evtx.get_evtx_events(path, **opts)
    assert evtx.search_security_events(path, "logon", where=where)["total_matched"] == 5
    metadata, rows = evtx.prepare_evtx_query(path, where=where, fields=["EventRecordID"])
    assert metadata["total_matched"] == 5 and iter(rows) is rows
    assert next(rows)["EventRecordID"] == "1"
    assert len(list(rows)) == 4 and state.calls == 1
    state.records = [record(1, user_data={"LogonType": "4"}, data={"LogonType": "3"})]
    evtx.evtx_clear_cache()
    with pytest.raises(ValueError, match="Ambiguous"):
        selected(path, {"LogonType": {"eq": "3"}})


def test_replaced_source_preserving_size_and_mtime_invalidates_cache_refs_and_cursor(source):
    path, state = source
    first = evtx.get_evtx_events(path, limit=1)
    stat = path.stat()
    replacement = path.with_suffix(".new")
    replacement.write_bytes(path.read_bytes())
    os.utime(replacement, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    replacement.replace(path)
    state.records = [record(99)]
    assert evtx.get_evtx_events(path)["events"][0]["EventRecordID"] == "99"
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_events(path, cursor=first["next_cursor"])
    with pytest.raises(ValueError, match="changed"):
        evtx.get_evtx_event(path, first["events"][0]["event_ref"])


@pytest.mark.parametrize("invalid", [None, "invalid", 123, {}])
def test_bad_time_is_diagnosed_without_discarding_valid_partial_rows(source, invalid):
    path, state = source
    event = json.loads(record(1)["data"])
    event["Event"]["System"]["TimeCreated"] = invalid
    state.records = [{"data": json.dumps(event)}, record(2)]
    page = evtx.get_evtx_events(path, start_time=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert page["returned"] == 1 and page["time_filter_errors"] == 1
    assert page["scan_complete"] and not page["total_matched_exact"] and not page["result_set_complete"]
    assert evtx.get_evtx_events(path)["time_filter_errors"] == 0


def test_legacy_task_summary_tolerates_preserved_null(source):
    path, state = source
    state.records = [record(1, event_id=4698, data={"TaskContent": None})]
    assert evtx.evtx_attack_summary(path, event_type="scheduled_task")["total_events"] == 1
    assert evtx.get_evtx_events(path)["events"][0]["EventData"]["TaskContent"] is None
