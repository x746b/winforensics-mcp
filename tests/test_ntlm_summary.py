"""Synthetic NTLM family mapping, aggregation, rarity, and cursor contracts."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from types import SimpleNamespace

import pytest

from winforensics_mcp.parsers import evtx_parser
from winforensics_mcp.parsers.ntlm_summary import CHANNEL, PROVIDER, summarize_ntlm_operational


def record(number, *, event_id=4023, process="svchost (WinRM)", user="alice", domain="DOMAIN",
           computer="host.example", timestamp=None, provider=PROVIDER, channel=CHANNEL, data=None):
    details = {"ProcessName": process, "Username": user, "DomainName": domain,
               "ClientIP": "192.0.2.1", "ServiceBinding": "host.example", "Status": "0x0",
               "NtlmVersion": "NTLMv2"}
    if data is not None:
        details = data
    return {"data": json.dumps({"Event": {
        "System": {"EventID": event_id, "EventRecordID": number, "Computer": computer,
                   "TimeCreated": {"#attributes": {"SystemTime": timestamp if timestamp is not None
                                                      else f"2026-09-09T20:44:{number % 60:02d}.1234567Z"}},
                   "Provider": {"#attributes": {"Name": provider}}, "Channel": channel},
        "EventData": details,
    }})}


@pytest.fixture
def source(tmp_path, monkeypatch):
    path = tmp_path / "source.evtx"
    path.write_bytes(b"synthetic NTLM source")
    state = SimpleNamespace(records=[record(1), record(2), record(3)], reads=0)

    class Parser:
        def __init__(self, path):
            pass

        def records_json(self):
            for item in state.records:
                state.reads += 1
                yield item

    monkeypatch.setattr(evtx_parser, "_evtx_rust", SimpleNamespace(PyEvtxParser=Parser))
    monkeypatch.setattr(evtx_parser, "EVTX_RUST_AVAILABLE", True)
    monkeypatch.setattr(evtx_parser, "EVTX_AVAILABLE", True)
    evtx_parser.evtx_clear_cache()
    yield path, state
    evtx_parser.evtx_clear_cache()


def test_family_mapping_provider_channel_scope_and_placeholders(source):
    path, state = source
    state.records = [
        record(1), record(2),
        record(3, event_id=4022, data={"ProcessName": "lsass", "Username": "alice", "DomainName": "DOMAIN",
                                     "ClientIP": "192.0.2.2", "ServiceBinding": "server", "Status": "0xc000006d"}),
        record(4, event_id=4021, data={"ProcessName": "agent", "Username": "bob", "DomainName": "Null",
                                     "TargetService": "Null", "TargetIP": "203.0.113.1",
                                     "ServiceBinding": "Not Found", "NtlmUsageReason": "Explicit reason"}),
        record(5, provider="Other"), record(6, channel="Security"), record(7, event_id=4624),
    ]
    result = summarize_ntlm_operational(path)
    assert result["matched_events"] == 4
    assert result["total_matched"] == result["returned"] == 3
    assert sum(row["count"] for row in result["events"]) == 4
    assert result["overview"]["event_id_counts"] == {"4023": 2, "4022": 1, "4021": 1}
    groups = {row["EventID"]: row for row in result["events"]}
    assert groups[4021]["status"] is None and groups[4021]["status_outcome"] == "unknown"
    assert groups[4021]["client_ip"] is None and groups[4021]["client_ip_source"] is None
    assert groups[4021]["target_service"] == "Null"
    assert groups[4021]["target_service_source"] == "EventData.TargetService"
    assert groups[4021]["domain"] == "Null"
    assert groups[4022]["status_outcome"] == "failure"
    assert groups[4022]["target_service_source"] == "EventData.ServiceBinding"
    assert groups[4023]["count"] == 2 and groups[4023]["status_outcome"] == "success"
    assert result["total_matched_exact"] and result["result_set_complete"]


@pytest.mark.parametrize("raw,expected", [
    ("0x0", "success"), ("0X00000000", "success"), ("0", "success"), (0, "success"),
    ("0xc000006d", "failure"), ("0XC000006D", "failure"), (3221225581, "failure"),
    (None, "unknown"), ("", "unknown"), ("Null", "unknown"), ("Not Found", "unknown"),
    ("0xc0000001", "unknown"), ("1", "unknown"), ("-1", "unknown"), ("0x100000000", "unknown"),
])
def test_raw_status_retained_and_only_verified_statuses_interpreted(source, raw, expected):
    path, state = source
    state.records = [record(1, data={"Status": raw})]
    row = summarize_ntlm_operational(path)["events"][0]
    assert row["status"] == (str(raw) if raw is not None and not isinstance(raw, str) else raw)
    assert row["status_outcome"] == expected


def test_singleton_late_event_surfaces_before_frequent_earlier_events(source):
    path, state = source
    state.records = [record(index) for index in range(1, 44)] + [record(44, process="rare-agent", user="bob")]
    result = summarize_ntlm_operational(path, limit=1)
    row = result["events"][0]
    assert row["process"] == "rare-agent" and row["user"] == "bob"
    assert row["count"] == row["pair_frequency"] == 1
    assert result["matched_events"] == 44
    assert result["overview"]["rare_process_user_examples"][0]["process"] == "rare-agent"
    assert result["overview"]["top_processes"][0]["count"] == 43
    assert result["next_cursor"]
    rest = summarize_ntlm_operational(path, limit=5, cursor=result["next_cursor"])
    assert sum(event["count"] for event in result["events"] + rest["events"]) == 44
    assert rest["offset"] == 1 and rest["next_cursor"] is None


def test_rarity_applies_to_pair_frequency_across_event_ids_and_groups(source):
    path, state = source
    state.records = [record(1), record(2, event_id=4022), record(3, process="singleton")]
    result = summarize_ntlm_operational(path, unusual_only=True)
    assert result["matched_events"] == 3
    assert result["total_matched"] == result["returned"] == 1
    assert result["events"][0]["process"] == "singleton"
    assert result["overview"]["event_id_counts"] == {"4023": 2, "4022": 1}
    assert result["overview"]["scope"] == "filtered_events_before_rarity_filter"
    complete = summarize_ntlm_operational(path, unusual_only=True, rarity_threshold=2)
    assert complete["returned"] == 3
    assert sum(row["count"] for row in complete["events"]) == 3


def test_groups_separate_computer_domain_raw_status_version_reason_and_service_source(source):
    path, state = source
    base = {"ProcessName": "agent", "Username": "alice", "DomainName": "DOMAIN", "Status": "0x0",
            "NtlmVersion": "NTLMv2", "NtlmUsageReason": "reason1", "TargetService": "same-value"}
    state.records = [record(1, data=base), record(2, data=base),
                     record(3, computer="other.example", data=base),
                     record(4, data={**base, "DomainName": "OTHER"}),
                     record(5, data={**base, "Status": "0"}),
                     record(6, data={**base, "NtlmVersion": "NTLMv1"}),
                     record(7, data={**base, "NtlmUsageReason": "reason2"}),
                     record(8, data={**{key: value for key, value in base.items() if key != "TargetService"},
                                    "ServiceBinding": "same-value"})]
    result = summarize_ntlm_operational(path)
    assert result["matched_events"] == 8
    assert result["total_matched"] == 7
    assert sorted(row["count"] for row in result["events"]) == [1, 1, 1, 1, 1, 1, 2]
    assert sorted(set(row["pair_frequency"] for row in result["events"])) == [1, 6]
    assert len(result["overview"]["top_users"]) == 3


def test_identity_filters_exact_case_insensitive_and_ip_exact(source):
    path, state = source
    state.records = [record(1, process="Agent", user="Alice", domain="Domain"),
                     record(2, process="Agent helper", user="Alice", domain="Domain"),
                     record(3, process="Agent", user="Malice", domain="Domain")]
    result = summarize_ntlm_operational(path, process="aGENT", username="ALICE", domain="DOMAIN", client_ip="192.0.2.1")
    assert result["matched_events"] == 1 and result["events"][0]["process"] == "Agent"
    assert summarize_ntlm_operational(path, process="Agent", client_ip="192.0.2.01")["matched_events"] == 0
    assert summarize_ntlm_operational(path, process="Agent", event_ids=[4021])["matched_events"] == 0


def test_explicit_empty_filters_are_distinct_from_missing(source):
    path, state = source
    state.records = [record(1, data={"ProcessName": "", "Username": "", "DomainName": "", "ClientIP": ""}),
                     record(2, data={})]
    result = summarize_ntlm_operational(path, process="", username="", domain="", client_ip="")
    assert result["matched_events"] == 1
    assert all(result["events"][0][key] == "" for key in ("process", "user", "domain", "client_ip"))


def test_status_outcome_filter_and_time_range(source):
    path, state = source
    state.records = [record(1), record(2, data={"Status": "0xc000006d"}), record(3, data={})]
    for status, event_number in (("success", 1), ("failure", 2), ("unknown", 3)):
        result = summarize_ntlm_operational(path, status=status, aggregate=False)
        assert [row["EventRecordID"] for row in result["events"]] == [event_number]
    result = summarize_ntlm_operational(path, aggregate=False,
        start_time=datetime(2026, 9, 9, 20, 44, 2, tzinfo=timezone.utc),
        end_time=datetime(2026, 9, 9, 20, 44, 3, tzinfo=timezone.utc))
    assert [row["EventRecordID"] for row in result["events"]] == [2]


def test_event_mode_chronology_preserves_precision_and_detail_reference(source):
    path, state = source
    state.records = [record(3), record(1), record(2)]
    result = summarize_ntlm_operational(path, aggregate=False, order="chronological", limit=2)
    next_page = summarize_ntlm_operational(path, aggregate=False, order="chronological", limit=1, cursor=result["next_cursor"])
    rows = result["events"] + next_page["events"]
    assert [row["EventRecordID"] for row in rows] == [1, 2, 3]
    assert rows[0]["TimeCreated"] == "2026-09-09T20:44:01.1234567Z"
    assert all("count" not in row for row in rows)
    assert evtx_parser.get_evtx_event(path, rows[0]["event_ref"])["EventRecordID"] == 1
    assert next_page["result_set_complete"] and next_page["next_cursor"] is None
    aggregate = summarize_ntlm_operational(path)["events"][0]
    assert aggregate["first_timestamp"] == rows[0]["TimeCreated"]
    assert aggregate["last_timestamp"] == rows[-1]["TimeCreated"]


def test_invalid_timestamps_preserve_events_and_mark_partial_bounds(source):
    path, state = source
    state.records = [record(1, timestamp="bad"), record(2), record(3, timestamp="")]
    result = summarize_ntlm_operational(path)
    assert result["matched_events"] == 3
    assert result["events"][0]["count"] == 3
    assert result["events"][0]["timestamp_errors"] == 2
    assert result["events"][0]["time_bounds_complete"] is False
    assert result["overview"]["time_bounds_complete"] is False
    assert result["timestamp_errors"] == 2
    assert result["total_matched_exact"] is True
    assert result["events"][0]["first_timestamp"] == result["events"][0]["last_timestamp"] == "2026-09-09T20:44:02.1234567Z"
    raw = summarize_ntlm_operational(path, aggregate=False, order="chronological")
    assert [row["EventRecordID"] for row in raw["events"]] == [2, 1, 3]
    # The shared normalization backend represents an empty SystemTime as None.
    assert [row["TimeCreated"] for row in raw["events"][-2:]] == ["bad", None]
    bounded = summarize_ntlm_operational(path, start_time=datetime(2026, 9, 9, tzinfo=timezone.utc))
    assert bounded["matched_events"] == 1 and bounded["time_filter_errors"] == 2
    assert bounded["total_matched_exact"] is False
    assert bounded["overview"]["time_bounds_complete"] is False


def test_submicrosecond_bounds_and_order_are_exact_with_reversed_physical_records(source):
    path, state = source
    later = "2026-09-09T20:44:01.1234569Z"
    earlier = "2026-09-09T20:44:01.1234561Z"
    state.records = [record(1, timestamp=later), record(2, timestamp=earlier)]
    result = summarize_ntlm_operational(path)
    group = result["events"][0]
    assert group["first_timestamp"] == earlier
    assert group["last_timestamp"] == later
    assert group["time_bounds_complete"] is True
    assert result["overview"]["first_timestamp"] == earlier
    assert result["overview"]["last_timestamp"] == later
    for order in ("chronological", "rare_first"):
        events = summarize_ntlm_operational(path, aggregate=False, order=order)["events"]
        assert [row["EventRecordID"] for row in events] == [2, 1]
        assert [row["TimeCreated"] for row in events] == [earlier, later]


def test_exact_fraction_order_normalizes_offsets_and_trailing_zeros(source):
    path, state = source
    values = ["2026-09-09T22:44:01.1+02:00", "2026-09-09T20:44:01.1000000Z",
              "2026-09-09 20:44:01.099999999 UTC", "2026-09-09T20:44:01.10000001Z"]
    state.records = [record(index, timestamp=value) for index, value in enumerate(values, 1)]
    result = summarize_ntlm_operational(path)
    assert result["events"][0]["first_timestamp"] == values[2]
    assert result["events"][0]["last_timestamp"] == values[3]
    assert result["events"][0]["time_bounds_complete"] is True
    events = summarize_ntlm_operational(path, aggregate=False, order="chronological")["events"]
    assert [row["EventRecordID"] for row in events] == [3, 1, 2, 4]


def test_unsupported_timestamp_form_does_not_claim_exact_bounds(source):
    path, state = source
    value = "2026-09-09T20:44:01.1234567+01:00:00.1234567"
    state.records = [record(1, timestamp=value)]
    result = summarize_ntlm_operational(path)
    assert result["events"][0]["first_timestamp"] is None
    assert result["events"][0]["last_timestamp"] is None
    assert result["events"][0]["time_bounds_complete"] is False
    assert result["timestamp_errors"] == 1 and result["matched_events"] == 1
    assert result["total_matched_exact"] is True
    assert summarize_ntlm_operational(path, aggregate=False)["events"][0]["TimeCreated"] == value


def test_all_invalid_or_empty_time_bounds_are_explicit(source):
    path, state = source
    state.records = [record(1, timestamp="bad")]
    row = summarize_ntlm_operational(path)["events"][0]
    assert row["first_timestamp"] is None and row["last_timestamp"] is None
    assert row["time_bounds_complete"] is False
    empty = summarize_ntlm_operational(path, username="no such user")
    assert empty["events"] == [] and empty["total_matched"] == empty["matched_events"] == 0
    assert empty["next_cursor"] is None
    assert empty["overview"]["first_timestamp"] is None
    assert empty["overview"]["event_id_counts"] == {}


def test_overview_lists_remain_bounded(source):
    path, state = source
    state.records = [record(index, process=f"process-{index}", user=f"user-{index}") for index in range(30)]
    result = summarize_ntlm_operational(path, overview_limit=2, limit=1)
    assert result["matched_events"] == result["total_matched"] == 30
    assert result["returned"] == 1
    for name in ("top_processes", "top_users", "rare_process_user_examples"):
        assert len(result["overview"][name]) == 2


def test_scan_cap_and_errors_prevent_exhaustive_rarity_claims(source):
    path, state = source
    capped = summarize_ntlm_operational(path, max_scan=2)
    assert capped["matched_events"] == 2 and capped["scan_limit_hit"]
    assert not capped["rarity_exact"] and not capped["total_matched_exact"]
    assert not capped["overview"]["time_bounds_complete"]
    state.records.insert(1, {"data": "{"})
    evtx_parser.evtx_clear_cache()
    corrupt = summarize_ntlm_operational(path)
    assert corrupt["matched_events"] == 3 and corrupt["parse_errors"] == 1
    assert corrupt["scan_complete"] and not corrupt["total_matched_exact"]
    assert not corrupt["result_set_complete"] and not corrupt["rarity_exact"]


def test_capped_rarity_total_can_exceed_complete_rarity_total(source):
    path, state = source
    state.records = [record(1, process="same-agent"), record(2, process="same-agent")]
    capped = summarize_ntlm_operational(path, unusual_only=True, rarity_threshold=1, max_scan=1)
    assert capped["total_matched"] == capped["returned"] == 1
    assert capped["events"][0]["pair_frequency"] == 1
    assert capped["rarity_exact"] is False
    assert capped["total_matched_exact"] is False
    assert capped["result_set_complete"] is False
    complete = summarize_ntlm_operational(path, unusual_only=True, rarity_threshold=1, max_scan=2)
    assert complete["matched_events"] == 2
    assert complete["total_matched"] == complete["returned"] == 0
    assert complete["rarity_exact"] is True
    assert complete["total_matched_exact"] is True
    assert complete["result_set_complete"] is True


@pytest.mark.parametrize("changed", [
    {"process": "other"}, {"username": "other"}, {"domain": "other"}, {"client_ip": "198.51.100.1"},
    {"event_ids": [4021]}, {"status": "unknown"}, {"aggregate": False}, {"order": "chronological"},
    {"unusual_only": True}, {"rarity_threshold": 2}, {"overview_limit": 2}, {"max_scan": 5},
    {"start_time": datetime(2026, 9, 9, tzinfo=timezone.utc)},
])
def test_cursor_binds_every_semantic_option(source, changed):
    path, state = source
    state.records = [record(1, process="one"), record(2, process="two")]
    first = summarize_ntlm_operational(path, limit=1)
    assert first["next_cursor"]
    with pytest.raises(ValueError, match="source or query changed"):
        summarize_ntlm_operational(path, cursor=first["next_cursor"], **changed)


def test_cursor_rejects_source_change_and_conflicting_offset(source):
    path, state = source
    state.records = [record(1, process="one"), record(2, process="two")]
    first = summarize_ntlm_operational(path, limit=1)
    with pytest.raises(ValueError, match="offset conflicts"):
        summarize_ntlm_operational(path, cursor=first["next_cursor"], offset=2)
    path.write_bytes(b"replacement source")
    with pytest.raises(ValueError, match="source or query changed"):
        summarize_ntlm_operational(path, cursor=first["next_cursor"])


@pytest.mark.parametrize("invalid", [
    {"event_ids": []}, {"event_ids": [4624]}, {"event_ids": [True]}, {"event_ids": "4021"},
    {"aggregate": 1}, {"unusual_only": "true"}, {"order": "attack_first"}, {"status": "0x0"},
    {"overview_limit": 0}, {"overview_limit": 11}, {"rarity_threshold": 0}, {"rarity_threshold": True},
    {"limit": 0}, {"limit": 1001}, {"offset": -1}, {"max_scan": 1000001},
    {"process": 123}, {"username": []}, {"domain": False}, {"client_ip": {}},
])
def test_invalid_options_fail_before_scanning(source, invalid):
    path, state = source
    with pytest.raises(ValueError):
        summarize_ntlm_operational(path, **invalid)
    assert state.reads == 0
