"""NTLM summary and security descriptor contracts through MCP and real stdio."""
from __future__ import annotations

import asyncio
import base64
from collections import Counter
import json
import os
from pathlib import Path
import struct
import sys

import jsonschema
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from winforensics_mcp import server
from tests.test_evtx_transport import (
    assert_structured, payload, run, sdk_call, synthetic_source,
)


@pytest.fixture
def ntlm_source(synthetic_source):
    path, records = synthetic_source
    records[:] = records[:8]
    for index, record in enumerate(records):
        event = json.loads(record["data"])
        system = event["Event"]["System"]
        system["Provider"]["#attributes"]["Name"] = "Microsoft-Windows-NTLM"
        system["Channel"] = "Microsoft-Windows-NTLM/Operational"
        if index < 3:
            eid, process, user, status = 4023, "svchost (WinRM)", "operator", "0x0"
        elif index < 5:
            eid, process, user, status = 4022, "lsass", "operator", "0xc000006d"
        elif index == 5:
            eid, process, user, status = 4021, "winupdate", "afenwick", None
        elif index == 6:
            eid, process, user, status = 4023, "unknown-process", "operator", "unrecognized"
        else:
            eid, process, user, status = 4624, "foreign-event", "operator", "0x0"
        system["EventID"] = eid
        data = {"ProcessName": process, "Username": user, "DomainName": "SYNTHETIC",
                "ClientIP": "192.0.2.10", "NtlmVersion": "NTLMv2",
                "ServiceBinding": "synthetic.example"}
        if status is not None:
            data["Status"] = status
        event["Event"]["EventData"] = data
        record["data"] = json.dumps(event)
    return path, records


def synthetic_descriptor(ace_count=1):
    """Build MS-DTYP self-relative SD/DACL/ACCESS_ALLOWED_ACE independently."""
    sid = bytes([1, 5]) + (5).to_bytes(6, "big") + struct.pack("<5I", 21, 1, 2, 3, 1001)
    ace = struct.pack("<BBHI", 0, 0, 8 + len(sid), 0x10000000) + sid
    acl = struct.pack("<BBHHH", 2, 0, 8 + len(ace) * ace_count, ace_count, 0) + ace * ace_count
    header = struct.pack("<BBH4I", 1, 0, 0x8004, 0, 0, 0, 20)
    return header + acl


def collect_summary(args):
    rows = []
    for _ in range(30):
        page = assert_structured(run(sdk_call("evtx_ntlm_operational_summary", args)),
                                 args.get("max_chars", 12000))
        assert page["returned"] == len(page["events"])
        rows.extend(page["events"])
        if page["next_cursor"] is None:
            assert len(rows) == page["total_matched"]
            return rows, page
        assert page["returned"] > 0
        assert page["next_offset"] == len(rows)
        args = {**args, "cursor": page["next_cursor"]}
    pytest.fail("summary cursor did not terminate")


@pytest.mark.parametrize("direct", [False, True])
def test_summary_native_schema_and_original_timestamps(ntlm_source, direct):
    path, _ = ntlm_source
    caller = server.call_tool if direct else sdk_call
    result = run(caller("evtx_ntlm_operational_summary", {"evtx_path": path}))
    data = assert_structured(result, 12000)
    assert data["matched_events"] == 7
    assert sum(row["count"] for row in data["events"]) == 7
    assert data["total_matched"] == 4
    assert [row["count"] for row in data["events"]] == sorted(row["count"] for row in data["events"])
    control = next(row for row in data["events"] if row["process"] == "winupdate")
    assert control["user"] == "afenwick"
    assert control["first_timestamp"] == "2026-09-09T20:44:05.7450449Z"
    assert control["last_timestamp"] == control["first_timestamp"]
    assert control["status_outcome"] == "unknown"
    assert control["status"] is None
    assert control["event_ref"]
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    jsonschema.validate(data, definitions["evtx_ntlm_operational_summary"].outputSchema)
    assert "winupdate" not in result.content[0].text


def test_summary_group_pages_do_not_lose_event_counts(ntlm_source):
    path, _ = ntlm_source
    groups, page = collect_summary({"evtx_path": path, "limit": 1, "max_chars": 6000})
    assert len(groups) == 4
    assert sum(group["count"] for group in groups) == page["matched_events"] == 7
    assert len({group["event_ref"] for group in groups}) == 4
    totals = Counter()
    for group in groups:
        totals[group["EventID"]] += group["count"]
    assert totals == {4021: 1, 4022: 2, 4023: 4}


def test_summary_raw_events_and_explicit_rarity_filter(ntlm_source):
    path, _ = ntlm_source
    rows, page = collect_summary({"evtx_path": path, "aggregate": False,
                                  "order": "chronological", "limit": 2})
    assert [row["EventRecordID"] for row in rows] == list(range(100, 107))
    assert all(row["TimeCreated"] for row in rows)
    assert page["matched_events"] == 7
    unusual = payload(run(sdk_call("evtx_ntlm_operational_summary", {
        "evtx_path": path, "unusual_only": True, "rarity_threshold": 1,
    })))
    assert {row["process"] for row in unusual["events"]} == {"winupdate", "unknown-process"}
    assert all(row["count"] == 1 for row in unusual["events"])


@pytest.mark.parametrize("filters,expected", [
    ({"process": "WINUPDATE", "username": "AFENWICK", "domain": "synthetic"}, [105]),
    ({"process": "win"}, []),
    ({"status": "failure"}, [103, 104]),
    ({"status": "success"}, [100, 101, 102]),
    ({"status": "unknown"}, [105, 106]),
    ({"client_ip": "192.0.2.11"}, []),
    ({"event_ids": [4021]}, [105]),
])
def test_summary_filters(ntlm_source, filters, expected):
    path, _ = ntlm_source
    data = payload(run(sdk_call("evtx_ntlm_operational_summary", {
        "evtx_path": path, "aggregate": False, "order": "chronological", **filters,
    })))
    assert [row["EventRecordID"] for row in data["events"]] == expected


@pytest.mark.parametrize("change", [
    {"process": "winupdate"}, {"order": "chronological"},
    {"aggregate": False}, {"unusual_only": True}, {"rarity_threshold": 2},
])
def test_summary_cursor_rejects_query_change(ntlm_source, change):
    path, _ = ntlm_source
    args = {"evtx_path": path, "limit": 1}
    page = payload(run(sdk_call("evtx_ntlm_operational_summary", args)))
    assert page["next_cursor"]
    result = run(sdk_call("evtx_ntlm_operational_summary", {
        **args, **change, "cursor": page["next_cursor"],
    }))
    assert result.isError
    assert "cursor" in result.content[0].text.lower()


@pytest.mark.parametrize("invalid", [
    {"event_ids": [4624]}, {"event_ids": ["4021"]},
    {"status": "0x0"}, {"aggregate": "true"}, {"order": "random"},
    {"unusual_only": "false"}, {"rarity_threshold": 0},
    {"overview_limit": 0}, {"overview_limit": 11},
    {"start_time": "2026-09-09T20:44:00"},
    {"start_time": "not-a-date"}, {"max_chars": 1023},
    {"process": ["winupdate"]},
])
def test_summary_invalid_arguments_are_mcp_errors(ntlm_source, invalid):
    path, _ = ntlm_source
    result = run(sdk_call("evtx_ntlm_operational_summary", {"evtx_path": path, **invalid}))
    assert result.isError
    assert len(result.content[0].text) < 1000


@pytest.mark.parametrize("invalid", [
    {"encoding": "sddl"}, {"encoding": "hex", "value": "not-hex"},
    {"encoding": "base64", "value": "!!invalid!!"},
    {"encoding": "hex", "value": []}, {"max_chars": 1},
    {"max_aces": -1}, {"max_aces": 257}, {"max_aces": True},
])
def test_descriptor_input_validation(invalid):
    result = run(sdk_call("security_descriptor_decode", {
        "value": synthetic_descriptor().hex(), "encoding": "hex", **invalid,
    }))
    assert result.isError
    assert len(result.content[0].text) < 1000


def test_descriptor_requires_explicit_encoding():
    result = run(sdk_call("security_descriptor_decode", {"value": synthetic_descriptor().hex()}))
    assert result.isError
    assert "encoding" in result.content[0].text


def test_descriptor_over_budget_is_explicit_error():
    result = run(sdk_call("security_descriptor_decode", {
        "value": synthetic_descriptor(100).hex(), "encoding": "hex", "max_chars": 1024,
    }))
    assert result.isError
    assert len(result.content[0].text) < 1000


def test_stdio_new_tools_and_validation(ntlm_source, tmp_path):
    """Launch the real development MCP server with a synthetic raw backend."""
    path, records = ntlm_source
    root = Path(__file__).resolve().parents[1]
    record_file = tmp_path / "ntlm-records.json"
    record_file.write_text(json.dumps(records))
    (tmp_path / "sitecustomize.py").write_text(
        "import json, os\nfrom types import SimpleNamespace\n"
        "from winforensics_mcp.parsers import evtx_parser as p\n"
        "class Parser:\n"
        "    def __init__(self, path): pass\n"
        "    def records_json(self):\n"
        "        with open(os.environ['WINFORENSICS_SYNTHETIC_RECORDS']) as f:\n"
        "            return iter(json.load(f))\n"
        "p._evtx_rust = SimpleNamespace(PyEvtxParser=Parser)\n"
        "p.EVTX_RUST_AVAILABLE = p.EVTX_AVAILABLE = True\n"
    )
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONPATH": os.pathsep.join((str(tmp_path), str(root))),
           "WINFORENSICS_SYNTHETIC_RECORDS": str(record_file)}

    async def roundtrip():
        params = StdioServerParameters(command=sys.executable,
            args=["-m", "winforensics_mcp.server"], cwd=str(root), env=env)
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                definitions = {tool.name: tool for tool in (await session.list_tools()).tools}
                result = await session.call_tool("evtx_ntlm_operational_summary", {
                    "evtx_path": path, "process": "WINUPDATE", "username": "AFENWICK",
                })
                summary = assert_structured(result, 12000)
                assert summary["matched_events"] == 1
                assert summary["events"][0]["process"] == "winupdate"
                jsonschema.validate(summary, definitions["evtx_ntlm_operational_summary"].outputSchema)
                decoded = await session.call_tool("security_descriptor_decode", {
                    "value": base64.b64encode(synthetic_descriptor()).decode(), "encoding": "base64",
                })
                descriptor = assert_structured(decoded, 12000)
                assert descriptor["parse_complete"] is True
                assert "S-1-5-21-1-2-3-1001" in json.dumps(descriptor)
                jsonschema.validate(descriptor, definitions["security_descriptor_decode"].outputSchema)
                error = await session.call_tool("security_descriptor_decode", {"value": "010203"})
                assert error.isError
                assert len(error.content[0].text) < 1000

    run(asyncio.wait_for(roundtrip(), timeout=30))


def test_summary_response_budget_preserves_whole_groups(ntlm_source):
    path, _ = ntlm_source
    args = {"evtx_path": path}
    single = run(sdk_call("evtx_ntlm_operational_summary", {**args, "limit": 1}))
    budget = len(single.model_dump_json(by_alias=True, exclude_none=True)) + 256
    first = assert_structured(run(sdk_call("evtx_ntlm_operational_summary", {
        **args, "max_chars": budget,
    })), budget)
    assert first["payload_clipped"] is True
    assert 0 < first["returned"] < first["total_matched"]
    rows, page = collect_summary({**args, "max_chars": budget})
    assert len(rows) == 4
    assert sum(row["count"] for row in rows) == page["matched_events"] == 7
    assert len({row["event_ref"] for row in rows}) == 4


def test_summary_overview_lists_obey_explicit_bound(ntlm_source):
    path, _ = ntlm_source
    data = payload(run(sdk_call("evtx_ntlm_operational_summary", {
        "evtx_path": path, "overview_limit": 1,
    })))
    overview = data["overview"]
    for key in ("top_processes", "top_users", "rare_process_user_examples"):
        assert len(overview[key]) <= 1
    assert sum(overview["event_id_counts"].values()) == data["matched_events"] == 7


@pytest.mark.parametrize("encoding", ["hex", "base64"])
@pytest.mark.parametrize("direct", [False, True])
def test_descriptor_decodes_independent_self_relative_fixture(encoding, direct):
    raw = synthetic_descriptor()
    value = raw.hex() if encoding == "hex" else base64.b64encode(raw).decode()
    caller = server.call_tool if direct else sdk_call
    result = run(caller("security_descriptor_decode", {"value": value, "encoding": encoding}))
    data = assert_structured(result, 12000)
    assert data["parse_complete"] is True
    assert data["parse_errors"] == []
    assert data["encoding"] == encoding
    assert len(data["dacl"]["aces"]) == 1
    assert "S-1-5-21-1-2-3-1001" in json.dumps(data["dacl"]["aces"][0])
    assert data["payload_clipped"] is False
    assert "S-1-5-21-1-2-3-1001" not in result.content[0].text
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    jsonschema.validate(data, definitions["security_descriptor_decode"].outputSchema)


def test_descriptor_ace_projection_cap_is_not_transport_clipping():
    data = assert_structured(run(sdk_call("security_descriptor_decode", {
        "value": synthetic_descriptor(2).hex(), "encoding": "hex", "max_aces": 1,
    })), 12000)
    assert data["parse_status"] == "partial"
    assert data["parse_complete"] is False
    assert len(data["dacl"]["aces"]) == 1
    assert data["dacl"]["aces_omitted"] == 1
    assert data["payload_clipped"] is False


def test_descriptor_event_wrapper_retains_source_and_field(ntlm_source):
    path, records = ntlm_source
    event = json.loads(records[0]["data"])
    event["Event"]["EventData"]["AttributeValue"] = synthetic_descriptor().hex()
    records[0]["data"] = json.dumps(event)
    page = payload(run(sdk_call("evtx_search", {
        "evtx_path": path, "compact": True, "fields": ["EventRecordID"], "limit": 1,
    })))
    reference = page["events"][0]["event_ref"]
    data = assert_structured(run(sdk_call("evtx_describe_security_descriptor", {
        "evtx_path": path, "event_ref": reference, "encoding": "hex",
    })), 12000)
    assert data["event_ref"] == reference
    assert data["event"]["EventRecordID"] == 100
    assert data["field"] == "EventData.AttributeValue"
    assert data["source"]
    assert data["parse_complete"] is True
    assert "S-1-5-21-1-2-3-1001" in json.dumps(data["dacl"]["aces"])


def test_summary_scan_cap_does_not_claim_exact_counts(ntlm_source):
    path, _ = ntlm_source
    data = assert_structured(run(sdk_call("evtx_ntlm_operational_summary", {
        "evtx_path": path, "max_scan": 2,
    })), 12000)
    assert data["matched_events"] == 2
    assert sum(row["count"] for row in data["events"]) == 2
    assert data["scan_complete"] is False
    assert data["scan_limit_hit"] is True
    assert data["total_matched_exact"] is False


def test_incomplete_rarity_count_is_not_described_as_lower_bound(ntlm_source):
    path, _ = ntlm_source
    args = {"evtx_path": path, "process": "svchost (WinRM)",
            "unusual_only": True, "rarity_threshold": 1}
    result = run(sdk_call("evtx_ntlm_operational_summary", {**args, "max_scan": 1}))
    partial = assert_structured(result, 12000)
    complete = assert_structured(run(sdk_call("evtx_ntlm_operational_summary", args)), 12000)
    assert partial["total_matched"] == 1 and complete["total_matched"] == 0
    assert partial["rarity_exact"] is False
    assert partial["total_matched_exact"] is False
    assert partial["result_set_complete"] is False
    assert "inexact" in result.content[0].text
    assert "lower bound" not in result.content[0].text
