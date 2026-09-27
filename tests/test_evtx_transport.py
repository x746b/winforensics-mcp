"""EVTX MCP contracts, including the real stdio entry point.

The synthetic Rust records contain no external evidence.  Budgets count the
SDK result's JSON characters, excluding the enclosing JSON-RPC message.
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import jsonschema
import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

from winforensics_mcp import server
from winforensics_mcp.evtx_response import EVTX_PAGE_SCHEMA
from winforensics_mcp.parsers import evtx_parser


def synthetic_records(count=24, padding=350):
    return [
        {"data": json.dumps({"Event": {
            "System": {
                "EventID": 4624,
                "EventRecordID": index + 100,
                "TimeCreated": {"#attributes": {
                    "SystemTime": f"2026-09-09T20:44:{index:02d}.7450449Z"}},
                "Computer": "synthetic.example",
                "Channel": "Security",
                "Provider": {"#attributes": {"Name": "SyntheticProvider"}},
            },
            "EventData": {
                "ProcessName": f"unique-process-{index:03d}",
                "TargetLogonId": "0x00003f213b",
                "Evidence": "é漢😀\\\"" * padding,
            },
        }})}
        for index in range(count)
    ]


@pytest.fixture
def synthetic_source(tmp_path, monkeypatch):
    path = tmp_path / "synthetic.evtx"
    path.write_bytes(b"Synthetic identity only; backend is mocked.")
    records = synthetic_records()

    class Parser:
        def __init__(self, _path):
            pass

        def records_json(self):
            return iter(records)

    monkeypatch.setattr(evtx_parser, "_evtx_rust", SimpleNamespace(PyEvtxParser=Parser))
    monkeypatch.setattr(evtx_parser, "EVTX_RUST_AVAILABLE", True)
    monkeypatch.setattr(evtx_parser, "EVTX_AVAILABLE", True)
    evtx_parser.evtx_clear_cache()
    yield str(path), records
    evtx_parser.evtx_clear_cache()


def run(coro):
    return asyncio.run(coro)


async def sdk_call(name, arguments):
    """Use the registered SDK handler so input validation cannot be bypassed."""
    request = types.CallToolRequest(
        method="tools/call", params=types.CallToolRequestParams(name=name, arguments=arguments)
    )
    result = await server.server.request_handlers[types.CallToolRequest](request)
    assert isinstance(result.root, types.CallToolResult)
    return result.root


def payload(result):
    if isinstance(result, list):
        return json.loads(result[0].text)
    assert not result.isError, result.content
    if result.structuredContent is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)


def serialized_length(result):
    return len(result.model_dump_json(by_alias=True, exclude_none=True))


def assert_structured(result, budget):
    assert isinstance(result, types.CallToolResult)
    assert result.isError is False
    assert isinstance(result.structuredContent, dict)
    assert len(result.content) == 1
    assert isinstance(result.content[0], types.TextContent)
    assert len(result.content[0].text) < 400
    assert "unique-process-" not in result.content[0].text
    assert serialized_length(result) <= budget
    data = result.structuredContent
    assert data["returned_chars"] == serialized_length(result)
    assert data["serialized_chars"] >= data["returned_chars"]
    return data


def test_compact_native_result_and_schema(synthetic_source):
    path, _ = synthetic_source
    result = run(server.call_tool("evtx_search", {
        "evtx_path": path, "compact": True,
        "fields": ["EventRecordID", "ProcessName"], "max_chars": 12000,
    }))
    data = assert_structured(result, 12000)
    assert data["returned"] == len(data["events"]) == 24
    assert data["scan_complete"] is True
    assert data["total_matched_exact"] is True
    assert data["result_set_complete"] is True
    assert data["payload_clipped"] is False
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    assert definitions["evtx_get_event"].outputSchema is not None
    # Search also supports legacy text; mandatory SDK outputSchema would reject
    # those successful responses. The server validates the structured contract.
    jsonschema.validate(data, EVTX_PAGE_SCHEMA)


@pytest.mark.parametrize("options,structured", [
    ({}, False),
    ({"compact": True}, True),
    ({"compact": True, "output_format": "text"}, False),
    ({"compact": False, "output_format": "structured"}, True),
])
def test_legacy_and_explicit_output_selection(synthetic_source, options, structured):
    path, _ = synthetic_source
    result = run(sdk_call("evtx_search", {
        "evtx_path": path, "limit": 1, "fields": ["EventRecordID"], **options,
    }))
    assert not result.isError
    assert (result.structuredContent is not None) is structured
    assert payload(result)["returned"] == 1


@pytest.mark.parametrize("output_format", ["structured", "text"])
def test_budgeted_pages_never_skip_or_duplicate_records(synthetic_source, output_format):
    path, _ = synthetic_source
    arguments = {
        "evtx_path": path, "output_format": output_format,
        "max_chars": 12000, "limit": 100,
    }
    seen = []
    offsets = []
    for page_index in range(30):
        result = run(sdk_call("evtx_search", arguments))
        data = payload(result)
        assert serialized_length(result) <= arguments["max_chars"]
        assert data["returned_chars"] == serialized_length(result)
        assert data["returned"] == len(data["events"]) > 0
        assert data["offset"] == len(seen)
        seen.extend(event["EventRecordID"] for event in data["events"])
        if data["next_offset"] is None:
            assert data["payload_clipped"] is False
            break
        assert data["next_offset"] == len(seen)
        assert data["next_cursor"]
        assert data["next_offset"] not in offsets
        offsets.append(data["next_offset"])
        assert data["payload_clipped"] is True
        # The unbudgeted requested page exhausted the match stream.
        assert data["result_set_complete"] is True
        assert data["serialized_chars"] > data["returned_chars"]
        arguments["cursor"] = data["next_cursor"]
        # Page size and response budget may change without changing the query.
        arguments["max_chars"] = 13000 if page_index % 2 else 12000
        arguments["limit"] = 99 if page_index % 2 else 100
    else:
        pytest.fail("cursor failed to terminate")
    assert seen == list(range(100, 124))


def test_nonzero_offset_and_empty_page(synthetic_source):
    path, _ = synthetic_source
    result = run(sdk_call("evtx_search", {
        "evtx_path": path, "compact": True, "offset": 7, "limit": 2,
        "fields": ["EventRecordID"], "max_chars": 4000,
    }))
    data = assert_structured(result, 4000)
    assert [event["EventRecordID"] for event in data["events"]] == [107, 108]
    assert data["next_offset"] == 9
    assert data["result_set_complete"] is False
    assert data["payload_clipped"] is False
    result = run(sdk_call("evtx_search", {
        "evtx_path": path, "compact": True, "offset": 24, "max_chars": 4000,
    }))
    data = assert_structured(result, 4000)
    assert data["events"] == []
    assert data["returned"] == 0
    assert data["next_offset"] is None
    assert data["next_cursor"] is None
    assert data["result_set_complete"] is True


def test_oversized_first_row_is_explicit_error(synthetic_source):
    path, records = synthetic_source
    records[:] = synthetic_records(count=1, padding=15000)
    result = run(sdk_call("evtx_search", {
        "evtx_path": path, "compact": True, "max_chars": 12000,
        "fields": ["EventRecordID", "Evidence"],
    }))
    assert result.isError is True
    assert result.structuredContent is None
    assert len(result.content[0].text) < 1000
    assert any(word in result.content[0].text.lower() for word in ("project", "fields", "export"))


def test_oversized_later_row_is_not_skipped(synthetic_source):
    path, records = synthetic_source
    records[:] = synthetic_records(count=2, padding=10)
    oversized = json.loads(records[1]["data"])
    oversized["Event"]["EventData"]["Evidence"] = "x" * 50000
    records[1]["data"] = json.dumps(oversized)
    arguments = {"evtx_path": path, "output_format": "structured", "max_chars": 4000}
    result = run(sdk_call("evtx_search", arguments))
    data = assert_structured(result, 4000)
    assert [row["EventRecordID"] for row in data["events"]] == [100]
    assert data["next_offset"] == 1
    result = run(sdk_call("evtx_search", {**arguments, "cursor": data["next_cursor"]}))
    assert result.isError is True
    assert len(result.content[0].text) < 1000


@pytest.mark.parametrize("output_format", ["structured", "text"])
def test_exact_budget_boundary_accounts_for_envelope(synthetic_source, output_format):
    path, records = synthetic_source
    records[:] = synthetic_records(count=1, padding=350)
    arguments = {
        "evtx_path": path, "output_format": output_format,
        "fields": ["EventRecordID", "Evidence"], "max_chars": 40000,
    }
    initial = run(sdk_call("evtx_search", arguments))
    exact = serialized_length(initial)
    assert 1024 < exact < 40000
    accepted = run(sdk_call("evtx_search", {**arguments, "max_chars": exact}))
    assert accepted.isError is False
    assert serialized_length(accepted) == exact
    assert payload(accepted)["payload_clipped"] is False
    rejected = run(sdk_call("evtx_search", {**arguments, "max_chars": exact - 1}))
    assert rejected.isError is True


def test_full_event_lookup_keeps_evidence_and_rejects_tiny_budget(synthetic_source):
    path, records = synthetic_source
    rows = payload(run(sdk_call("evtx_search", {
        "evtx_path": path, "compact": True, "limit": 1,
        "fields": ["EventRecordID"],
    })))["events"]
    arguments = {"evtx_path": path, "event_ref": rows[0]["event_ref"], "max_chars": 12000}
    result = run(sdk_call("evtx_get_event", arguments))
    data = assert_structured(result, 12000)
    event = data["event"]
    original = json.loads(records[0]["data"])["Event"]
    assert event["EventData"] == original["EventData"]
    assert event["TimeCreated"] == original["System"]["TimeCreated"]["#attributes"]["SystemTime"]
    assert event["EventRecordID"] == 100
    result = run(sdk_call("evtx_get_event", {**arguments, "max_chars": 1024}))
    assert result.isError is True
    assert len(result.content[0].text) < 1000


def test_security_wrapper_forwards_modern_controls(synthetic_source):
    path, _ = synthetic_source
    result = run(sdk_call("evtx_security_search", {
        "evtx_path": path, "event_type": "logon", "compact": True,
        "fields": ["EventRecordID", "TargetLogonId"],
        "max_chars": 4000, "max_scan": 100, "limit": 2,
        "timestamp_precision": "both",
    }))
    data = assert_structured(result, 4000)
    assert data["returned"] == 2
    assert data["events"][0]["TargetLogonId"] == "0x00003f213b"
    assert data["events"][0]["timestamp_second"] == "2026-09-09 20:44:00"
    assert "EventData" not in data["events"][0]
    result = run(sdk_call("evtx_security_search", {
        "evtx_path": path, "event_type": "logon", "compact": True,
        "fields": ["EventRecordID", "TargetLogonId"], "max_chars": 5000,
        "max_scan": 100, "limit": 3, "timestamp_precision": "both",
        "cursor": data["next_cursor"],
    }))
    assert payload(result)["events"][0]["EventRecordID"] == 102


@pytest.mark.parametrize("invalid", [
    {"limit": 0}, {"limit": 1001}, {"offset": -1}, {"offset": 1.5},
    {"max_scan": 0}, {"max_scan": 1000001},
    {"max_chars": 1023}, {"max_chars": 40001},
    {"fields": "ProcessName"}, {"fields": [123]},
    {"compact": "true"}, {"timestamp_precision": "seconds"},
    {"output_format": "json"}, {"cursor": 7},
    {"contains": "unique-process"}, {"not_contains": "unique-process"},
])
def test_sdk_rejects_invalid_input(synthetic_source, invalid):
    path, _ = synthetic_source
    result = run(sdk_call("evtx_search", {"evtx_path": path, **invalid}))
    assert result.isError is True
    assert "validation" in result.content[0].text.lower()
    assert len(result.content[0].text) < 1000


@pytest.mark.parametrize("filter_name", ["contains", "not_contains"])
def test_direct_tool_rejects_string_filter(synthetic_source, filter_name):
    path, _ = synthetic_source
    result = run(server.call_tool("evtx_search", {
        "evtx_path": path, filter_name: "unique-process", "compact": True,
    }))
    assert result.isError is True
    assert len(result.content[0].text) < 1000


def test_unrelated_tool_retains_text_contract():
    result = run(sdk_call("evtx_explain_event_id", {"event_id": 4624}))
    assert result.isError is False
    assert result.structuredContent is None
    assert json.loads(result.content[0].text)["event_id"] == 4624


def test_stdio_entry_point_roundtrip(tmp_path):
    """Patch only the evidence backend in the child, leaving MCP transport real."""
    development_root = Path(__file__).resolve().parents[1]
    source = tmp_path / "transport.evtx"
    source.write_bytes(b"synthetic source identity")
    record_file = tmp_path / "records.json"
    record_file.write_text(json.dumps(synthetic_records(count=5, padding=20)))
    (tmp_path / "sitecustomize.py").write_text(
        "import json, os\n"
        "from types import SimpleNamespace\n"
        "from winforensics_mcp.parsers import evtx_parser as p\n"
        "class Parser:\n"
        "    def __init__(self, path): pass\n"
        "    def records_json(self):\n"
        "        with open(os.environ['WINFORENSICS_SYNTHETIC_RECORDS']) as f:\n"
        "            return iter(json.load(f))\n"
        "p._evtx_rust = SimpleNamespace(PyEvtxParser=Parser)\n"
        "p.EVTX_RUST_AVAILABLE = p.EVTX_AVAILABLE = True\n"
    )
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join((str(tmp_path), str(development_root))),
        "WINFORENSICS_SYNTHETIC_RECORDS": str(record_file),
    })

    async def roundtrip():
        parameters = StdioServerParameters(
            command=sys.executable, args=["-m", "winforensics_mcp.server"],
            cwd=str(development_root), env=env,
        )
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                definitions = {tool.name: tool for tool in (await session.list_tools()).tools}
                result = await session.call_tool("evtx_search", {
                    "evtx_path": str(source), "compact": True,
                    "fields": ["EventRecordID", "ProcessName"], "max_chars": 4000,
                })
                data = assert_structured(result, 4000)
                assert data["returned"] == 5
                jsonschema.validate(data, EVTX_PAGE_SCHEMA)
                assert definitions["evtx_get_event"].outputSchema is not None
                assert data["events"][0]["ProcessName"] == "unique-process-000"
                legacy = await session.call_tool("evtx_search", {
                    "evtx_path": str(source), "limit": 1,
                })
                assert legacy.structuredContent is None
                assert payload(legacy)["returned"] == 1
                error = await session.call_tool("evtx_search", {
                    "evtx_path": str(source), "max_chars": 1,
                })
                assert error.isError is True
                assert len(error.content[0].text) < 1000

    run(asyncio.wait_for(roundtrip(), timeout=30))
