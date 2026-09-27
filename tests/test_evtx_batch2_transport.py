"""Field predicates, correlation and export through registered MCP transport."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import sys

import jsonschema
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from winforensics_mcp import server
from tests.test_evtx_transport import (
    assert_structured, payload, run, sdk_call, synthetic_source,
)


WINDOW = {"start_time": "2026-09-09T20:44:00Z", "end_time": "2026-09-09T20:45:00Z"}


@pytest.fixture
def batch2_source(synthetic_source):
    path, records = synthetic_source
    records[:] = records[:5]
    for index, record in enumerate(records):
        event = json.loads(record["data"])
        data = event["Event"]["EventData"]
        data.update({
            "SubjectUserName": ["operator", "Administrator", "OPERATOR", "", None][index],
            "TargetUserName": "Administrator",
            "SubjectLogonId": "0X00003F213B" if index == 0 else "0x99",
            "LogonType": "3", "Evidence": "é漢😀" * 400,
        })
        if index == 4:
            del data["SubjectUserName"]
        record["data"] = json.dumps(event)
    return path, records


@pytest.mark.parametrize("name,extra", [
    ("evtx_search", {}), ("evtx_security_search", {"event_type": "logon"}),
])
@pytest.mark.parametrize("direct", [False, True])
def test_predicate_forwarding_and_case_controls(batch2_source, name, extra, direct):
    path, _ = batch2_source
    caller = server.call_tool if direct else sdk_call
    args = {"evtx_path": path, "compact": True,
            "fields": ["EventRecordID", "SubjectUserName", "TargetUserName"],
            "where": {"SubjectUserName": {"neq": "Administrator"}}, **extra}
    data = assert_structured(run(caller(name, args)), 12000)
    assert [r["EventRecordID"] for r in data["events"]] == [100, 102, 103]
    assert all(r["TargetUserName"] == "Administrator" for r in data["events"])
    insensitive = assert_structured(run(caller(name, {
        **args, "where": {"EventData.SubjectUserName": {"eq": "operator"}},
        "where_case_sensitive": False,
    })), 12000)
    assert [r["EventRecordID"] for r in insensitive["events"]] == [100, 102]


@pytest.mark.parametrize("name,extra", [
    ("evtx_search", {}), ("evtx_security_search", {"event_type": "logon"}),
])
@pytest.mark.parametrize("change", [
    {"where": {"SubjectUserName": {"neq": "operator"}}},
    {"where_case_sensitive": False},
])
def test_cursor_binds_predicates_and_case_policy(batch2_source, name, extra, change):
    path, _ = batch2_source
    args = {"evtx_path": path, "compact": True, "fields": ["EventRecordID"],
            "limit": 1, "where": {"SubjectUserName": {"neq": "Administrator"}}, **extra}
    page = payload(run(sdk_call(name, args)))
    assert page["next_cursor"]
    rejected = run(sdk_call(name, {**args, **change, "cursor": page["next_cursor"]}))
    assert rejected.isError
    assert "cursor" in rejected.content[0].text.lower()


@pytest.mark.parametrize("invalid", [
    {"where": []}, {"where": {"EventID": 4624}},
    {"where": {"EventID": {"unknown": 4624}}},
    {"where": {"EventID": {"in": "4624"}}},
    {"where": {"EventID": {"exists": "true"}}},
    {"where": {"EventID": {"gt": {}}}},
    {"where_case_sensitive": "false"},
    {"where": {"TimeCreated": {"gt": "not-a-date"}}},
    {"where": {"TimeCreated": {"gt": "2026-09-09T20:44:00"}}},
])
def test_predicate_input_errors_are_mcp_errors(batch2_source, invalid):
    path, _ = batch2_source
    result = run(sdk_call("evtx_search", {"evtx_path": path, "compact": True, **invalid}))
    assert result.isError
    assert len(result.content[0].text) < 1000


def test_correlation_pages_count_roles_and_preserve_original_ids(batch2_source):
    path, _ = batch2_source
    args = {"evtx_path": path, "logon_id": 0x3f213b, **WINDOW,
            "limit": 1, "max_chars": 4000}
    rows = []
    for _ in range(8):
        result = run(sdk_call("evtx_correlate_logon_id", args))
        page = assert_structured(result, 4000)
        assert page["total_matched"] == 6
        assert page["returned"] == len(page["events"]) == 1
        rows.extend(page["events"])
        if page["next_cursor"] is None:
            break
        assert page["next_offset"] == len(rows)
        args["cursor"] = page["next_cursor"]
    assert len(rows) == 6
    first = [r for r in rows if r["EventRecordID"] == 100]
    assert {r["role"] for r in first} == {"subject", "target"}
    assert len({r["event_ref"] for r in first}) == 1
    assert {r["logon_id"] for r in first} == {"0X00003F213B", "0x00003f213b"}
    assert {r["normalized_logon_id"] for r in rows} == {"0x3f213b"}
    assert all(str(r["logon_type"]) == "3" for r in rows)
    assert len({(r["event_ref"], r["role"]) for r in rows}) == 6


@pytest.mark.parametrize("invalid,remove", [
    ({}, "start_time"), ({}, "end_time"),
    ({"logon_id": -1}, None), ({"logon_id": 2 ** 64}, None),
    ({"logon_id": True}, None), ({"logon_id": "not-a-luid"}, None),
    ({"start_time": "2026-09-09T20:44:00"}, None),
    ({"end_time": "2026-09-17T20:44:00Z"}, None),
    ({"end_time": "2026-09-08T20:44:00Z"}, None),
])
def test_correlation_rejects_unbounded_or_invalid_inputs(batch2_source, invalid, remove):
    path, _ = batch2_source
    args = {"evtx_path": path, "logon_id": "0x3f213b", **WINDOW, **invalid}
    if remove:
        args.pop(remove)
    result = run(sdk_call("evtx_correlate_logon_id", args))
    assert result.isError
    assert len(result.content[0].text) < 1000


def test_export_budget_is_independent_of_persisted_rows(batch2_source, tmp_path):
    path, _ = batch2_source
    output = tmp_path / "exports"
    result = run(sdk_call("evtx_export", {
        "evtx_path": path, "output_dir": str(output), "max_chars": 4000,
        "where": {"SubjectUserName": {"neq": "Administrator"}},
    }))
    data = assert_structured(result, 4000)
    blob = Path(data["path"]).read_bytes()
    rows = [json.loads(line) for line in blob.splitlines()]
    assert [r["EventRecordID"] for r in rows] == [100, 102, 103]
    assert data["exported_rows"] == len(rows) == 3
    assert data["exported_bytes"] == len(blob)
    assert data["sha256"] == hashlib.sha256(blob).hexdigest()
    assert data["export_complete"] is True
    assert data["scan_complete"] is True
    assert data["export_limit_hit"] is False
    assert data["preview_returned"] == len(data["preview"]) < 3
    assert data["preview_clipped"] is True
    assert data["payload_clipped"] is True
    assert data["preview"] == rows[:len(data["preview"])]
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    jsonschema.validate(data, definitions["evtx_export"].outputSchema)


@pytest.mark.parametrize("invalid", [
    {"format": "csv"}, {"max_rows": 0}, {"max_rows": True},
    {"preview_rows": -1}, {"preview_rows": 101}, {"preview_rows": 1.5},
    {"max_chars": 1023}, {"where": {"EventID": {"exists": "yes"}}},
])
def test_invalid_export_does_not_publish(batch2_source, tmp_path, invalid):
    path, _ = batch2_source
    output = tmp_path / "exports"
    result = run(sdk_call("evtx_export", {
        "evtx_path": path, "output_dir": str(output), **invalid,
    }))
    assert result.isError
    assert not output.exists() or not list(output.iterdir())


def test_impossible_export_metadata_budget_does_not_publish(batch2_source, tmp_path):
    path, _ = batch2_source
    output = tmp_path / "exports"
    # Valid schema budget, but the full predicate metadata alone cannot fit.
    result = run(sdk_call("evtx_export", {
        "evtx_path": path, "output_dir": str(output), "max_chars": 1024,
        "preview_rows": 0, "where": {"SubjectUserName": {"eq": "x" * 2000}},
    }))
    assert result.isError
    assert not output.exists() or not list(output.iterdir())


def test_stdio_new_helpers_roundtrip(batch2_source, tmp_path):
    """Real child server/SDK, with only its raw evidence reader replaced."""
    path, records = batch2_source
    root = Path(__file__).resolve().parents[1]
    record_file = tmp_path / "records.json"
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
                definitions = {t.name: t for t in (await session.list_tools()).tools}
                correlation = await session.call_tool("evtx_correlate_logon_id", {
                    "evtx_path": path, "logon_id": "0x3f213b", **WINDOW,
                })
                data = assert_structured(correlation, 12000)
                assert data["returned"] == 6
                jsonschema.validate(data, definitions["evtx_correlate_logon_id"].outputSchema)
                filtered = await session.call_tool("evtx_security_search", {
                    "evtx_path": path, "event_type": "logon", "compact": True,
                    "fields": ["EventRecordID"], "where": {"SubjectUserName": {"neq": "Administrator"}},
                })
                assert payload(filtered)["returned"] == 3
                exported = await session.call_tool("evtx_export", {
                    "evtx_path": path, "output_dir": str(tmp_path / "stdio-export"),
                    "fields": ["EventRecordID"], "preview_rows": 0,
                })
                data = assert_structured(exported, 12000)
                assert data["exported_rows"] == 5
                assert data["preview"] == []
                assert len(Path(data["path"]).read_bytes().splitlines()) == 5
                jsonschema.validate(data, definitions["evtx_export"].outputSchema)
                error = await session.call_tool("evtx_correlate_logon_id", {
                    "evtx_path": path, "logon_id": "0x3f213b",
                })
                assert error.isError

    run(asyncio.wait_for(roundtrip(), timeout=30))


def test_projected_export_preserves_present_null(batch2_source, tmp_path):
    path, records = batch2_source
    event = json.loads(records[0]["data"])
    event["Event"]["EventData"]["Nullable"] = None
    records[0]["data"] = json.dumps(event)
    data = assert_structured(run(sdk_call("evtx_export", {
        "evtx_path": path, "output_dir": str(tmp_path / "null-export"),
        "where": {"EventData.Nullable": {"exists": True}},
        "fields": ["EventRecordID", "EventData.Nullable"], "preview_rows": 10,
    })), 12000)
    rows = [json.loads(line) for line in Path(data["path"]).read_bytes().splitlines()]
    assert len(rows) == 1
    assert rows[0]["EventRecordID"] == 100
    assert "EventData.Nullable" in rows[0]
    assert rows[0]["EventData.Nullable"] is None
    assert data["preview"] == rows


def test_export_row_cap_is_reported_as_incomplete(batch2_source, tmp_path):
    path, _ = batch2_source
    data = assert_structured(run(sdk_call("evtx_export", {
        "evtx_path": path, "output_dir": str(tmp_path / "capped"),
        "fields": ["EventRecordID"], "max_rows": 2,
    })), 12000)
    rows = [json.loads(line) for line in Path(data["path"]).read_bytes().splitlines()]
    assert [row["EventRecordID"] for row in rows] == [100, 101]
    assert data["exported_rows"] == 2
    assert data["total_matched"] == 5
    assert data["total_matched_exact"] is True
    assert data["scan_complete"] is True
    assert data["export_complete"] is False
    assert data["export_limit_hit"] is True
    assert data["preview"] == rows


def test_tool_schemas_advertise_batch2_contracts():
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    for name in ("evtx_search", "evtx_security_search", "evtx_export"):
        properties = definitions[name].inputSchema["properties"]
        assert "where" in properties
        assert "where_case_sensitive" in properties
    for name in ("evtx_correlate_logon_id", "evtx_export"):
        assert definitions[name].outputSchema is not None
    required = definitions["evtx_correlate_logon_id"].inputSchema["required"]
    assert {"evtx_path", "logon_id", "start_time", "end_time"} <= set(required)
