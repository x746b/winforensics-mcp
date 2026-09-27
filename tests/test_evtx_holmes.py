"""Opt-in checks against external Holmes EVTX evidence (never checked in).

Set WINFORENSICS_HOLMES_ROOT to the directory containing borrowed-name/ and
last-light/. Assertions deliberately avoid printing complete evidence rows.
"""
from __future__ import annotations

import asyncio
from collections import Counter
from datetime import datetime
import hashlib
import os
from pathlib import Path

import pytest

from winforensics_mcp import server
from winforensics_mcp.parsers import evtx_parser


FILES = {
    "ntlm": (
        "borrowed-name/C/Windows/System32/winevt/logs/Microsoft-Windows-NTLM%4Operational.evtx",
        "37682577f44e364f4b6bb9a0ef9d0a1e7d7feea4da23990f7154188cf5f7689b",
    ),
    "sysmon": (
        "last-light/C/Windows/System32/winevt/logs/Microsoft-Windows-Sysmon%4Operational.evtx",
        "b3f44a7c023e8dfa822ce1a3068cfd80a03ab0220860d081f797ce31429f3495",
    ),
    "security": (
        "last-light/C/Windows/System32/winevt/logs/Security.evtx",
        "0c46391a3928b98fde8308a415f8cb6c1a9c28e5fd23655a5105f736b79ca2a4",
    ),
}


@pytest.fixture(scope="module")
def evidence():
    root = os.environ.get("WINFORENSICS_HOLMES_ROOT")
    if not root:
        pytest.skip("set WINFORENSICS_HOLMES_ROOT for external-evidence integration")
    paths = {}
    for name, (relative, expected) in FILES.items():
        path = Path(root) / relative
        assert path.is_file(), f"missing external {name} fixture"
        with path.open("rb") as stream:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        assert digest.hexdigest() == expected, f"wrong {name} fixture hash"
        paths[name] = str(path)
    evtx_parser.evtx_clear_cache()
    yield paths
    evtx_parser.evtx_clear_cache()


def call(name, arguments):
    result = asyncio.run(server.call_tool(name, arguments))
    assert result.isError is False
    assert result.structuredContent is not None
    size = len(result.model_dump_json(by_alias=True, exclude_none=True))
    assert size <= arguments.get("max_chars", 12000)
    assert result.structuredContent["returned_chars"] == size
    assert len(result.content[0].text) < 400
    return result.structuredContent


def traverse(arguments):
    events = []
    for _ in range(300):
        page = call("evtx_search", arguments)
        assert page["returned"] == len(page["events"])
        assert page["scan_complete"] is True
        assert page["total_matched_exact"] is True
        events.extend(page["events"])
        if page["next_cursor"] is None:
            assert page["payload_clipped"] is False
            assert page["result_set_complete"] is True
            break
        assert page["returned"] > 0
        assert page["next_offset"] == len(events)
        arguments = {**arguments, "cursor": page["next_cursor"]}
    else:
        pytest.fail("external evidence pagination did not terminate")
    references = [event["event_ref"] for event in events]
    assert len(set(references)) == len(references)
    return events


def test_ntlm_all_46_records_reachable_and_precise_control(evidence):
    events = traverse({
        "evtx_path": evidence["ntlm"], "compact": True, "max_chars": 12000,
        "limit": 100, "timestamp_precision": "both",
        "fields": ["EventID", "TimeCreated", "ProcessName", "Username"],
    })
    assert len(events) == 46
    assert Counter(event["EventID"] for event in events) == {4021: 5, 4022: 10, 4023: 31}
    control = call("evtx_search", {
        "evtx_path": evidence["ntlm"], "compact": True, "max_chars": 4096,
        "contains": ["winupdate", "afenwick"], "timestamp_precision": "both",
        "event_ids": [4021],
        "start_time": "2026-09-09T20:44:11Z", "end_time": "2026-09-09T20:44:12Z",
        "fields": ["EventID", "TimeCreated", "ProcessName", "Username"],
    })
    assert control["returned"] == 1
    event = control["events"][0]
    assert event["TimeCreated"] == "2026-09-09T20:44:11.745044Z"
    assert event["timestamp_second"] == "2026-09-09 20:44:11"
    detail = call("evtx_get_event", {
        "evtx_path": evidence["ntlm"], "event_ref": event["event_ref"], "max_chars": 12000,
    })
    assert detail["event"]["TimeCreated"] == event["TimeCreated"]
    assert detail["event"]["EventData"]["ProcessName"] == "winupdate"
    assert detail["event"]["EventData"]["Username"] == "afenwick"


def test_security_245_rows_no_longer_skips_budgeted_rows(evidence):
    events = traverse({
        "evtx_path": evidence["security"], "output_format": "structured",
        "max_chars": 12000, "limit": 100,
        "event_ids": [4720, 4722, 4723, 4724, 4725, 4726, 4738, 4741, 4742],
    })
    assert len(events) == 245


def test_sysmon_service_agent_hash_timestamp_and_full_detail(evidence):
    page = call("evtx_search", {
        "evtx_path": evidence["sysmon"], "compact": True, "max_chars": 12000,
        "limit": 1, "timestamp_precision": "both",
        "event_ids": [1], "contains": ["svc_bkup"],
        "fields": ["EventID", "EventRecordID", "TimeCreated", "EventData.Image", "EventData.Hashes"],
    })
    assert page["returned"] == 1
    event = page["events"][0]
    assert event["EventID"] == 1
    assert event["EventData.Image"].lower().endswith("\\svc_bkup")
    assert "SHA256=1E44C63950DD4FE1FFCC955C08D509132BCADDF87BBB08F5EA622D0533625274" in event["EventData.Hashes"]
    precise = datetime.fromisoformat(event["TimeCreated"].replace("Z", "+00:00"))
    assert event["timestamp_second"] == precise.strftime("%Y-%m-%d %H:%M:%S")
    detail = call("evtx_get_event", {
        "evtx_path": evidence["sysmon"], "event_ref": event["event_ref"], "max_chars": 40000,
    })
    assert detail["event"]["EventRecordID"] == event["EventRecordID"]
    assert detail["event"]["TimeCreated"] == event["TimeCreated"]
    assert detail["event"]["EventData"]
