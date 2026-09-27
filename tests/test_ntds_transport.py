"""NTDS metadata SDK validation, native response budgets, and stdio transport."""
from __future__ import annotations

import json
import sys

import jsonschema
import pytest

from winforensics_mcp import server
from tests.test_evtx_transport import assert_structured, run, sdk_call


TOOLS = ("ntds_get_object_by_sam", "ntds_get_object_sid", "ntds_get_domain_info", "ntds_get_trusts")


def arguments(name, path):
    result = {"ntds_path": str(path)}
    if name in ("ntds_get_object_by_sam", "ntds_get_object_sid"):
        result["sam_account_name"] = "synthetic$"
    return result


@pytest.mark.parametrize("name", TOOLS)
@pytest.mark.parametrize("invalid", [
    {"ntds_path": 7}, {"max_scan": 0}, {"max_scan": True},
    {"max_chars": 1023}, {"max_chars": 40001},
    {"domain_dn": 5}, {"diagnostic_limit": -1},
])
def test_sdk_rejects_invalid_ntds_arguments(tmp_path, name, invalid):
    result = run(sdk_call(name, {**arguments(name, tmp_path / "unused.dit"), **invalid}))
    assert result.isError
    assert "validation" in result.content[0].text.lower()
    assert len(result.content[0].text) < 1000


@pytest.mark.parametrize("name", ["ntds_get_object_by_sam", "ntds_get_object_sid"])
@pytest.mark.parametrize("invalid", [{"sam_account_name": ""}, {"sam_account_name": []}])
def test_invalid_account_selectors(tmp_path, name, invalid):
    result = run(sdk_call(name, {**arguments(name, tmp_path / "unused.dit"), **invalid}))
    assert result.isError
    assert len(result.content[0].text) < 1000


@pytest.mark.parametrize("invalid", [
    {"fields": ["unicodePwd"]}, {"fields": ["supplementalCredentials"]},
    {"fields": "object_sid"}, {"fields": [123]},
])
def test_object_projection_is_metadata_only(tmp_path, invalid):
    result = run(sdk_call("ntds_get_object_by_sam", {
        "ntds_path": str(tmp_path / "unused.dit"), "sam_account_name": "synthetic$", **invalid,
    }))
    assert result.isError
    assert "validation" in result.content[0].text.lower()


@pytest.mark.parametrize("invalid", [
    {"limit": 0}, {"offset": -1}, {"cursor": 3}, {"limit": True},
])
def test_invalid_trust_page_arguments(tmp_path, invalid):
    result = run(sdk_call("ntds_get_trusts", {"ntds_path": str(tmp_path / "unused.dit"), **invalid}))
    assert result.isError
    assert "validation" in result.content[0].text.lower()


def test_ntds_tools_advertise_structured_metadata_contracts():
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    for name in TOOLS:
        assert definitions[name].outputSchema is not None
        schema = definitions[name].inputSchema
        assert "ntds_path" in schema["required"]
        assert "max_chars" in schema["properties"]
        assert "max_scan" in schema["properties"]
        assert "diagnostic_limit" in schema["properties"]
        assert "system_hive" not in schema["properties"]
    fields = definitions["ntds_get_object_by_sam"].inputSchema["properties"]["fields"]["items"]["enum"]
    assert set(fields) == {"dnt", "dn", "name", "sam_account_name", "object_sid", "object_classes", "deleted", "recycled"}


@pytest.fixture
def metadata_backend(monkeypatch):
    """Stub only backend results; retain server dispatch, SDK and budgeting."""
    import base64
    import copy
    import hashlib
    from types import SimpleNamespace
    from winforensics_mcp import parsers

    state = SimpleNamespace(calls=[], object_status="found", object_count=1, complete=True, padding=0)
    common = {"source": {"path": "/synthetic/metadata.dit"}, "scan_complete": True,
              "scan_limit_hit": False, "schema_complete": True, "database_clean": True,
              "scanned_records": 12, "total_records": 12, "parse_errors": 0,
              "diagnostics": [], "results_complete": True}

    def cursor(query_ref, offset):
        return base64.urlsafe_b64encode(json.dumps({"q": query_ref, "o": offset}).encode()).decode()

    def object_result(*args, **kwargs):
        state.calls.append((args, kwargs))
        fields = kwargs.get("fields")
        row = {"dnt": 7, "dn": "CN=synthetic,DC=example,DC=test", "name": "synthetic",
               "sam_account_name": "synthetic$", "object_sid": "S-1-5-21-111-222-333-1001",
               "object_classes": ["top", "computer"], "deleted": False, "recycled": False}
        if state.padding:
            row["name"] = "é漢😀" * state.padding
        if fields is not None:
            row = {key: row[key] for key in fields}
        rows = [{**row, **({"dnt": 7 + index} if "dnt" in row else {})}
                for index in range(state.object_count)]
        return {**copy.deepcopy(common), "status": state.object_status, "objects": rows,
                "matched_count": len(rows), "returned": len(rows), "match_count_exact": state.complete,
                "candidates_truncated": False, "results_complete": state.complete,
                "scan_complete": state.complete, "scan_limit_hit": not state.complete}

    def domain_result(*args, **kwargs):
        state.calls.append((args, kwargs))
        return {**copy.deepcopy(common), "domains": [{"domain_dn": "DC=example,DC=test",
                 "object_sid": "S-1-5-21-111-222-333", "name": "x" * state.padding}],
                "forest_root": {"status": "found", "domain_dn": "DC=example,DC=test",
                 "object_sid": "S-1-5-21-111-222-333", "evidence": ["synthetic relationship"]}}

    def trusts_result(*args, **kwargs):
        state.calls.append((args, kwargs))
        query_ref = hashlib.sha256(json.dumps([args, kwargs.get("domain_dn")]).encode()).hexdigest()
        offset = kwargs.get("offset", 0)
        if kwargs.get("cursor"):
            decoded = json.loads(base64.urlsafe_b64decode(kwargs["cursor"]))
            if decoded["q"] != query_ref:
                raise ValueError("Cursor source or query changed")
            offset = decoded["o"]
        all_rows = [{"dnt": 100 + index, "trust_partner": f"partner-{index}.example",
                     "dn": f"CN=partner-{index},DC=example,DC=test",
                     "source_domain_dn": "DC=example,DC=test", "flat_name": "é漢😀" * state.padding,
                     "security_identifier": f"S-1-5-21-111-222-{index + 1}",
                     "direction": 3, "type": 2, "attributes": 32, "deleted": False, "recycled": False}
                    for index in range(6)]
        rows = all_rows[offset:offset + kwargs.get("limit", 40)]
        next_offset = offset + len(rows) if offset + len(rows) < len(all_rows) else None
        return {**copy.deepcopy(common), "trusts": rows, "returned": len(rows), "offset": offset,
                "next_offset": next_offset, "next_cursor": cursor(query_ref, next_offset) if next_offset else None,
                "query_ref": query_ref, "total_matched": len(all_rows), "total_matched_exact": True,
                "results_complete": next_offset is None, "truncated": next_offset is not None}

    module = SimpleNamespace(ntds_get_object_by_sam=object_result, ntds_get_object_sid=object_result,
        ntds_get_domain_info=domain_result, ntds_get_trusts=trusts_result, make_ntds_cursor=cursor)
    monkeypatch.setattr(parsers, "ntds_parser", module, raising=False)
    monkeypatch.setitem(sys.modules, "winforensics_mcp.parsers.ntds_parser", module)
    return state


@pytest.mark.parametrize("name", TOOLS)
@pytest.mark.parametrize("direct", [False, True])
def test_native_metadata_dispatch_and_schema(metadata_backend, name, direct):
    args = {**arguments(name, "/synthetic/metadata.dit"), "domain_dn": "DC=example,DC=test",
            "max_scan": 1234, "diagnostic_limit": 3, "max_chars": 12000}
    if name == "ntds_get_object_by_sam":
        args["fields"] = ["sam_account_name", "object_sid"]
    caller = server.call_tool if direct else sdk_call
    result = run(caller(name, args))
    data = assert_structured(result, 12000)
    assert data["payload_clipped"] is False
    definitions = {tool.name: tool for tool in run(server.list_tools())}
    jsonschema.validate(data, definitions[name].outputSchema)
    assert len(metadata_backend.calls) == 1
    positional, options = metadata_backend.calls[0]
    assert positional[0] == args["ntds_path"]
    assert options["domain_dn"] == args["domain_dn"]
    assert options["max_scan"] == 1234
    assert options["diagnostic_limit"] == 3
    if "sam_account_name" in args:
        assert positional[1] == args["sam_account_name"]
    if "fields" in args:
        assert options["fields"] == args["fields"]
        assert set(data["objects"][0]) == set(args["fields"])
    assert '"objects"' not in result.content[0].text
    assert '"trusts"' not in result.content[0].text


@pytest.mark.parametrize("status,count,complete", [
    ("not_found", 0, True), ("ambiguous", 2, True), ("incomplete", 0, False),
])
def test_object_status_and_candidate_counts_survive_transport(metadata_backend, status, count, complete):
    metadata_backend.object_status = status
    metadata_backend.object_count = count
    metadata_backend.complete = complete
    data = assert_structured(run(sdk_call("ntds_get_object_sid", {
        "ntds_path": "/synthetic/metadata.dit", "sam_account_name": "synthetic$",
    })), 12000)
    assert data["status"] == status
    assert data["matched_count"] == data["returned"] == len(data["objects"]) == count
    assert data["match_count_exact"] is complete
    assert data["results_complete"] is complete


@pytest.mark.parametrize("name", ["ntds_get_object_by_sam", "ntds_get_domain_info"])
def test_strict_metadata_budget_does_not_silently_trim(metadata_backend, name):
    metadata_backend.padding = 20000
    result = run(sdk_call(name, {**arguments(name, "/synthetic/metadata.dit"), "max_chars": 12000}))
    assert result.isError
    assert result.structuredContent is None
    assert len(result.content[0].text) < 1000
    assert "max_chars" in result.content[0].text


def test_trust_budgeted_continuations_do_not_skip_rows(metadata_backend):
    metadata_backend.padding = 700
    args = {"ntds_path": "/synthetic/metadata.dit", "max_chars": 4000}
    seen = []
    clipping_seen = False
    for _ in range(10):
        data = assert_structured(run(sdk_call("ntds_get_trusts", args)), 4000)
        assert data["returned"] == len(data["trusts"]) > 0
        assert data["offset"] == len(seen)
        clipping_seen |= data["payload_clipped"]
        seen.extend(row["dnt"] for row in data["trusts"])
        if data["next_cursor"] is None:
            assert data["results_complete"] is True
            break
        assert data["next_offset"] == len(seen)
        assert data["results_complete"] is False
        assert data["serialized_chars"] > data["returned_chars"]
        args["cursor"] = data["next_cursor"]
    else:
        pytest.fail("budgeted trust continuation failed to terminate")
    assert clipping_seen
    assert seen == list(range(100, 106))


def test_one_oversized_trust_is_explicit_error(metadata_backend):
    metadata_backend.padding = 10000
    result = run(sdk_call("ntds_get_trusts", {"ntds_path": "/synthetic/metadata.dit", "limit": 1}))
    assert result.isError
    assert result.structuredContent is None
    assert len(result.content[0].text) < 1000


def test_sdk_rejects_secret_projection_before_backend_call(metadata_backend):
    result = run(sdk_call("ntds_get_object_by_sam", {
        "ntds_path": "/synthetic/metadata.dit", "sam_account_name": "synthetic$", "fields": ["unicodePwd"],
    }))
    assert result.isError
    assert metadata_backend.calls == []
