"""Opt-in NTDS metadata checks against external, hash-verified Holmes evidence.

Only targeted metadata columns are read. No SYSTEM hive or account-secret
material is needed. Raw pyesedb/EVTX checks do not import production helpers.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path

import pytest

from tests.test_evtx_transport import assert_structured, run, sdk_call


NTDS_RELATIVE = "last-light/ntdsutil/Active Directory/ntds.dit"
SECURITY_RELATIVE = "last-light/C/Windows/System32/winevt/logs/Security.evtx"
NTDS_HASH = "3db205e572d2733b94ecfa168d8ff0b392f53bbbc971f0c64929a0b3e122557b"
SECURITY_HASH = "0c46391a3928b98fde8308a415f8cb6c1a9c28e5fd23655a5105f736b79ca2a4"
LOCAL_DN = "DC=core,DC=diogenes,DC=htb"
ROOT_DN = "DC=diogenes,DC=htb"


def hash_file(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def persisted_sid(raw):
    assert raw[0] == 1 and len(raw) == 8 + 4 * raw[1]
    pieces = [int.from_bytes(raw[8 + 4 * i:12 + 4 * i], "big" if i == raw[1] - 1 else "little")
              for i in range(raw[1])]
    return "S-1-" + str(int.from_bytes(raw[2:8], "big")) + "-" + "-".join(map(str, pieces))


@pytest.fixture(scope="module")
def ntds_evidence():
    root = os.environ.get("WINFORENSICS_HOLMES_ROOT")
    if not root:
        pytest.skip("set WINFORENSICS_HOLMES_ROOT for external NTDS evidence")
    ntds, security = Path(root) / NTDS_RELATIVE, Path(root) / SECURITY_RELATIVE
    assert ntds.is_file() and security.is_file()
    assert hash_file(ntds) == NTDS_HASH
    assert hash_file(security) == SECURITY_HASH
    pyesedb = pytest.importorskip("pyesedb")
    evtx = pytest.importorskip("evtx")
    database = pyesedb.file()
    database.open(str(ntds))
    try:
        table = database.get_table_by_name("datatable")
        columns = {table.get_column(i).name: i for i in range(table.number_of_columns)}
        # These five metadata attributes are verified against schema objects
        # below. No whole records, password attributes, or encrypted values.
        mapping = {"sAMAccountName": "ATTm590045", "objectSid": "ATTr589970",
                   "trustPartner": "ATTm589957", "securityIdentifier": "ATTr589945", "name": "ATTm589825"}
        verified = set()
        account_sids, root_sids, local_sids, trust_sids = [], [], [], []
        for index in range(table.number_of_records):
            record = table.get_record(index)
            ldap_raw = record.get_value_data(columns["ATTm131532"])
            ldap = ldap_raw.decode("utf-16-le") if ldap_raw else None
            if ldap in mapping:
                attribute_id = int.from_bytes(record.get_value_data(columns["ATTc131102"]), "little")
                assert mapping[ldap][4:] == str(attribute_id)
                verified.add(ldap)
            sam = record.get_value_data(columns[mapping["sAMAccountName"]])
            if sam and sam.decode("utf-16-le").casefold() == "svc_bkup$":
                account_sids.append(persisted_sid(record.get_value_data(columns[mapping["objectSid"]])))
            name = record.get_value_data(columns[mapping["name"]])
            if name and name.decode("utf-16-le") in {"core", "diogenes"}:
                sid = record.get_value_data(columns[mapping["objectSid"]])
                if sid:
                    (local_sids if name.decode("utf-16-le") == "core" else root_sids).append(persisted_sid(sid))
            partner = record.get_value_data(columns[mapping["trustPartner"]])
            if partner and partner.decode("utf-16-le") == "diogenes.htb":
                trust_sids.append(persisted_sid(record.get_value_data(columns[mapping["securityIdentifier"]])))
        assert verified == set(mapping)
        assert len(account_sids) == len(root_sids) == len(local_sids) == len(trust_sids) == 1
        total_records = table.number_of_records
    finally:
        database.close()
    corroboration = Counter()
    for raw in evtx.PyEvtxParser(str(security)).records_json():
        event = json.loads(raw["data"])["Event"]
        data = event.get("EventData") or {}
        if event["System"]["EventID"] in (4741, 4742) and data.get("TargetUserName", "").casefold() == "svc_bkup$":
            assert data["TargetSid"] == account_sids[0]
            corroboration["account"] += 1
        if event["System"]["EventID"] == 4706 and data.get("DomainName") == "diogenes.htb":
            assert data["DomainSid"] == root_sids[0] == trust_sids[0]
            corroboration["trust"] += 1
    assert corroboration == {"account": 2, "trust": 1}
    return {"path": str(ntds), "account_sid": account_sids[0], "local_sid": local_sids[0],
            "root_sid": root_sids[0], "total_records": total_records}


def call(name, args):
    data = assert_structured(run(sdk_call(name, args)), args.get("max_chars", 12000))
    assert data["scan_complete"] is True
    assert data["schema_complete"] is True
    assert data["scan_limit_hit"] is False
    assert data["results_complete"] is (data.get("next_cursor") is None)
    assert data["parse_errors"] == 0
    return data


def test_targeted_machine_account_matches_raw_ntds_and_security_events(ntds_evidence):
    data = call("ntds_get_object_by_sam", {
        "ntds_path": ntds_evidence["path"], "sam_account_name": "svc_bkup$",
        "fields": ["sam_account_name", "object_sid", "dn", "object_classes"],
    })
    assert data["status"] == "found"
    assert data["matched_count"] == data["returned"] == len(data["objects"]) == 1
    assert data["match_count_exact"] is True
    row = data["objects"][0]
    assert row["object_sid"] == ntds_evidence["account_sid"]
    assert row["sam_account_name"] == "svc_bkup$"
    assert row["dn"] == "CN=svc_bkup,CN=Computers," + LOCAL_DN
    assert "computer" in row["object_classes"]
    assert set(row) <= {"sam_account_name", "object_sid", "dn", "object_classes"}


def test_sid_helper_and_case_insensitive_selector(ntds_evidence):
    data = call("ntds_get_object_sid", {
        "ntds_path": ntds_evidence["path"], "sam_account_name": "SVC_BKUP$", "domain_dn": LOCAL_DN,
    })
    assert data["status"] == "found"
    assert len(data["objects"]) == 1
    assert data["objects"][0]["object_sid"] == ntds_evidence["account_sid"]


def test_domain_and_forest_root_are_distinct_evidence_objects(ntds_evidence):
    data = call("ntds_get_domain_info", {"ntds_path": ntds_evidence["path"], "domain_dn": LOCAL_DN})
    assert len(data["domains"]) == 1
    domain = data["domains"][0]
    assert domain["object_sid"] == ntds_evidence["local_sid"]
    root = data["forest_root"]
    assert root["domain_dn"] == ROOT_DN
    assert root["dns_name"] == "diogenes.htb"
    assert root["object_sid"] == ntds_evidence["root_sid"]
    assert root["object_sid"] != domain["object_sid"]
    assert root["evidence"]


def test_local_trust_matches_independent_4706_sid(ntds_evidence):
    data = call("ntds_get_trusts", {"ntds_path": ntds_evidence["path"], "domain_dn": LOCAL_DN})
    assert data["returned"] == len(data["trusts"]) == 1
    trust = data["trusts"][0]
    assert trust["source_domain_dn"] == LOCAL_DN
    assert trust["trust_partner"] == "diogenes.htb"
    assert trust["security_identifier"] == ntds_evidence["root_sid"]
    assert (trust["direction"], trust["type"], trust["attributes"]) == (3, 2, 32)
    assert data["next_cursor"] is None


def test_actual_trust_pagination_and_scope_binding(ntds_evidence):
    args = {"ntds_path": ntds_evidence["path"], "limit": 1}
    first = call("ntds_get_trusts", args)
    assert first["returned"] == 1 and first["next_cursor"]
    second = call("ntds_get_trusts", {**args, "cursor": first["next_cursor"]})
    assert second["returned"] == 1 and second["next_cursor"] is None
    assert {row["trust_partner"] for row in first["trusts"] + second["trusts"]} == {"diogenes.htb", "core.diogenes.htb"}
    assert first["trusts"][0]["dnt"] != second["trusts"][0]["dnt"]
    changed = run(sdk_call("ntds_get_trusts", {**args, "domain_dn": LOCAL_DN, "cursor": first["next_cursor"]}))
    assert changed.isError


def test_absence_and_capped_scan_are_not_confused(ntds_evidence):
    args = {"ntds_path": ntds_evidence["path"], "sam_account_name": "nonexistent-metadata-test$"}
    complete = call("ntds_get_object_by_sam", args)
    assert complete["status"] == "not_found"
    assert complete["match_count_exact"] is True
    assert complete["objects"] == []
    incomplete = assert_structured(run(sdk_call("ntds_get_object_by_sam", {**args, "max_scan": 1})), 12000)
    assert incomplete["status"] == "incomplete"
    assert incomplete["scan_complete"] is False
    assert incomplete["scan_limit_hit"] is True
    assert incomplete["results_complete"] is False
    assert incomplete["match_count_exact"] is False


def test_root_domain_selector_does_not_return_child_account(ntds_evidence):
    data = call("ntds_get_object_by_sam", {
        "ntds_path": ntds_evidence["path"], "sam_account_name": "svc_bkup$", "domain_dn": ROOT_DN,
    })
    assert data["status"] == "not_found"
    assert data["objects"] == []
    assert data["match_count_exact"] is True


def test_domain_response_rejects_impossibly_small_budget(ntds_evidence):
    result = run(sdk_call("ntds_get_domain_info", {"ntds_path": ntds_evidence["path"], "max_chars": 1024}))
    assert result.isError
    assert len(result.content[0].text) < 1000
    assert "max_chars" in result.content[0].text


def test_real_stdio_metadata_roundtrip(ntds_evidence, tmp_path):
    """Real unmodified child server and SDK against the external ESE backend."""
    import asyncio
    import sys
    import jsonschema
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    development = Path(__file__).resolve().parents[1]
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "winforensics_mcp.server"], cwd=str(development),
        env={**os.environ, "PYTHONPATH": str(development), "PYTHONDONTWRITEBYTECODE": "1"},
    )

    async def roundtrip():
        with (tmp_path / "ntds-stdio.log").open("w") as log:
            async with stdio_client(params, errlog=log) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    definitions = {tool.name: tool for tool in (await session.list_tools()).tools}
                    result = await session.call_tool("ntds_get_object_sid", {
                        "ntds_path": str(Path(ntds_evidence["path"]).resolve()), "sam_account_name": "svc_bkup$",
                    })
                    data = assert_structured(result, 12000)
                    assert data["objects"][0]["object_sid"] == ntds_evidence["account_sid"]
                    assert '"objects"' not in result.content[0].text
                    jsonschema.validate(data, definitions["ntds_get_object_sid"].outputSchema)
                    result = await session.call_tool("ntds_get_trusts", {
                        "ntds_path": str(Path(ntds_evidence["path"]).resolve()), "domain_dn": LOCAL_DN,
                    })
                    data = assert_structured(result, 12000)
                    assert data["trusts"][0]["security_identifier"] == ntds_evidence["root_sid"]
                    jsonschema.validate(data, definitions["ntds_get_trusts"].outputSchema)
                    invalid = await session.call_tool("ntds_get_object_by_sam", {
                        "ntds_path": str(Path(ntds_evidence["path"]).resolve()),
                        "sam_account_name": "svc_bkup$", "fields": ["unicodePwd"],
                    })
                    assert invalid.isError
                    assert len(invalid.content[0].text) < 1000

    run(asyncio.wait_for(roundtrip(), timeout=45))
