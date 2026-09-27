"""Synthetic wire-format fixtures derived from MS-DTYP, not Windows APIs."""
import base64
import hashlib
import random
import struct
from uuid import UUID

import pytest

from winforensics_mcp.parsers import security_descriptor as sd
from winforensics_mcp.parsers import evtx_parser


def sid(*subauthorities, authority=5, revision=1):
    return bytes((revision, len(subauthorities))) + authority.to_bytes(6, "big") + struct.pack(f"<{len(subauthorities)}I", *subauthorities)


def ace(kind=0, trustee=None, mask=0x100, flags=0, object_flags=0, object_type=None, inherited_type=None, padding=b""):
    body = struct.pack("<I", mask)
    if kind in (5, 6, 7):
        body += struct.pack("<I", object_flags)
        if object_flags & 1:
            body += UUID(object_type or "00112233-4455-6677-8899-aabbccddeeff").bytes_le
        if object_flags & 2:
            body += UUID(inherited_type or "ffeeddcc-bbaa-9988-7766-554433221100").bytes_le
    body += trustee if trustee is not None else sid(21, 1, 2, 3, 1001)
    body += padding
    return struct.pack("<BBH", kind, flags, len(body) + 4) + body


def acl(*entries, revision=2, slack=b""):
    body = b"".join(entries) + slack
    return struct.pack("<BBHHH", revision, 0, 8 + len(body), len(entries), 0) + body


def descriptor(*, owner=None, group=None, dacl=None, sacl=None, dacl_present=False, sacl_present=False, order=("owner", "group", "sacl", "dacl")):
    values = {"owner": owner, "group": group, "dacl": dacl, "sacl": sacl}
    positions = dict.fromkeys(values, 0)
    body = b""
    for name in order:
        if values[name] is not None:
            body += b"\0" * (-len(body) % 4)
            positions[name] = 20 + len(body)
            body += values[name]
    control = 0x8000 | (4 if dacl_present or dacl is not None else 0) | (16 if sacl_present or sacl is not None else 0)
    return struct.pack("<BBHIIII", 1, 0, control, *(positions[name] for name in ("owner", "group", "sacl", "dacl"))) + body


def decode(raw, **kwargs):
    return sd.decode_security_descriptor(raw, encoding="binary", **kwargs)


def patch(raw, offset, fmt, value):
    result = bytearray(raw)
    struct.pack_into(fmt, result, offset, value)
    return bytes(result)


def assert_invalid(raw, code):
    result = decode(raw)
    assert result["parse_status"] == "invalid"
    assert not result["parse_complete"]
    assert code in {error["code"] for error in result["parse_errors"]}
    assert result["owner"] is None and result["group"] is None
    assert result["dacl"]["state"] == result["sacl"]["state"] == "unparsed"
    assert result["dacl"]["aces"] == result["sacl"]["aces"] == []
    assert result["raw_sha256"] == hashlib.sha256(raw).hexdigest()
    return result


def test_complete_owner_group_allow_deny_and_audit_in_any_component_order():
    raw = descriptor(owner=sid(18), group=sid(32, 544),
                     dacl=acl(ace(1, mask=0x10), ace(0, mask=0x100, flags=0x13)),
                     sacl=acl(ace(2, flags=0xC0)), order=("dacl", "owner", "sacl", "group"))
    result = decode(raw)
    assert result["parse_status"] == "complete" and result["parse_complete"]
    assert result["parse_errors"] == []
    assert result["owner"] == "S-1-5-18" and result["group"] == "S-1-5-32-544"
    assert [row["type"] for row in result["dacl"]["aces"]] == [1, 0]
    row = result["dacl"]["aces"][1]
    assert row["sid"] == "S-1-5-21-1-2-3-1001" and row["mask"] == 0x100
    assert row["mask_hex"] == "0x00000100" and "INHERITED_ACE" in row["flag_names"]
    assert result["sacl"]["aces"][0]["flag_names"] == ["SUCCESSFUL_ACCESS_ACE_FLAG", "FAILED_ACCESS_ACE_FLAG"]
    assert result["aces_declared"] == result["aces_scanned"] == result["aces_returned"] == 3
    assert result["raw_length"] == len(raw)


@pytest.mark.parametrize("kind,name", [(5, "dacl"), (6, "dacl"), (7, "sacl")])
@pytest.mark.parametrize("object_flags", [0, 1, 2, 3])
def test_object_ace_guid_layout_and_sid_endianness(kind, name, object_flags):
    raw = descriptor(**{name: acl(ace(kind, trustee=sid(0x10203040), object_flags=object_flags), revision=4)})
    result = decode(raw)
    assert result["parse_status"] == "complete"
    row = result[name]["aces"][0]
    assert row["sid"] == "S-1-5-270544960"
    assert row["object_flags"] == object_flags
    assert row["object_type"] == ("00112233-4455-6677-8899-aabbccddeeff" if object_flags & 1 else None)
    assert row["inherited_object_type"] == ("ffeeddcc-bbaa-9988-7766-554433221100" if object_flags & 2 else None)


@pytest.mark.parametrize("name", ["dacl", "sacl"])
def test_acl_absent_null_empty_and_unused_slack(name):
    assert decode(descriptor())[name]["state"] == "absent"
    assert decode(descriptor(**{f"{name}_present": True}))[name]["state"] == "null"
    empty = decode(descriptor(**{name: acl()}))
    assert empty[name]["state"] == "empty" and empty[name]["aces_declared"] == 0
    slack = decode(descriptor(**{name: acl(slack=b"ab")}))
    assert slack["parse_status"] == "complete" and slack[name]["size_bytes"] == 10
    assert slack[name]["padding_bytes"] == 2


def test_sid_maximum_count_big_identifier_authority_and_shared_owner_group():
    trustee = sid(*range(15), authority=0x010203040506)
    raw = descriptor(owner=trustee)
    raw = patch(raw, 8, "<I", 20)  # Owner and group point to identical SID bytes.
    result = decode(raw)
    assert result["parse_complete"] and result["owner"] == result["group"]
    assert result["owner"].startswith("S-1-0x010203040506-0-1-2")
    assert_invalid(patch(raw, 21, "B", 16), "sid_subauthority_count")
    assert_invalid(patch(raw, 20, "B", 2), "sid_revision")


def test_overlapping_components_never_claim_complete_but_exact_sid_alias_is_valid():
    raw = descriptor(dacl=acl(ace()))
    # A structurally valid owner SID aliases the trustee embedded inside DACL.
    raw = patch(raw, 4, "<I", 36)
    result = decode(raw)
    assert result["owner"] == "S-1-5-21-1-2-3-1001"
    assert result["parse_status"] == "partial"
    assert "overlapping_components" in {e["code"] for e in result["parse_errors"]}


@pytest.mark.parametrize("offset", [1, 16, 21, 0xFFFFFFFF, 32])
def test_component_offset_bounds_and_alignment(offset):
    raw = descriptor(owner=sid(18))
    assert_invalid(patch(raw, 4, "<I", offset), "component_offset")


@pytest.mark.parametrize("length", [0, 1, 19])
def test_truncated_descriptor_header(length):
    assert_invalid(b"\0" * length, "truncated")


def test_revision_self_relative_presence_and_resource_manager_control():
    raw = descriptor()
    assert_invalid(patch(raw, 0, "B", 2), "descriptor_revision")
    assert_invalid(patch(raw, 2, "<H", 0), "not_self_relative")
    dacl = descriptor(dacl=acl())
    assert_invalid(patch(dacl, 2, "<H", 0x8000), "acl_presence")
    rm = patch(patch(raw, 1, "B", 0xA5), 2, "<H", 0xC000)
    assert decode(rm)["rm_control"] == 0xA5
    assert decode(patch(raw, 1, "B", 0xA5))["rm_control"] is None


def test_acl_revision_reserved_size_count_and_ace_alignment():
    raw = descriptor(dacl=acl(ace()))
    for offset, fmt, value, code in [(20, "B", 1, "acl_revision"), (21, "B", 1, "acl_reserved"),
        (26, "<H", 1, "acl_reserved"), (22, "<H", 4, "acl_size"),
        (22, "<H", 65532, "truncated"), (24, "<H", 999, "acl_ace_count"),
        (30, "<H", 0, "ace_size"), (30, "<H", 17, "ace_size"), (30, "<H", 200, "truncated")]:
        assert_invalid(patch(raw, offset, fmt, value), code)
    assert_invalid(descriptor(dacl=acl(ace(5))), "object_ace_revision")
    assert_invalid(descriptor(dacl=acl(ace(2))), "ace_acl_mismatch")
    assert_invalid(descriptor(sacl=acl(ace(0))), "ace_acl_mismatch")


def test_sid_and_guid_truncation_respects_ace_boundary_not_entire_descriptor():
    raw = descriptor(dacl=acl(ace(), ace()))
    # First ACE too short for its declared SID; next ACE bytes must not repair it.
    assert_invalid(patch(raw, 30, "<H", 16), "truncated")
    object_raw = descriptor(dacl=acl(ace(5, object_flags=3), revision=4))
    assert_invalid(patch(object_raw, 30, "<H", 20), "truncated")
    raw_sid = descriptor(owner=sid(21, 1, 2, 3, 1001))
    assert_invalid(raw_sid[:-1], "truncated")


def test_ace_padding_is_ignored_and_unknown_object_flags_are_partial():
    raw = descriptor(dacl=acl(ace(padding=b"abcd")))
    result = decode(raw)
    assert result["parse_status"] == "complete" and result["dacl"]["aces"][0]["padding_bytes"] == 4
    raw = descriptor(dacl=acl(ace(5, object_flags=4), revision=4))
    result = decode(raw)
    assert result["parse_status"] == "partial"
    assert result["dacl"]["aces"][0]["sid"] == "S-1-5-21-1-2-3-1001"
    assert result["dacl"]["aces"][0]["object_flags"] == 4
    assert not result["dacl"]["parse_complete"]


def test_unknown_ace_preserves_bounded_raw_without_sid_or_rights_and_diagnostic_cap():
    unknown = struct.pack("<BBH", 0xFE, 0, 604) + b"a" * 600
    result = decode(descriptor(dacl=acl(unknown)))
    row = result["dacl"]["aces"][0]
    assert result["parse_status"] == "partial" and not row["supported"]
    assert "sid" not in row and "mask" not in row
    assert row["raw_hex"] == unknown[:256].hex() and row["raw_truncated"]
    assert row["raw_sha256"] == hashlib.sha256(unknown).hexdigest()
    result = decode(descriptor(dacl=acl(*([struct.pack("<BBH", 0xFE, 0, 4)] * 40))), max_aces=0)
    assert len(result["parse_errors"]) == 32 and result["diagnostics_truncated"]
    assert result["diagnostic_count"] == 41


def test_global_output_cap_still_validates_all_aces_and_reports_exact_boundary():
    raw = descriptor(dacl=acl(ace(), ace()), sacl=acl(ace(2)))
    result = decode(raw, max_aces=2)
    assert result["parse_status"] == "partial" and result["ace_limit_hit"]
    assert result["aces_scanned"] == 3 and result["aces_returned"] == 2 and result["aces_omitted"] == 1
    assert result["sacl"]["aces_omitted"] == 1 and result["sacl"]["aces"] == []
    assert decode(raw, max_aces=3)["parse_status"] == "complete"
    assert decode(raw, max_aces=0)["aces_omitted"] == 3
    broken = patch(descriptor(dacl=acl(ace(), ace())), 28 + len(ace()) + 8, "B", 2)
    assert decode(broken, max_aces=1)["parse_status"] == "invalid"


@pytest.mark.parametrize("max_aces", [-1, 257, True, 1.5, "1"])
def test_invalid_output_caps(max_aces):
    with pytest.raises(ValueError, match="max_aces"):
        decode(descriptor(), max_aces=max_aces)


def test_explicit_encodings_hashes_and_placeholder():
    raw = descriptor(dacl=acl(ace()))
    for value, encoding in [(raw.hex(), "hex"), ("0x" + raw.hex(), "hex"),
                            (base64.b64encode(raw).decode(), "base64"), (raw, "binary")]:
        result = sd.decode_security_descriptor(value, encoding)
        assert result["parse_status"] == "complete" and result["raw_sha256"] == hashlib.sha256(raw).hexdigest()
        assert result["input_length"] == len(value)
    for encoding in ("hex", "base64"):
        result = sd.decode_security_descriptor(sd.SOURCE_PLACEHOLDER, encoding)
        assert result["parse_status"] == "source_placeholder" and not result["parse_complete"]
        assert result["raw_value"] == sd.SOURCE_PLACEHOLDER and result["raw_length"] is None
        assert result["owner"] is None and result["group"] is None


@pytest.mark.parametrize("value,encoding", [("0", "hex"), ("zz", "hex"), ("00 00", "hex"),
    ("AAAA\n", "base64"), ("AA", "base64"), ("AB==", "base64"), ("AAAA=", "base64"),
    ("O:SYD:(A;;GA;;;WD)", "sddl"), (b"00", "hex"), ("00", "binary"), (None, "base64")])
def test_invalid_encodings_are_actionable_argument_errors(value, encoding):
    with pytest.raises(ValueError):
        sd.decode_security_descriptor(value, encoding)


def test_size_guards_before_decoding_and_decoded_boundary(monkeypatch):
    called = []
    original = sd.base64.b64decode
    monkeypatch.setattr(sd.base64, "b64decode", lambda *args, **kwargs: (called.append(True), original(*args, **kwargs))[1])
    with pytest.raises(ValueError, match="input limit"):
        sd.decode_security_descriptor("A" * 87385, "base64")
    assert not called
    for raw, encoding in [(b"x" * 65537, "binary"), ("00" * 65537, "hex")]:
        with pytest.raises(ValueError, match="limit|65536"):
            sd.decode_security_descriptor(raw, encoding)
    with pytest.raises(ValueError, match="65536"):
        sd.decode_security_descriptor(base64.b64encode(b"x" * 65537).decode(), "base64")
    boundary = descriptor() + b"\0" * (65536 - 20)
    assert decode(boundary)["raw_length"] == 65536


def test_arbitrary_binary_inputs_never_raise_or_claim_components_on_failure():
    rng = random.Random(1234)
    for _ in range(250):
        raw = rng.randbytes(rng.randrange(0, 300))
        result = decode(raw, max_aces=0)
        assert result["parse_status"] in {"complete", "partial", "invalid"}
        if result["parse_status"] == "invalid":
            assert result["owner"] is None and result["dacl"]["aces"] == []


def test_source_wrapper_provenance_missing_fields_placeholder_and_immutability(tmp_path, monkeypatch):
    path = tmp_path / "source.evtx"
    path.write_bytes(b"synthetic source")
    event = {"EventID": 5136, "EventRecordID": "123", "TimeCreated": "2026-09-09T00:00:00Z", "Computer": "dc",
             "EventData": {"AttributeValue": sd.SOURCE_PLACEHOLDER}, "event_ref": "synthetic-ref"}
    monkeypatch.setattr(evtx_parser, "get_evtx_event", lambda *args: event)
    result = sd.describe_evtx_security_descriptor(path, "synthetic-ref")
    assert result["parse_status"] == "source_placeholder"
    assert result["event_ref"] == "synthetic-ref" and result["event"]["EventID"] == 5136
    assert result["source"]["path"] == str(path.resolve())
    assert result["raw_value_length"] == len(sd.SOURCE_PLACEHOLDER)
    result["event"]["Computer"] = "changed"
    assert event["Computer"] == "dc"
    result = sd.describe_evtx_security_descriptor(path, "synthetic-ref", field="EventData.Missing")
    assert result["parse_status"] == "invalid"
    assert result["parse_errors"][0]["code"] == "missing_source_value"
    event["EventData"]["AttributeValue"] = None
    assert sd.describe_evtx_security_descriptor(path, "synthetic-ref")["parse_status"] == "invalid"
    for options in ({"encoding": "binary"}, {"field": "_raw_xml"}, {"max_aces": -1}):
        with pytest.raises(ValueError):
            sd.describe_evtx_security_descriptor(path, "synthetic-ref", **options)


def test_control_bit_0040_uses_windows_untrusted_constant_without_trust_inference():
    result = decode(patch(descriptor(), 2, "<H", 0x8040))
    assert result["control"] == 0x8040
    assert result["control_flags"] == ["SE_DACL_UNTRUSTED", "SE_SELF_RELATIVE"]
    assert "SE_DACL_TRUSTED" not in result["control_flags"]
