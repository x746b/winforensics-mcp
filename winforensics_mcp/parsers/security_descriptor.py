"""Bounded offline decoding of self-relative Windows security descriptors.

Primary specifications (MS-DTYP; accessed 2026-09-27):
SECURITY_DESCRIPTOR 2.4.6:
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d
SID packet/string 2.4.2.2 / 2.4.2.1:
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/f992ad60-0fe4-4b87-9fed-beb478836861
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/c92a27b1-c772-4fa7-a432-15df5f1b66a1
ACL / ACE_HEADER 2.4.5 / 2.4.4.1:
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/20233ed8-a6c6-4097-aafa-dd545ed24428
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/628ebb1d-c509-4ea0-a10f-77ef97ca4586
Object / audit ACE layouts 2.4.4.3 / 2.4.4.10:
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/c79a383c-2b3f-4655-abe7-dcbb7ce0cfbe
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/9431fd0f-5b9a-47f0-b3f0-3015e2d0d4f9

Windows control constant names (the MS-DTYP DT prose differs for bit 0x0040):
https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/security-descriptor-control

Masks are evidence, not computed effective permissions. Unsupported ACE bodies
are never interpreted as masks or SIDs. SDDL and absolute descriptors are not
supported. No platform security APIs or executable actions are used.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from pathlib import Path
from typing import Any
from uuid import UUID

MAX_DESCRIPTOR_BYTES = 65_536
MAX_ACES = 256
MAX_DIAGNOSTICS = 32
MAX_UNKNOWN_ACE_BYTES = 256
SOURCE_PLACEHOLDER = "Malformed Security Descriptor"

_CONTROL_FLAGS = {
    0x0001: "SE_OWNER_DEFAULTED", 0x0002: "SE_GROUP_DEFAULTED",
    0x0004: "SE_DACL_PRESENT", 0x0008: "SE_DACL_DEFAULTED",
    0x0010: "SE_SACL_PRESENT", 0x0020: "SE_SACL_DEFAULTED",
    0x0040: "SE_DACL_UNTRUSTED", 0x0080: "SE_SERVER_SECURITY",
    0x0100: "SE_DACL_AUTO_INHERIT_REQ", 0x0200: "SE_SACL_AUTO_INHERIT_REQ",
    0x0400: "SE_DACL_AUTO_INHERITED", 0x0800: "SE_SACL_AUTO_INHERITED",
    0x1000: "SE_DACL_PROTECTED", 0x2000: "SE_SACL_PROTECTED",
    0x4000: "SE_RM_CONTROL_VALID", 0x8000: "SE_SELF_RELATIVE",
}
_ACE_FLAGS = {
    0x01: "OBJECT_INHERIT_ACE", 0x02: "CONTAINER_INHERIT_ACE",
    0x04: "NO_PROPAGATE_INHERIT_ACE", 0x08: "INHERIT_ONLY_ACE",
    0x10: "INHERITED_ACE", 0x40: "SUCCESSFUL_ACCESS_ACE_FLAG",
    0x80: "FAILED_ACCESS_ACE_FLAG",
}
_ACE_TYPES = {
    0x00: "ACCESS_ALLOWED_ACE", 0x01: "ACCESS_DENIED_ACE", 0x02: "SYSTEM_AUDIT_ACE",
    0x03: "SYSTEM_ALARM_ACE", 0x04: "ACCESS_ALLOWED_COMPOUND_ACE",
    0x05: "ACCESS_ALLOWED_OBJECT_ACE", 0x06: "ACCESS_DENIED_OBJECT_ACE",
    0x07: "SYSTEM_AUDIT_OBJECT_ACE", 0x08: "SYSTEM_ALARM_OBJECT_ACE",
    0x09: "ACCESS_ALLOWED_CALLBACK_ACE", 0x0A: "ACCESS_DENIED_CALLBACK_ACE",
    0x0B: "ACCESS_ALLOWED_CALLBACK_OBJECT_ACE", 0x0C: "ACCESS_DENIED_CALLBACK_OBJECT_ACE",
    0x0D: "SYSTEM_AUDIT_CALLBACK_ACE", 0x0E: "SYSTEM_ALARM_CALLBACK_ACE",
    0x0F: "SYSTEM_AUDIT_CALLBACK_OBJECT_ACE", 0x10: "SYSTEM_ALARM_CALLBACK_OBJECT_ACE",
    0x11: "SYSTEM_MANDATORY_LABEL_ACE", 0x12: "SYSTEM_RESOURCE_ATTRIBUTE_ACE",
    0x13: "SYSTEM_SCOPED_POLICY_ID_ACE", 0x14: "SYSTEM_PROCESS_TRUST_LABEL_ACE",
    0x15: "SYSTEM_ACCESS_FILTER_ACE",
}
_SUPPORTED = {0, 1, 2, 5, 6, 7}
_OBJECT = {5, 6, 7}
_DACL_TYPES = {0, 1, 4, 5, 6, 9, 10, 11, 12}
_SACL_TYPES = {2, 7, 13, 15, 17, 18, 19, 20, 21}


class _InvalidDescriptor(Exception):
    def __init__(self, code, path, offset, message):
        self.diagnostic = {"code": code, "path": path, "offset": offset, "message": message}
        super().__init__(message)


def _acl_result(state="unparsed"):
    return {"state": state, "revision": None, "size_bytes": None,
            "aces_declared": 0, "aces_scanned": 0, "aces_returned": 0,
            "aces_omitted": 0, "ace_limit_hit": False,
            "parse_complete": state != "unparsed", "aces": []}


def _result(encoding, input_length):
    return {
        "parse_status": "complete", "parse_complete": True, "parse_errors": [],
        "diagnostic_count": 0, "diagnostics_truncated": False,
        "encoding": encoding, "input_length": input_length, "input_sha256": None,
        "raw_length": None, "raw_sha256": None,
        "revision": None, "control": None, "control_flags": [], "rm_control": None,
        "owner": None, "group": None, "offsets": {},
        "dacl": _acl_result(), "sacl": _acl_result(),
        "aces_declared": 0, "aces_scanned": 0, "aces_returned": 0,
        "aces_omitted": 0, "ace_limit_hit": False,
    }


def _diagnostic(result, code, path, offset, message):
    result["diagnostic_count"] += 1
    if len(result["parse_errors"]) < MAX_DIAGNOSTICS:
        result["parse_errors"].append({"code": code, "path": path, "offset": offset, "message": message})
    else:
        result["diagnostics_truncated"] = True
    result["parse_complete"] = False
    if result["parse_status"] == "complete":
        result["parse_status"] = "partial"


def _need(data, offset, size, end, path, what):
    if offset < 0 or size < 0 or offset + size > end or end > len(data):
        raise _InvalidDescriptor("truncated", path, offset, f"Truncated {what}: need {size} bytes within boundary {end}")


def _sid(data, offset, end, path):
    _need(data, offset, 8, end, path, "SID header")
    revision, count = data[offset], data[offset + 1]
    if revision != 1:
        raise _InvalidDescriptor("sid_revision", path, offset, "SID revision must be 1")
    if count > 15:
        raise _InvalidDescriptor("sid_subauthority_count", path, offset + 1, "SID has more than 15 subauthorities")
    size = 8 + 4 * count
    _need(data, offset, size, end, path, "SID subauthorities")
    authority = int.from_bytes(data[offset + 2:offset + 8], "big")
    authority_text = str(authority) if authority < 2**32 else f"0x{authority:012x}"
    subauth = struct.unpack_from(f"<{count}I", data, offset + 8) if count else ()
    return "S-1-" + authority_text + "".join(f"-{part}" for part in subauth), size


def _ace(data, offset, end, index, acl_name, acl_revision, result, emit):
    path = f"{acl_name}.aces[{index}]"
    _need(data, offset, 4, end, path, "ACE header")
    kind, flags, size = struct.unpack_from("<BBH", data, offset)
    if size < 4 or size % 4:
        raise _InvalidDescriptor("ace_size", path, offset + 2, "ACE size must be at least 4 and DWORD aligned")
    _need(data, offset, size, end, path, "ACE body")
    ace_end = offset + size
    if (acl_name == "dacl" and kind in _SACL_TYPES) or (acl_name == "sacl" and kind in _DACL_TYPES):
        raise _InvalidDescriptor("ace_acl_mismatch", path, offset, "ACE type is not valid in this ACL kind")
    if kind in _OBJECT and acl_revision != 4:
        raise _InvalidDescriptor("object_ace_revision", path, offset, "Object ACE requires ACL revision 4")
    diagnostics_before = result["diagnostic_count"]
    if flags & 0x20:
        _diagnostic(result, "unsupported_ace_flags", path, offset + 1, "Reserved ACE flag 0x20 is set")
    row = {"index": index, "offset": offset, "type": kind,
           "type_name": _ACE_TYPES.get(kind, f"UNKNOWN_ACE_0x{kind:02x}"),
           "flags": flags, "flag_names": [name for bit, name in _ACE_FLAGS.items() if flags & bit],
           "size_bytes": size, "supported": kind in _SUPPORTED} if emit else None
    if kind not in _SUPPORTED:
        _diagnostic(result, "unsupported_ace_type", path, offset,
                    f"ACE type 0x{kind:02x} body is not decoded")
        if emit:
            raw = data[offset:ace_end]
            row.update(raw_hex=raw[:MAX_UNKNOWN_ACE_BYTES].hex(), raw_length=size,
                       raw_sha256=hashlib.sha256(raw).hexdigest(), raw_truncated=size > MAX_UNKNOWN_ACE_BYTES)
        return row, size, False
    _need(data, offset + 4, 4, ace_end, path, "ACE access mask")
    mask = struct.unpack_from("<I", data, offset + 4)[0]
    sid_offset = offset + 8
    if emit:
        row.update(mask=mask, mask_hex=f"0x{mask:08x}")
    if kind in _OBJECT:
        _need(data, sid_offset, 4, ace_end, path, "object ACE flags")
        object_flags = struct.unpack_from("<I", data, sid_offset)[0]
        sid_offset += 4
        if object_flags & ~3:
            _diagnostic(result, "unsupported_object_ace_flags", path, offset + 8,
                        "Unknown object ACE flags are retained; only bits 0x1/0x2 select GUID fields")
        guids = {"object_type": None, "inherited_object_type": None}
        for bit, field in ((1, "object_type"), (2, "inherited_object_type")):
            if object_flags & bit:
                _need(data, sid_offset, 16, ace_end, path + "." + field, "GUID")
                if emit:
                    guids[field] = str(UUID(bytes_le=data[sid_offset:sid_offset + 16]))
                sid_offset += 16
        if emit:
            row.update(object_flags=object_flags, **guids)
    sid, sid_size = _sid(data, sid_offset, ace_end, path + ".sid")
    if emit:
        row.update(sid=sid, padding_bytes=ace_end - sid_offset - sid_size)
    # MS-DTYP ACE_HEADER explicitly permits additional ignored bytes.
    return row, size, result["diagnostic_count"] == diagnostics_before


def _acl(data, offset, name, result, remaining):
    _need(data, offset, 8, len(data), name, "ACL header")
    revision, sbz1, size, count, sbz2 = struct.unpack_from("<BBHHH", data, offset)
    if revision not in (2, 4):
        raise _InvalidDescriptor("acl_revision", name, offset, "ACL revision must be 2 or 4")
    if sbz1 or sbz2:
        raise _InvalidDescriptor("acl_reserved", name, offset, "ACL reserved fields must be zero")
    if size < 8:
        raise _InvalidDescriptor("acl_size", name, offset + 2, "ACL size must be at least 8")
    _need(data, offset, size, len(data), name, "ACL body")
    if count > (size - 8) // 4:
        raise _InvalidDescriptor("acl_ace_count", name, offset + 4, "Declared ACE count cannot fit within ACL size")
    acl = _acl_result("empty" if count == 0 else "present")
    acl.update(revision=revision, size_bytes=size, aces_declared=count)
    position = offset + 8
    for index in range(count):
        emit = remaining[0] > 0
        row, ace_size, understood = _ace(data, position, offset + size, index, name, revision, result, emit)
        acl["aces_scanned"] += 1
        if not understood:
            acl["parse_complete"] = False
        if emit:
            acl["aces"].append(row)
            remaining[0] -= 1
        position += ace_size
    acl["aces_returned"] = len(acl["aces"])
    acl["aces_omitted"] = count - acl["aces_returned"]
    acl["ace_limit_hit"] = acl["aces_omitted"] > 0
    acl["padding_bytes"] = offset + size - position
    if acl["ace_limit_hit"]:
        acl["parse_complete"] = False
        _diagnostic(result, "ace_output_limit", name, offset,
                    f"Omitted {acl['aces_omitted']} ACE rows under max_aces; all declared ACE structures were checked")
    return acl, size


def _decode_input(value, encoding):
    if encoding not in ("hex", "base64", "binary"):
        raise ValueError("encoding must be 'hex', 'base64', or 'binary'; SDDL is unsupported")
    if encoding == "binary":
        if not isinstance(value, bytes):
            raise ValueError("binary encoding requires bytes")
        if len(value) > MAX_DESCRIPTOR_BYTES:
            raise ValueError("Security descriptor exceeds 65536 decoded bytes")
        return value, value
    if not isinstance(value, str):
        raise ValueError(f"{encoding} encoding requires a string")
    max_chars = 2 * MAX_DESCRIPTOR_BYTES + 2 if encoding == "hex" else 4 * ((MAX_DESCRIPTOR_BYTES + 2) // 3)
    if len(value) > max_chars:
        raise ValueError(f"Encoded security descriptor exceeds the {max_chars} character input limit")
    try:
        original = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("Encoded security descriptor contains invalid Unicode") from exc
    if value == SOURCE_PLACEHOLDER:
        return None, original
    try:
        if encoding == "hex":
            text = value[2:] if value.startswith(("0x", "0X")) else value
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", text):
                raise ValueError("hex requires an even number of hex digits, optionally prefixed with 0x")
            raw = bytes.fromhex(text)
        else:
            raw = base64.b64decode(value, validate=True)
            # Reject noncanonical padding/pad bits rather than accepting aliases.
            if base64.b64encode(raw).decode("ascii") != value:
                raise ValueError("base64 must use canonical standard encoding and padding")
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Invalid {encoding} security descriptor: {exc}") from exc
    if len(raw) > MAX_DESCRIPTOR_BYTES:
        raise ValueError("Security descriptor exceeds 65536 decoded bytes")
    return raw, original


def decode_security_descriptor(value: str | bytes, encoding: str = "hex", *, max_aces: int = 32) -> dict[str, Any]:
    """Decode bounded self-relative data without inferring effective permissions.

    Hex accepts an optional 0x prefix; both text encodings are strict and accept
    no whitespace. max_aces (0..256) bounds total emitted rows, DACL then SACL.
    All declared structures are checked even when output rows are omitted.
    Invalid arguments/encodings/size caps raise ValueError. Malformed binary
    structures return parse_status=invalid with decoded component claims reset.
    """
    if type(max_aces) is not int or not 0 <= max_aces <= MAX_ACES:
        raise ValueError("max_aces must be an integer between 0 and 256")
    raw, original = _decode_input(value, encoding)
    result = _result(encoding, len(value))
    result["input_sha256"] = hashlib.sha256(original).hexdigest()
    if raw is None:
        result.update(parse_status="source_placeholder", parse_complete=False, raw_value=value)
        _diagnostic(result, "source_placeholder", "value", None,
                    "The supplied source value is a literal placeholder; descriptor bytes are unavailable")
        return result
    result.update(raw_length=len(raw), raw_sha256=hashlib.sha256(raw).hexdigest())
    try:
        _need(raw, 0, 20, len(raw), "header", "security descriptor header")
        revision, sbz1, control, owner, group, sacl, dacl = struct.unpack_from("<BBHIIII", raw)
        offsets = {"owner": owner, "group": group, "sacl": sacl, "dacl": dacl}
        result.update(revision=revision, control=control, offsets=offsets,
                      control_flags=[name for bit, name in _CONTROL_FLAGS.items() if control & bit],
                      rm_control=sbz1 if control & 0x4000 else None)
        if revision != 1:
            raise _InvalidDescriptor("descriptor_revision", "header", 0, "Security descriptor revision must be 1")
        if not control & 0x8000:
            raise _InvalidDescriptor("not_self_relative", "header", 2, "SE_SELF_RELATIVE must be set; absolute descriptors are unsupported")
        for name, offset in offsets.items():
            if offset and (offset < 20 or offset % 4 or offset >= len(raw)):
                raise _InvalidDescriptor("component_offset", name, offset,
                                         "Component offset must be DWORD aligned, after the header, and inside the descriptor")
        ranges = []
        for name in ("owner", "group"):
            if offsets[name]:
                sid, length = _sid(raw, offsets[name], len(raw), name)
                result[name] = sid
                ranges.append((name, offsets[name], offsets[name] + length))
        remaining = [max_aces]
        for name, present_bit in (("dacl", 4), ("sacl", 16)):
            offset = offsets[name]
            if not control & present_bit:
                if offset:
                    raise _InvalidDescriptor("acl_presence", name, offset, "ACL offset is nonzero while its PRESENT control bit is clear")
                result[name] = _acl_result("absent")
            elif not offset:
                result[name] = _acl_result("null")
            else:
                result[name], length = _acl(raw, offset, name, result, remaining)
                ranges.append((name, offset, offset + length))
        for i, (name, start, end) in enumerate(ranges):
            for other, other_start, other_end in ranges[i + 1:]:
                if start < other_end and other_start < end:
                    # The format uses offsets. Exact sharing of owner/group SID
                    # storage is unambiguous; other overlaps warrant caution,
                    # not an invented MS-DTYP rule prohibiting all aliases.
                    if {name, other} == {"owner", "group"} and (start, end) == (other_start, other_end):
                        continue
                    _diagnostic(result, "overlapping_components", name, start,
                                f"Component storage overlaps {other}; independently decoded values require review")
        for key in ("aces_declared", "aces_scanned", "aces_returned", "aces_omitted"):
            result[key] = result["dacl"][key] + result["sacl"][key]
        result["ace_limit_hit"] = result["aces_omitted"] > 0
    except _InvalidDescriptor as exc:
        _diagnostic(result, **exc.diagnostic)
        result.update(parse_status="invalid", parse_complete=False, owner=None, group=None,
                      dacl=_acl_result(), sacl=_acl_result(), aces_declared=0,
                      aces_scanned=0, aces_returned=0, aces_omitted=0, ace_limit_hit=False)
    return result


def describe_evtx_security_descriptor(evtx_path: str | Path, event_ref: str,
                                     field: str = "EventData.AttributeValue", encoding: str = "hex",
                                     *, max_aces: int = 32) -> dict[str, Any]:
    """Describe an explicit EVTX field while retaining event/source provenance."""
    from . import evtx_parser

    if encoding not in ("hex", "base64"):
        raise ValueError("EVTX descriptor encoding must be 'hex' or 'base64'")
    if not isinstance(field, str) or len(field) > 512 or not re.fullmatch(r"(?:EventData|UserData)\.[^.]+(?:\.[^.]+)*", field):
        raise ValueError("field must be a canonical EventData.<path> or UserData.<path>")
    if type(max_aces) is not int or not 0 <= max_aces <= MAX_ACES:
        raise ValueError("max_aces must be an integer between 0 and 256")
    path = Path(evtx_path)
    fingerprint = evtx_parser._cache_key(path)
    event = evtx_parser.get_evtx_event(path, event_ref)
    value = evtx_parser._field_value(event, field)
    if value is evtx_parser._MISSING or not isinstance(value, str):
        result = _result(encoding, None)
        _diagnostic(result, "missing_source_value" if value is evtx_parser._MISSING else "source_value_type",
                    field, None, "Selected source field is absent or does not contain a string")
        result.update(parse_status="invalid", parse_complete=False)
    else:
        result = decode_security_descriptor(value, encoding, max_aces=max_aces)
    if evtx_parser._cache_key(path) != fingerprint:
        raise ValueError("EVTX source changed during descriptor lookup; retry the query")
    result.update(source={"path": fingerprint[0], "size_bytes": fingerprint[1], "mtime_ns": fingerprint[2],
                          "source_ref": evtx_parser._digest(fingerprint)},
                  event_ref=event_ref, field=field,
                  event={key: event.get(key) for key in ("EventRecordID", "EventID", "TimeCreated", "Computer")},
                  raw_value_length=result["input_length"], raw_value_sha256=result["input_sha256"])
    return result
