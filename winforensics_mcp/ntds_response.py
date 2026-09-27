"""Native, bounded responses for allowlisted offline directory metadata."""
from __future__ import annotations

from typing import Any

from mcp.types import CallToolResult, TextContent

from .evtx_response import COMPACT_RESPONSE_CHARS, validate_budget


_COMMON_PROPERTIES = {
    "results_complete": {"type": "boolean"},
    "scan_complete": {"type": "boolean"},
    "schema_complete": {"type": "boolean"},
    "database_clean": {"type": "boolean"},
    "payload_clipped": {"type": "boolean"},
    "serialized_chars": {"type": "integer", "minimum": 0},
    "returned_chars": {"type": "integer", "minimum": 0},
}
_COMMON_REQUIRED = ["results_complete", "payload_clipped", "serialized_chars", "returned_chars"]

NTDS_OBJECT_SCHEMA = {
    "type": "object", "required": [*_COMMON_REQUIRED, "status", "objects", "matched_count", "returned"],
    "properties": {
        **_COMMON_PROPERTIES,
        "status": {"type": "string", "enum": ["found", "not_found", "ambiguous", "incomplete"]},
        "objects": {"type": "array", "items": {"type": "object"}},
        "matched_count": {"type": "integer", "minimum": 0},
        "returned": {"type": "integer", "minimum": 0},
        "match_count_exact": {"type": "boolean"},
    },
}
NTDS_DOMAIN_SCHEMA = {
    "type": "object", "required": [*_COMMON_REQUIRED, "domains", "forest_root"],
    "properties": {
        **_COMMON_PROPERTIES,
        "domains": {"type": "array", "items": {"type": "object"}},
        "forest_root": {"type": "object"},
        "local_domain": {"type": "object"},
    },
}
NTDS_TRUST_SCHEMA = {
    "type": "object", "required": [*_COMMON_REQUIRED, "trusts", "returned", "next_offset", "next_cursor"],
    "properties": {
        **_COMMON_PROPERTIES,
        "trusts": {"type": "array", "items": {"type": "object"}},
        "returned": {"type": "integer", "minimum": 0},
        "next_offset": {"type": ["integer", "null"], "minimum": 0},
        "next_cursor": {"type": ["string", "null"]},
        "total_matched_exact": {"type": "boolean"},
    },
}


def _result(data: dict[str, Any]) -> CallToolResult:
    if "objects" in data:
        summary = f"NTDS account query: {data['status']}; returned {data['returned']} candidate objects."
    elif "trusts" in data:
        summary = f"Returned {data['returned']} NTDS trust records."
        if data.get("next_cursor"):
            summary += " Follow next_cursor for more records."
    else:
        summary = f"Returned {len(data['domains'])} NTDS domain records."
    exact = data.get("total_matched_exact", data.get("match_count_exact", data["results_complete"]))
    if not exact:
        summary += " Source/query is incomplete; inspect diagnostics."
    return CallToolResult(content=[TextContent(type="text", text=summary)],
                          structuredContent=data, isError=False)


def _measure(data: dict[str, Any], *, original: bool = False) -> CallToolResult:
    # Same envelope convention as EVTX: compact CallToolResult JSON characters,
    # with metadata and summary, without the surrounding JSON-RPC id/envelope.
    for _ in range(16):
        result = _result(data)
        size = len(result.model_dump_json(by_alias=True, exclude_none=True))
        if data["returned_chars"] == size and (not original or data["serialized_chars"] == size):
            return result
        data["returned_chars"] = size
        if original:
            data["serialized_chars"] = size
    raise RuntimeError("NTDS response size did not converge")


def ntds_response(data: dict[str, Any], *, max_chars: int = COMPACT_RESPONSE_CHARS) -> CallToolResult:
    """Fit complete trust rows; never silently trim object/domain evidence."""
    validate_budget(max_chars)
    page = {**data, "payload_clipped": False, "serialized_chars": 0, "returned_chars": 0}
    result = _measure(page, original=True)
    if page["returned_chars"] <= max_chars:
        return result
    if "trusts" not in page:
        raise ValueError(
            "NTDS metadata exceeds max_chars; increase max_chars, narrow domain_dn, "
            "or select fewer account fields. No metadata was silently shortened."
        )
    from .parsers.ntds_parser import make_ntds_cursor

    rows = page["trusts"]
    original_chars = page["serialized_chars"]
    if not rows:
        raise ValueError("NTDS response metadata exceeds max_chars; increase max_chars or lower diagnostic_limit")
    if len(rows) == 1:
        raise ValueError("First NTDS trust record plus metadata exceeds max_chars; increase max_chars. No records were skipped.")

    def candidate(count):
        fitted = {**page, "trusts": rows[:count], "returned": count,
                  "next_offset": page["offset"] + count,
                  "next_cursor": make_ntds_cursor(page["query_ref"], page["offset"] + count),
                  "truncated": True, "payload_clipped": True, "results_complete": False,
                  "serialized_chars": original_chars, "returned_chars": 0}
        return fitted, _measure(fitted)

    first, result = candidate(1)
    if first["returned_chars"] > max_chars:
        raise ValueError("First NTDS trust record plus metadata exceeds max_chars; increase max_chars. No records were skipped.")
    best = result
    low, high = 1, len(rows) - 1
    while low <= high:
        middle = (low + high) // 2
        fitted, result = candidate(middle)
        if fitted["returned_chars"] <= max_chars:
            best, low = result, middle + 1
        else:
            high = middle - 1
    return best
