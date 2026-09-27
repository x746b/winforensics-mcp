"""Whole-record EVTX response budgeting, measured at the MCP result boundary."""
from __future__ import annotations

import json
from typing import Any

from mcp.types import CallToolResult, TextContent

from .config import MAX_RESPONSE_CHARS

COMPACT_RESPONSE_CHARS = 12000
MIN_RESPONSE_CHARS = 1024

EVTX_PAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "events", "returned", "offset", "next_offset", "next_cursor",
        "scan_complete", "total_matched_exact", "result_set_complete",
        "payload_clipped", "serialized_chars", "returned_chars",
    ],
    "properties": {
        "events": {"type": "array", "items": {"type": "object"}},
        "returned": {"type": "integer", "minimum": 0},
        "offset": {"type": "integer", "minimum": 0},
        "next_offset": {"type": ["integer", "null"], "minimum": 0},
        "next_cursor": {"type": ["string", "null"]},
        "scan_complete": {"type": "boolean"},
        "time_filter_errors": {"type": "integer", "minimum": 0},
        "total_matched_exact": {"type": "boolean"},
        "result_set_complete": {"type": "boolean"},
        "payload_clipped": {"type": "boolean"},
        "serialized_chars": {"type": "integer", "minimum": 0},
        "returned_chars": {"type": "integer", "minimum": 0},
    },
}

EVTX_DETAIL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["event", "payload_clipped", "serialized_chars", "returned_chars"],
    "properties": {
        "event": {"type": "object"},
        "payload_clipped": {"const": False},
        "serialized_chars": {"type": "integer", "minimum": 0},
        "returned_chars": {"type": "integer", "minimum": 0},
    },
}

EVTX_EXPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "path", "sha256", "exported_rows", "exported_bytes", "export_complete",
        "scan_complete", "export_limit_hit", "preview", "preview_returned",
        "preview_clipped", "payload_clipped", "serialized_chars", "returned_chars",
    ],
    "properties": {
        "path": {"type": "string"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "exported_rows": {"type": "integer", "minimum": 0},
        "exported_bytes": {"type": "integer", "minimum": 0},
        "export_complete": {"type": "boolean"},
        "scan_complete": {"type": "boolean"},
        "time_filter_errors": {"type": "integer", "minimum": 0},
        "export_limit_hit": {"type": "boolean"},
        "preview": {"type": "array", "items": {"type": "object"}},
        "preview_returned": {"type": "integer", "minimum": 0},
        "preview_clipped": {"type": "boolean"},
        "payload_clipped": {"type": "boolean"},
        "serialized_chars": {"type": "integer", "minimum": 0},
        "returned_chars": {"type": "integer", "minimum": 0},
    },
}

SECURITY_DESCRIPTOR_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["parse_status", "parse_complete", "parse_errors", "payload_clipped",
                 "serialized_chars", "returned_chars"],
    "properties": {
        "parse_status": {"type": "string", "enum": ["complete", "partial", "invalid", "source_placeholder"]},
        "parse_complete": {"type": "boolean"},
        "parse_errors": {"type": "array", "items": {"type": "object"}},
        "owner": {"type": ["string", "null"]},
        "group": {"type": ["string", "null"]},
        "dacl": {"type": ["object", "null"]},
        "sacl": {"type": ["object", "null"]},
        "payload_clipped": {"const": False},
        "serialized_chars": {"type": "integer", "minimum": 0},
        "returned_chars": {"type": "integer", "minimum": 0},
    },
}


def validate_budget(max_chars: int) -> None:
    if type(max_chars) is not int or not MIN_RESPONSE_CHARS <= max_chars <= MAX_RESPONSE_CHARS:
        raise ValueError(
            f"max_chars must be an integer between {MIN_RESPONSE_CHARS} and "
            f"{MAX_RESPONSE_CHARS}"
        )


def evtx_error_response(message: str) -> CallToolResult:
    """Keep server-side errors within even the smallest supported budget."""
    preview = message[:800]
    while True:
        result = CallToolResult(content=[TextContent(type="text", text=preview)], isError=True)
        if len(result.model_dump_json(by_alias=True, exclude_none=True)) <= MIN_RESPONSE_CHARS:
            return result
        preview = preview[:len(preview) // 2] + "…"


def _result(data: dict[str, Any], structured: bool) -> CallToolResult:
    if structured:
        if "events" in data:
            kind = data.get("result_kind")
            if kind == "ntlm_summary":
                label = "NTLM groups" if data.get("aggregate") else "NTLM events"
            else:
                label = "logon-ID matches" if kind == "logon_correlation" else "EVTX events"
            summary = f"Returned {data['returned']} {label}."
            if data["payload_clipped"]:
                summary += " Response budget reached; follow next_cursor."
            elif data.get("next_cursor"):
                summary += " Follow next_cursor for more events."
            if not data.get("total_matched_exact", True):
                if kind == "ntlm_summary":
                    # A prefix singleton can cease to be rare after more records
                    # are scanned, so unusual_only totals are not lower bounds.
                    summary += " Match count is inexact; inspect scan diagnostics."
                else:
                    summary += " Match count is a lower bound; inspect scan diagnostics."
        elif "exported_rows" in data:
            summary = f"Exported {data['exported_rows']} rows to JSONL; preview contains {data['preview_returned']} rows."
            if not data["export_complete"]:
                summary += " Export is incomplete; inspect scan and row-limit diagnostics."
            if data["preview_clipped"]:
                summary += " Response budget shortened only the preview."
        elif "parse_status" in data:
            summary = {
                "complete": "Decoded security descriptor.",
                "partial": "Partial security-descriptor description; inspect ACE limits and diagnostics.",
                "invalid": "Invalid security descriptor; inspect parse_errors.",
                "source_placeholder": "Source value contains a placeholder rather than descriptor bytes.",
            }[data["parse_status"]]
        else:
            summary = "Full normalized EVTX event."
        return CallToolResult(
            content=[TextContent(type="text", text=summary)],
            structuredContent=data,
            isError=False,
        )
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(data, ensure_ascii=False, separators=(",", ":")))],
        isError=False,
    )


def _measure(data: dict[str, Any], structured: bool, *, original: bool = False) -> CallToolResult:
    """Reach a fixed point including the character-count fields themselves.

    Count Unicode characters in MCP's compact JSON encoding of CallToolResult,
    including content and metadata, excluding the outer JSON-RPC id/envelope.
    This is neither a UTF-8 byte nor a token count.
    """
    for _ in range(16):
        result = _result(data, structured)
        size = len(result.model_dump_json(by_alias=True, exclude_none=True))
        if data["returned_chars"] == size and (not original or data["serialized_chars"] == size):
            return result
        data["returned_chars"] = size
        if original:
            data["serialized_chars"] = size
    raise RuntimeError("EVTX response size did not converge")


def evtx_query_response(
    data: dict[str, Any], *, max_chars: int = MAX_RESPONSE_CHARS, structured: bool = False,
) -> CallToolResult:
    """Fit a contiguous prefix of complete rows without invalidating pagination."""
    from .parsers.evtx_parser import make_evtx_cursor

    validate_budget(max_chars)
    page = {**data, "events": list(data["events"]), "payload_clipped": False,
            "serialized_chars": 0, "returned_chars": 0}
    original = _measure(page, structured, original=True)
    if page["returned_chars"] <= max_chars:
        return original
    rows = page["events"]
    original_chars = page["serialized_chars"]

    def candidate(count: int) -> tuple[dict[str, Any], CallToolResult]:
        fitted = {**page, "events": rows[:count], "returned": count,
                  "payload_clipped": True, "truncated": True,
                  "next_offset": page["offset"] + count,
                  "next_cursor": make_evtx_cursor(page["query_ref"], page["offset"] + count),
                  "serialized_chars": original_chars, "returned_chars": 0}
        return fitted, _measure(fitted, structured)

    # Never skip an individually oversized row or return a non-advancing cursor.
    if not rows:
        raise ValueError("EVTX response metadata exceeds max_chars; increase max_chars")
    smallest, result = candidate(1)
    if smallest["returned_chars"] > max_chars:
        raise ValueError(
            "The first EVTX record plus metadata exceeds max_chars; use compact=true, "
            "project fewer fields, or increase max_chars. No records were skipped."
        )
    # The final row needs its own continuation metadata, so test candidates with
    # identical clipping semantics. Binary search bounds serialization work.
    low, high = 1, len(rows) - 1
    best = result
    while low <= high:
        middle = (low + high) // 2
        fitted, result = candidate(middle)
        if fitted["returned_chars"] <= max_chars:
            best = result
            low = middle + 1
        else:
            high = middle - 1
    return best


def evtx_detail_response(event: dict[str, Any], *, max_chars: int = MAX_RESPONSE_CHARS) -> CallToolResult:
    validate_budget(max_chars)
    data = {"event": event, "payload_clipped": False, "serialized_chars": 0, "returned_chars": 0}
    result = _measure(data, True, original=True)
    if data["returned_chars"] > max_chars:
        raise ValueError(
            "Full EVTX event exceeds max_chars; increase max_chars or use a projected "
            "evtx_search. The event was not shortened."
        )
    return result


def evtx_export_response(data: dict[str, Any], *, max_chars: int = COMPACT_RESPONSE_CHARS) -> CallToolResult:
    """Budget only a preview; validate before the exporter publishes its file."""
    validate_budget(max_chars)
    result_data = {
        **data, "preview": list(data["preview"]),
        "preview_available": len(data["preview"]), "preview_returned": len(data["preview"]),
        "preview_clipped": False, "payload_clipped": False,
        "serialized_chars": 0, "returned_chars": 0,
    }
    result = _measure(result_data, True, original=True)
    if result_data["returned_chars"] <= max_chars:
        return result
    original_chars = result_data["serialized_chars"]
    while result_data["preview"]:
        result_data["preview"].pop()
        result_data["preview_returned"] = len(result_data["preview"])
        result_data["preview_clipped"] = result_data["payload_clipped"] = True
        result_data["serialized_chars"] = original_chars
        result = _measure(result_data, True)
        if result_data["returned_chars"] <= max_chars:
            return result
    raise ValueError(
        "Export metadata exceeds max_chars; increase max_chars or shorten query/path metadata. "
        "No export file was published."
    )


def security_descriptor_response(data: dict[str, Any], *, max_chars: int = COMPACT_RESPONSE_CHARS) -> CallToolResult:
    """Do not silently change a decoder's ACE projection or parse diagnostics."""
    validate_budget(max_chars)
    result_data = {**data, "payload_clipped": False, "serialized_chars": 0, "returned_chars": 0}
    result = _measure(result_data, True, original=True)
    if result_data["returned_chars"] > max_chars:
        raise ValueError(
            "Security-descriptor description exceeds max_chars; reduce max_aces or increase "
            "max_chars. No decoded fields were silently shortened."
        )
    return result
