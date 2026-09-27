"""Bounded, role-aware correlation of Windows logon IDs in offline EVTX."""
from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Optional, Sequence

from ..config import MAX_SCAN_EVENTS
from . import evtx_parser as parser


def normalize_logon_id(value: Any) -> str:
    """Normalize an integer, decimal string or 0x-prefixed uint64 LUID."""
    if type(value) is int:
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", text):
            number = int(text[2:], 16)
        elif re.fullmatch(r"[0-9]{1,20}", text, flags=re.ASCII):
            number = int(text, 10)
        else:
            raise ValueError("logon_id must be a uint64 integer, decimal string, or 0x-prefixed hex string")
    else:
        raise ValueError("logon_id must be a uint64 integer, decimal string, or 0x-prefixed hex string")
    if not 0 <= number <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("logon_id must be in the uint64 range")
    return hex(number)


def _data_value(event: dict, *names: str):
    """Use Security EventData first, then a unique UserData leaf of that name."""
    for name in names:
        value = parser._field_value(event, f"EventData.{name}")
        if value is not parser._MISSING:
            return value
        candidates = [path for path in parser._paths(event.get("UserData", {}))
                      if path.rsplit(".", 1)[-1] == name]
        if len(candidates) == 1:
            return parser._field_value(event["UserData"], candidates[0])
    return None


def correlate_evtx_logon_id(
    evtx_path: str | Path,
    logon_id: int | str,
    start_time: datetime,
    end_time: datetime,
    event_ids: Optional[Sequence[int]] = None,
    computer: Optional[str] = None,
    limit: int = 40,
    offset: int = 0,
    cursor: Optional[str] = None,
    max_scan: int = MAX_SCAN_EVENTS,
) -> dict[str, Any]:
    """Find subject and target roles in an inclusive window of at most 7 days.

    LUID equality alone does not establish identity across computers or reboots.
    Rows retain Computer and original logon_id. Each role is independently
    paginated in file-record order, subject before target within one event.
    """
    normalized = normalize_logon_id(logon_id)
    if start_time is None or end_time is None:
        raise ValueError("start_time and end_time are required")
    start_time, end_time = parser._validate_times(start_time, end_time)
    if end_time - start_time > timedelta(days=7):
        raise ValueError("Logon correlation time window must not exceed 7 days")
    parser._validate_integer(limit, "limit", 1)
    parser._validate_integer(offset, "offset", 0)
    parser._validate_integer(max_scan, "max_scan", 1)
    if max_scan > 1_000_000:
        raise ValueError("max_scan must not exceed 1000000")
    if event_ids is not None and (not isinstance(event_ids, (list, tuple)) or
                                  any(type(item) is not int or item < 0 for item in event_ids)):
        raise ValueError("event_ids must be a list of nonnegative integers")
    if computer is not None and (not isinstance(computer, str) or not computer.strip()):
        raise ValueError("computer must be a nonempty string")
    parser.check_evtx_available()
    path = Path(evtx_path)
    source = parser._cache_key(path)
    query_ref = parser._digest({
        "source": source, "kind": "logon-correlation-v1", "logon_id": normalized,
        "start": start_time.isoformat(), "end": end_time.isoformat(),
        "event_ids": sorted(set(event_ids)) if event_ids else None,
        "computer": computer.casefold() if computer is not None else None,
        "max_scan": max_scan, "order": "file-record-subject-target-v1",
    })
    offset = parser._cursor_offset(cursor, query_ref, offset)
    cached = parser._get_cached(path, max_scan)
    if parser._cache_key(path) != source:
        raise ValueError("EVTX source changed during correlation; retry the query")
    matches = []
    diagnostics = {"time_filter_errors": 0}
    for i in parser._filtered_indices(cached, start_time, end_time, event_ids, None, None, None, diagnostics, computer):
        event = cached.events[i]
        for role in ("subject", "target"):
            original = _data_value(event, f"{role.title()}LogonId")
            try:
                if normalize_logon_id(original) == normalized:
                    matches.append((i, role, original))
            except ValueError:
                # Missing IDs and non-ID placeholders (e.g. '-') cannot match.
                continue
    rows = []
    for i, role, original in matches[offset:offset + limit]:
        event = cached.events[i]
        row = {key: event.get(key) for key in ("EventRecordID", "EventID", "TimeCreated", "Computer")}
        row.update({
            "event_ref": parser._event_ref(source, cached.ordinals[i]),
            "role": role, "logon_id": original, "normalized_logon_id": normalized,
            "user": _data_value(event, f"{role.title()}UserName"),
            "domain": _data_value(event, f"{role.title()}DomainName"),
            "logon_type": _data_value(event, "LogonType"),
            "process": _data_value(event, "ProcessName", "NewProcessName", "ClientProcessName"),
            "ip": _data_value(event, "IpAddress", "ClientIP", "ClientIPAddress", "ClientAddress"),
            "object": _data_value(event, "ObjectDN", "ObjectName"),
            "attribute": _data_value(event, "AttributeLDAPDisplayName"),
        })
        rows.append(copy.deepcopy(row))
    if parser._cache_key(path) != source:
        raise ValueError("EVTX source changed during correlation; retry the query")
    metadata = {
        "total_matched": len(matches), "query_ref": query_ref,
        "source": {"path": source[0], "size_bytes": source[1], "mtime_ns": source[2]},
        "scan_complete": cached.scan_complete,
        "scan_limit_hit": not cached.scan_complete and cached.scanned_records == max_scan,
        "scanned_records": cached.scanned_records, "parse_errors": cached.parse_errors,
        "time_filter_errors": diagnostics["time_filter_errors"],
        "total_matched_exact": cached.scan_complete and cached.parse_errors == 0 and diagnostics["time_filter_errors"] == 0,
    }
    return parser._page_metadata(metadata, rows, offset, limit)
