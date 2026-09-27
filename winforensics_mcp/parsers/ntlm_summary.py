"""Bounded NTLM Operational summaries with explicit, source-scoped rarity."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any, Sequence

from . import evtx_parser as parser


PROVIDER = "Microsoft-Windows-NTLM"
CHANNEL = "Microsoft-Windows-NTLM/Operational"
EVENT_IDS = (4021, 4022, 4023)
_GROUP_FIELDS = (
    "EventID", "Computer", "domain", "process", "user", "client_ip", "target_service",
    "status", "ntlm_version", "reason", "client_ip_source", "target_service_source",
)
_PAIR_FIELDS = ("Computer", "domain", "process", "user")
_MIN_TIME = (datetime.min.replace(tzinfo=timezone.utc), "")
_TIMESTAMP_TEXT = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:[.,](?P<fraction>[0-9]+))?(?:Z|[+-]\d{2}:\d{2}(?::\d{2})?)?$",
    re.ASCII,
)


def _integer(value, name, minimum, maximum=None):
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        upper = f" and at most {maximum}" if maximum is not None else ""
        raise ValueError(f"{name} must be an integer of at least {minimum}{upper}")


def _status_outcome(raw):
    """Interpret only verified values; other NTSTATUS/HRESULT values stay unknown.

    MS-ERREF lists 0 as STATUS_SUCCESS and 0xc000006d as STATUS_LOGON_FAILURE:
    https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55
    """
    if type(raw) is int:
        number = raw
    elif isinstance(raw, str):
        value = raw.strip()
        if re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", value):
            number = int(value, 16)
        elif re.fullmatch(r"[0-9]{1,10}", value, flags=re.ASCII):
            number = int(value, 10)
        else:
            return "unknown"
    else:
        return "unknown"
    return {0: "success", 0xC000006D: "failure"}.get(number, "unknown")


def _normalize(event):
    data = event.get("EventData", {})
    target_field = "TargetService" if "TargetService" in data else "ServiceBinding" if "ServiceBinding" in data else None
    row = {key: event.get(key) for key in ("EventID", "EventRecordID", "TimeCreated", "Computer", "event_ref")}
    row.update({
        "process": data.get("ProcessName"), "user": data.get("Username"),
        "domain": data.get("DomainName"), "client_ip": data.get("ClientIP"),
        "target_service": data.get(target_field) if target_field else None,
        "ntlm_version": data.get("NtlmVersion"), "reason": data.get("NtlmUsageReason"),
        "status": data.get("Status"), "status_outcome": _status_outcome(data.get("Status")),
        "client_ip_source": "EventData.ClientIP" if "ClientIP" in data else None,
        "target_service_source": f"EventData.{target_field}" if target_field else None,
    })
    # Keep recorded placeholders, including "Null" and "Not Found", verbatim.
    # TargetIP is the remote target, not evidence of a client address.
    return row


def _time(value):
    """Compare exact recorded fractions, including Windows' seventh digit.

    Datetime supplies calendar validation and UTC offset conversion at whole
    second precision; a decimal digit string retains every fractional digit.
    Trailing zero removal makes numerically identical fractions compare equal.
    Unsupported forms (e.g. fractional timezone offsets) have unknown bounds.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(" UTC"):
        text = text[:-4]
    match = _TIMESTAMP_TEXT.fullmatch(text)
    if match is None:
        return None
    try:
        when = parser.parse_evtx_timestamp(text)
    except (ValueError, OverflowError):
        return None
    if when is None:
        return None
    return when.replace(microsecond=0), (match.group("fraction") or "").rstrip("0")


def _bounds(entries, scope_complete=True):
    valid = [(when, index, row["TimeCreated"]) for index, row, when in entries if when is not None]
    invalid = len(entries) - len(valid)
    return {
        "first_timestamp": min(valid)[2] if valid else None,
        "last_timestamp": max(valid)[2] if valid else None,
        "timestamp_errors": invalid,
        "time_bounds_complete": bool(scope_complete and not invalid),
    }


def _overview(entries, pair_counts, limit, threshold, scope_complete):
    process_fields = ("Computer", "domain", "process")
    user_fields = ("Computer", "domain", "user")

    def top(fields):
        counts = Counter(tuple(row[field] for field in fields) for _, row, _ in entries)
        # Counter preserves first physical occurrence for equal frequencies.
        return [{**dict(zip(fields, key)), "count": count} for key, count in counts.most_common(limit)]

    representatives = {}
    for index, row, when in entries:
        pair = tuple(row[field] for field in _PAIR_FIELDS)
        if pair not in representatives:
            representatives[pair] = (index, row, when)
    rare_pairs = sorted(
        representatives.items(),
        key=lambda item: (pair_counts[item[0]], item[1][2] is None, item[1][2] or _MIN_TIME, item[1][0]),
    )
    examples = [
        {**dict(zip(_PAIR_FIELDS, pair)), "count": pair_counts[pair],
         "unusual": pair_counts[pair] <= threshold,
         "TimeCreated": entry[1]["TimeCreated"], "event_ref": entry[1]["event_ref"]}
        for pair, entry in rare_pairs[:limit]
    ]
    return {
        "scope": "filtered_events_before_rarity_filter",
        "event_id_counts": dict(Counter(str(row["EventID"]) for _, row, _ in entries)),
        "top_processes": top(process_fields), "top_users": top(user_fields),
        "rare_process_user_examples": examples,
        **_bounds(entries, scope_complete),
    }


def summarize_ntlm_operational(
    evtx_path: str | Path,
    *,
    process: str | None = None,
    username: str | None = None,
    domain: str | None = None,
    client_ip: str | None = None,
    event_ids: Sequence[int] | None = None,
    status: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    aggregate: bool = True,
    order: str = "rare_first",
    unusual_only: bool = False,
    rarity_threshold: int = 1,
    limit: int = 40,
    offset: int = 0,
    cursor: str | None = None,
    max_scan: int = 100000,
    overview_limit: int = 5,
) -> dict[str, Any]:
    """Summarize only provider/channel NTLM Operational IDs 4021, 4022, 4023.

    Identity filters are exact and case-insensitive; client_ip is exact. Group
    keys and rarity keys preserve raw spelling and domain/computer boundaries.
    Rarity is the frequency of the exact (Computer, domain, process, user) tuple
    after explicit filters, before unusual_only. It is a triage signal, never an
    attack verdict. Capped/error scans make frequencies lower bounds, while
    rarity-filtered totals are provisional and may increase or decrease as
    additional records change which pairs satisfy the rarity threshold.
    Bounds preserve original timestamp text; invalid times are counted and make
    time_bounds_complete false without discarding otherwise matching events.
    """
    _integer(limit, "limit", 1, 1000)
    _integer(offset, "offset", 0)
    _integer(max_scan, "max_scan", 1, 1_000_000)
    _integer(overview_limit, "overview_limit", 1, 10)
    _integer(rarity_threshold, "rarity_threshold", 1, 1_000_000)
    for name, value in (("aggregate", aggregate), ("unusual_only", unusual_only)):
        if type(value) is not bool:
            raise ValueError(f"{name} must be a boolean")
    if order not in ("rare_first", "chronological"):
        raise ValueError("order must be 'rare_first' or 'chronological'")
    if status is not None and status not in ("success", "failure", "unknown"):
        raise ValueError("status must be 'success', 'failure', or 'unknown'")
    for name, value in (("process", process), ("username", username), ("domain", domain), ("client_ip", client_ip)):
        if value is not None and (not isinstance(value, str) or len(value) > 4096):
            raise ValueError(f"{name} must be a string of at most 4096 characters")
    if event_ids is not None and (not isinstance(event_ids, (list, tuple)) or not event_ids
                                  or any(type(item) is not int or item not in EVENT_IDS for item in event_ids)):
        raise ValueError("event_ids must be a nonempty subset of 4021, 4022, and 4023")
    chosen_ids = sorted(set(event_ids if event_ids is not None else EVENT_IDS))
    start_time, end_time = parser._validate_times(start_time, end_time)
    path = Path(evtx_path)
    source = parser._cache_key(path)
    metadata, events = parser.prepare_evtx_query(
        path, provider=PROVIDER, event_ids=chosen_ids,
        where={"Channel": {"eq": CHANNEL}}, start_time=start_time, end_time=end_time,
        max_scan=max_scan,
    )
    query_ref = parser._digest({
        "kind": "ntlm-operational-summary-v2", "source": source,
        "prepared_query": metadata["query_ref"],
        "process": process.casefold() if process is not None else None,
        "username": username.casefold() if username is not None else None,
        "domain": domain.casefold() if domain is not None else None,
        "client_ip": client_ip, "status": status,
        "aggregate": aggregate, "order": order, "unusual_only": unusual_only,
        "rarity_threshold": rarity_threshold, "overview_limit": overview_limit,
    })
    offset = parser._cursor_offset(cursor, query_ref, offset)
    entries = []
    filters = {"process": process, "user": username, "domain": domain}
    for index, event in enumerate(events):
        row = _normalize(event)
        if any(value is not None and (not isinstance(row[field], str) or row[field].casefold() != value.casefold())
               for field, value in filters.items()):
            continue
        if client_ip is not None and row["client_ip"] != client_ip:
            continue
        if status is not None and row["status_outcome"] != status:
            continue
        entries.append((index, row, _time(row["TimeCreated"])))
    if parser._cache_key(path) != source:
        raise ValueError("EVTX source changed during NTLM summary; retry the query")
    scope_complete = metadata["total_matched_exact"]
    pairs = Counter(tuple(row[field] for field in _PAIR_FIELDS) for _, row, _ in entries)
    overview = _overview(entries, pairs, overview_limit, rarity_threshold, scope_complete)
    selected = []
    for entry in entries:
        row = entry[1]
        frequency = pairs[tuple(row[field] for field in _PAIR_FIELDS)]
        row["pair_frequency"] = frequency
        if not unusual_only or frequency <= rarity_threshold:
            selected.append(entry)
    if aggregate:
        groups = {}
        for index, row, when in selected:
            key = tuple(row[field] for field in _GROUP_FIELDS)
            groups.setdefault(key, []).append((index, row, when))
        summarized = []
        for group in groups.values():
            representative = group[0][1]
            bounds = _bounds(group, scope_complete)
            row = {field: representative[field] for field in _GROUP_FIELDS}
            row.update({"status_outcome": representative["status_outcome"], "count": len(group),
                        "event_ref": representative["event_ref"],
                        "pair_frequency": representative["pair_frequency"], **bounds})
            first_valid = min((entry[2] for entry in group if entry[2] is not None), default=None)
            summarized.append((group[0][0], row, first_valid))
    else:
        summarized = selected
    summarized.sort(key=lambda entry: (
        *((entry[1]["pair_frequency"],) if order == "rare_first" else ()),
        entry[2] is None, entry[2] or _MIN_TIME, entry[0],
    ))
    summary_metadata = {
        **metadata, "query_ref": query_ref, "total_matched": len(summarized),
        "matched_events": len(entries), "aggregate": aggregate, "order": order,
        "unusual_only": unusual_only, "rarity_threshold": rarity_threshold,
        "rarity_exact": scope_complete,
        "rarity_basis": "exact (Computer, domain, process, user) frequency over filtered events before unusual_only",
        "rarity_note": "Rarity is a triage signal, not an attack verdict.",
        "timestamp_errors": overview["timestamp_errors"], "overview": overview,
    }
    if parser._cache_key(path) != source:
        raise ValueError("EVTX source changed during NTLM summary; retry the query")
    return parser._page_metadata(summary_metadata, [entry[1] for entry in summarized[offset:offset + limit]], offset, limit)
