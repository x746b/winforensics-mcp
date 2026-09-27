from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator, Optional, Sequence
from xml.etree import ElementTree as ET

# Rust-backed EVTX parser (preferred — 200x faster)
try:
    import evtx as _evtx_rust
    EVTX_RUST_AVAILABLE = True
except ImportError:
    EVTX_RUST_AVAILABLE = False

# Pure-Python fallback
try:
    from Evtx.Evtx import Evtx
    EVTX_PYTHON_AVAILABLE = True
except ImportError:
    EVTX_PYTHON_AVAILABLE = False

EVTX_AVAILABLE = EVTX_RUST_AVAILABLE or EVTX_PYTHON_AVAILABLE

from ..config import (
    MAX_EVTX_RESULTS,
    MAX_SCAN_EVENTS,
    IMPORTANT_EVENT_IDS,
)


# ---------------------------------------------------------------------------
# In-memory EVTX cache
# ---------------------------------------------------------------------------
# A cache entry is one exact scan scope; a shorter prefix is never reused as
# an exhaustive scan. Source identity uses nanosecond timestamps.
MAX_CACHE_FILES = 10


class _EvtxCacheEntry:
    def __init__(self, events, raw_strings, ordinals, scanned_records,
                 parse_errors, scan_complete):
        self.events = events
        self.raw_strings = raw_strings
        self.ordinals = ordinals
        self.scanned_records = scanned_records
        self.parse_errors = parse_errors
        self.scan_complete = scan_complete
        self.total_events = len(events)


from collections import OrderedDict
_evtx_cache: OrderedDict[tuple, _EvtxCacheEntry] = OrderedDict()


def _cache_key(evtx_path: Path) -> tuple:
    stat = evtx_path.stat()
    return (str(evtx_path.resolve()), stat.st_size, stat.st_mtime_ns,
            stat.st_dev, stat.st_ino, stat.st_ctime_ns)


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode()).hexdigest()


def _encode_token(value: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


def _decode_token(token: str, label: str) -> dict:
    if not isinstance(token, str) or not token or len(token) > 2048:
        raise ValueError(f"Invalid {label}")
    try:
        if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
            raise ValueError
        value = json.loads(base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True))
        if not isinstance(value, dict) or type(value.get("v")) is not int or value["v"] != 1:
            raise ValueError
        return value
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error) as exc:
        raise ValueError(f"Invalid {label}") from exc


def make_evtx_cursor(query_ref: str, offset: int) -> str:
    """Encode a versioned query-bound continuation (not an authorization token)."""
    if not isinstance(query_ref, str) or not re.fullmatch(r"[0-9a-f]{64}", query_ref):
        raise ValueError("Invalid query_ref")
    _validate_integer(offset, "offset", 0)
    return _encode_token({"v": 1, "q": query_ref, "o": offset})


def _event_ref(source: tuple, ordinal: int) -> str:
    return _encode_token({"v": 1, "s": _digest(source), "r": ordinal})


def evtx_clear_cache() -> int:
    count = len(_evtx_cache)
    _evtx_cache.clear()
    return count


def _raw_records(evtx_path: Path):
    """Yield raw record slots, including exceptions, from either backend."""
    if EVTX_RUST_AVAILABLE:
        parser = _evtx_rust.PyEvtxParser(str(evtx_path))
        yield from parser.records_json()
    else:
        with Evtx(str(evtx_path)) as evtx:
            for record in evtx.records():
                try:
                    yield {"data": record.xml()}
                except Exception as exc:
                    yield exc


def _populate_cache(evtx_path: Path, max_scan: int) -> _EvtxCacheEntry:
    events, raw_strings, ordinals = [], [], []
    scanned = errors = 0
    complete = False
    records = iter(_raw_records(evtx_path))
    try:
        while scanned < max_scan:
            try:
                record = next(records)
            except StopIteration:
                complete = True
                break
            except Exception:
                # An iterator failure cannot establish EOF or allow safe resume.
                errors += 1
                break
            scanned += 1
            try:
                if isinstance(record, Exception):
                    raise record
                raw = record["data"]
                if EVTX_RUST_AVAILABLE:
                    event = extract_event_data_json(json.loads(raw))
                else:
                    event = extract_event_data(xml_to_dict(ET.fromstring(raw)))
                events.append(event)
                raw_strings.append(raw)
                ordinals.append(scanned)
            except Exception:
                errors += 1
        if scanned == max_scan:
            # Lookahead establishes whether an exact-boundary scan reached EOF.
            # This slot is not parsed, counted, or added to the cached prefix.
            try:
                next(records)
            except StopIteration:
                complete = True
            except Exception:
                errors += 1
    finally:
        close = getattr(records, "close", None)
        if close:
            close()
    return _EvtxCacheEntry(events, raw_strings, ordinals, scanned, errors, complete)


def _get_cached(evtx_path: Path, max_scan: int = MAX_SCAN_EVENTS) -> _EvtxCacheEntry:
    source = _cache_key(evtx_path)
    key = source + (max_scan, EVTX_RUST_AVAILABLE)
    if key not in _evtx_cache:
        entry = _populate_cache(evtx_path, max_scan)
        if _cache_key(evtx_path) != source:
            raise ValueError("EVTX source changed during scan; retry the query")
        _evtx_cache[key] = entry
    _evtx_cache.move_to_end(key)
    while len(_evtx_cache) > MAX_CACHE_FILES:
        _evtx_cache.popitem(last=False)
    return _evtx_cache[key]


def _validate_integer(value: int, name: str, minimum: int) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")


def check_evtx_available() -> None:
    """Raise error if evtx library not available"""
    if not EVTX_AVAILABLE:
        raise ImportError(
            "python-evtx library not installed. Install with: pip install evtx"
        )


def parse_evtx_timestamp(timestamp_str: str) -> Optional[datetime]:
    """Parse Windows Event Log timestamp to datetime"""
    if not isinstance(timestamp_str, str) or not timestamp_str:
        return None

    # Handle various timestamp formats
    formats = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
    ]

    # Clean up the timestamp
    timestamp_str = timestamp_str.strip()
    # Rust evtx record-level timestamps have " UTC" suffix
    if timestamp_str.endswith(" UTC"):
        timestamp_str = timestamp_str[:-4]
    # Python %f only handles 6 digits — truncate excess (e.g., 7-digit .2523953Z)
    m = re.search(r"(\.\d{7,})", timestamp_str)
    if m:
        timestamp_str = timestamp_str[:m.start()] + m.group()[:7] + timestamp_str[m.end():]
    
    try:
        parsed = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in formats:
        try:
            dt = datetime.strptime(timestamp_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    
    return None


def xml_to_dict(element: ET.Element, strip_ns: bool = True) -> dict[str, Any]:
    """Convert XML element to dictionary"""
    result: dict[str, Any] = {}

    # Handle tag name (strip namespace if requested)
    tag = element.tag
    if strip_ns and "}" in tag:
        tag = tag.split("}", 1)[1]

    # Handle attributes
    if element.attrib:
        result["@attributes"] = dict(element.attrib)

    # Handle text content
    if element.text and element.text.strip():
        text_content = element.text.strip()
        if len(element) == 0:  # No children
            # If no attributes, return just the text
            # If has attributes, return dict with both
            if not element.attrib:
                return text_content
            else:
                result["#text"] = text_content
                return result
        result["#text"] = text_content

    # Handle children
    for child in element:
        child_tag = child.tag
        if strip_ns and "}" in child_tag:
            child_tag = child_tag.split("}", 1)[1]

        child_data = xml_to_dict(child, strip_ns)

        if child_tag in result:
            # Convert to list if multiple children with same tag
            if not isinstance(result[child_tag], list):
                result[child_tag] = [result[child_tag]]
            result[child_tag].append(child_data)
        else:
            result[child_tag] = child_data

    return result


def extract_event_data(event_dict: dict) -> dict[str, Any]:
    """Extract and flatten event data for easier querying"""
    result = {
        "EventRecordID": None,
        "EventID": None,
        "TimeCreated": None,
        "Computer": None,
        "Channel": None,
        "Provider": None,
        "EventData": {},
        "UserData": {},
    }

    # Navigate the event structure
    event = event_dict.get("Event", event_dict)
    system = event.get("System", {})

    # Extract system fields
    event_id = system.get("EventID", {})
    if isinstance(event_id, dict):
        result["EventID"] = event_id.get("#text") or event_id.get("@attributes", {}).get("Qualifiers")
    else:
        result["EventID"] = event_id

    # Try to convert EventID to int
    if result["EventID"]:
        try:
            result["EventID"] = int(result["EventID"])
        except (ValueError, TypeError):
            pass

    # TimeCreated
    time_created = system.get("TimeCreated", {})
    if isinstance(time_created, dict):
        result["TimeCreated"] = time_created.get("@attributes", {}).get("SystemTime")
    else:
        result["TimeCreated"] = time_created

    # Preserve record IDs without numeric coercion.
    record_id = system.get("EventRecordID")
    result["EventRecordID"] = record_id.get("#text") if isinstance(record_id, dict) else record_id

    # Other system fields
    result["Computer"] = system.get("Computer")
    result["Channel"] = system.get("Channel")

    provider = system.get("Provider", {})
    if isinstance(provider, dict):
        result["Provider"] = provider.get("@attributes", {}).get("Name")
    else:
        result["Provider"] = provider

    # Extract EventData - handles named Data elements like <Data Name="TargetUserName">value</Data>
    event_data = event.get("EventData", {})
    if isinstance(event_data, dict):
        data_items = event_data.get("Data", [])
        if not isinstance(data_items, list):
            data_items = [data_items]

        unnamed_index = 0
        for item in data_items:
            if isinstance(item, dict):
                # Named data element: <Data Name="foo">bar</Data>
                name = item.get("@attributes", {}).get("Name", "")
                value = item.get("#text", "")
                if name:
                    result["EventData"][name] = value
                elif value:
                    # Unnamed data element with value
                    result["EventData"][f"Data_{unnamed_index}"] = value
                    unnamed_index += 1
            elif isinstance(item, str):
                # Plain text data element: <Data>value</Data>
                if item.strip():
                    result["EventData"][f"Data_{unnamed_index}"] = item
                    unnamed_index += 1

    # Extract UserData (if present) - flatten nested structure
    user_data = event.get("UserData", {})
    if isinstance(user_data, dict):
        # Flatten UserData for easier access
        flattened = {}
        _flatten_dict(user_data, flattened, "")
        result["UserData"] = flattened if flattened else user_data

    return result


def _flatten_dict(d: dict, result: dict, prefix: str) -> None:
    """Flatten nested dictionary for easier querying"""
    for key, value in d.items():
        if key.startswith("@") or key.startswith("#"):  # Skip attributes marker
            continue
        new_key = f"{prefix}{key}" if prefix else key
        if isinstance(value, dict):
            # Check if it's a simple value dict with just #text
            if "#text" in value and len([k for k in value.keys() if not k.startswith("@") and not k.startswith("#")]) == 0:
                result[new_key] = value["#text"]
            else:
                _flatten_dict(value, result, f"{new_key}.")
        elif isinstance(value, list):
            for i, item in enumerate(value):
                if isinstance(item, dict):
                    _flatten_dict(item, result, f"{new_key}[{i}].")
                else:
                    result[f"{new_key}[{i}]"] = item
        else:
            result[new_key] = value


def extract_event_data_json(event_dict: dict) -> dict[str, Any]:
    """Extract and flatten event data from Rust evtx JSON output.

    The Rust parser produces JSON with ``#attributes`` keys and flat
    EventData (no nested ``<Data Name="...">`` elements), so this is
    simpler and faster than the XML-based ``extract_event_data()``.
    """
    result: dict[str, Any] = {
        "EventRecordID": None,
        "EventID": None,
        "TimeCreated": None,
        "Computer": None,
        "Channel": None,
        "Provider": None,
        "EventData": {},
        "UserData": {},
    }

    event = event_dict.get("Event", event_dict)
    system = event.get("System", {})

    # EventID — Rust parser gives int directly
    event_id = system.get("EventID")
    if isinstance(event_id, dict):
        event_id = event_id.get("#text")
    if event_id is not None:
        try:
            result["EventID"] = int(event_id)
        except (ValueError, TypeError):
            result["EventID"] = event_id
    else:
        result["EventID"] = event_id

    # TimeCreated
    time_created = system.get("TimeCreated", {})
    if isinstance(time_created, dict):
        result["TimeCreated"] = (
            time_created.get("#attributes", {}).get("SystemTime")
            or time_created.get("@attributes", {}).get("SystemTime")
        )
    else:
        result["TimeCreated"] = time_created

    # Preserve record IDs without numeric coercion.
    record_id = system.get("EventRecordID")
    result["EventRecordID"] = record_id.get("#text") if isinstance(record_id, dict) else record_id

    # Other system fields
    result["Computer"] = system.get("Computer")
    result["Channel"] = system.get("Channel")

    provider = system.get("Provider", {})
    if isinstance(provider, dict):
        result["Provider"] = (
            provider.get("#attributes", {}).get("Name")
            or provider.get("@attributes", {}).get("Name")
        )
    else:
        result["Provider"] = provider

    # EventData — Rust JSON already has flat key-value pairs
    event_data = event.get("EventData", {})
    if isinstance(event_data, dict):
        for k, v in event_data.items():
            if k.startswith("#") or k.startswith("@"):
                continue
            # Retain explicit JSON null so predicates distinguish it from empty
            # strings and absent attributes. Other scalar normalization is legacy.
            result["EventData"][k] = str(v) if v is not None and not isinstance(v, str) else v

    # UserData
    user_data = event.get("UserData", {})
    if isinstance(user_data, dict):
        flattened: dict[str, Any] = {}
        _flatten_dict(user_data, flattened, "")
        result["UserData"] = flattened if flattened else user_data

    return result


def _filtered_indices(cached, start_time, end_time, event_ids, contains, not_contains, provider,
                      diagnostics=None, computer=None):
    ids = set(event_ids) if event_ids else None
    positive = [re.compile(re.escape(t), re.IGNORECASE) for t in contains or []]
    negative = [re.compile(re.escape(t), re.IGNORECASE) for t in not_contains or []]
    for i, event in enumerate(cached.events):
        if ids and event["EventID"] not in ids:
            continue
        if provider and event["Provider"] != provider:
            continue
        if computer is not None and (not isinstance(event.get("Computer"), str) or
                                     event["Computer"].casefold() != computer.casefold()):
            continue
        raw = cached.raw_strings[i]
        if any(not p.search(raw) for p in positive) or any(p.search(raw) for p in negative):
            continue
        if start_time or end_time:
            when = parse_evtx_timestamp(event.get("TimeCreated"))
            if when is None:
                if diagnostics is not None:
                    diagnostics["time_filter_errors"] = diagnostics.get("time_filter_errors", 0) + 1
                continue
            if (start_time and when < start_time) or (end_time and when > end_time):
                continue
        yield i


def iter_evtx_events(
    evtx_path: str | Path,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_ids: Optional[Sequence[int]] = None,
    contains: Optional[Sequence[str]] = None,
    not_contains: Optional[Sequence[str]] = None,
    provider: Optional[str] = None,
    max_scan: int = MAX_SCAN_EVENTS,
) -> Generator[dict[str, Any], None, None]:
    """Iterate normalized copies in physical file-record order."""
    check_evtx_available()
    _validate_integer(max_scan, "max_scan", 1)
    start_time, end_time = _validate_times(start_time, end_time)
    path = Path(evtx_path)
    source = _cache_key(path)
    cached = _get_cached(path, max_scan)
    if _cache_key(path) != source:
        raise ValueError("EVTX source changed during scan; retry the query")
    for i in _filtered_indices(cached, start_time, end_time, event_ids, contains, not_contains, provider):
        result = copy.deepcopy(cached.events[i])
        result["_raw_xml"] = cached.raw_strings[i]
        result["event_ref"] = _event_ref(source, cached.ordinals[i])
        yield result


_SYSTEM_FIELDS = ("EventRecordID", "EventID", "TimeCreated", "Computer", "Channel", "Provider")
_COMPACT_DATA_FIELDS = {
    "ProcessName", "ProcessId", "ProcessID", "ClientProcessName", "ClientProcessId",
    "NewProcessName", "ParentProcessName", "CommandLine", "UserName", "Username",
    "DomainName", "UserDomain", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
    "TargetUserName", "TargetDomainName", "TargetLogonId", "TargetUserSid", "SubjectUserSid",
    "LogonType", "IpAddress", "IpPort", "ClientIP", "ClientIPAddress", "ClientAddress",
    "WorkstationName", "TargetName", "TargetServerName", "ServerName", "Status", "SubStatus",
    "ObjectName", "ObjectDN", "AttributeLDAPDisplayName", "AttributeValue", "ServiceName",
    "TaskName", "AuthenticationPackageName", "LogonProcessName", "NtlmVersion", "NtlmUsageReason",
}
_MISSING = object()


def _paths(value: dict, prefix: str = ""):
    for key, item in value.items():
        path = f"{prefix}.{key}" if prefix else key
        yield path
        if isinstance(item, dict):
            yield from _paths(item, path)


def _field_value(event: dict, path: str):
    # UserData is flattened, so consume literal dotted keys before traversing.
    if path in event:
        return event[path]
    head, separator, tail = path.partition(".")
    child = event.get(head, _MISSING)
    if separator and isinstance(child, dict):
        return _field_value(child, tail)
    return _MISSING


def _resolve_fields(fields, cached, compact):
    known = set(_SYSTEM_FIELDS) | {"EventData", "UserData", "_raw_xml", "event_ref", "timestamp_second"}
    for event in cached.events:
        known.update(_paths(event))
    if fields is None:
        if not compact:
            return None
        default_fields = list(_SYSTEM_FIELDS[:4]) + sorted(
            path for path in known if path.startswith(("EventData.", "UserData."))
            and path.rsplit(".", 1)[-1] in _COMPACT_DATA_FIELDS)
        return [(field, field) for field in default_fields]
    if isinstance(fields, (str, bytes)) or not isinstance(fields, Sequence) or not fields:
        raise ValueError("fields must be a nonempty list of field names")
    resolved = []
    for field in fields:
        if not isinstance(field, str) or not field or len(field) > 512:
            raise ValueError("fields must contain nonempty field names")
        if field.startswith("System.") and field[7:] in _SYSTEM_FIELDS:
            canonical = field[7:]
        elif "." in field:
            # Explicit data paths are valid even when absent from this scan.
            if field not in known and not field.startswith(("EventData.", "UserData.")):
                raise ValueError(f"Unknown field: {field}")
            canonical = field
        else:
            candidates = {path for path in known if path == field or
                          (path.startswith(("EventData.", "UserData.")) and path.rsplit(".", 1)[-1] == field)}
            if len(candidates) > 1:
                raise ValueError(f"Ambiguous field alias: {field}; use a canonical dotted path")
            if not candidates and field in _COMPACT_DATA_FIELDS:
                candidates = {f"EventData.{field}"}
            if not candidates:
                raise ValueError(f"Unknown field alias: {field}; use EventData.{field} or UserData.<path>")
            canonical = next(iter(candidates))
        resolved.append((field, canonical))
    return resolved


def _validate_times(start_time, end_time):
    normalized = []
    for name, value in (("start_time", start_time), ("end_time", end_time)):
        if value is not None:
            if not isinstance(value, datetime):
                raise ValueError(f"{name} must be a datetime")
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{name} must include a timezone")
            value = value.astimezone(timezone.utc)
        normalized.append(value)
    if all(value is not None for value in normalized) and normalized[0] > normalized[1]:
        raise ValueError("start_time must not be after end_time")
    return normalized


class _PreparedEvtxQuery:
    """A scanned, filtered scope whose rows are projected only when consumed."""

    def __init__(self, path, source, cached, matched, projection, precision, metadata):
        self.path, self.source, self.cached = path, source, cached
        self.matched, self.projection, self.precision = matched, projection, precision
        self.metadata = metadata

    def rows(self, offset=0, limit=None):
        end = None if limit is None else offset + limit
        if _cache_key(self.path) != self.source:
            raise ValueError("EVTX source changed before query consumption; retry the query")
        for i in self.matched[offset:end]:
            event = copy.deepcopy(self.cached.events[i])
            event["event_ref"] = _event_ref(self.source, self.cached.ordinals[i])
            if self.precision == "both":
                when = parse_evtx_timestamp(event.get("TimeCreated"))
                event["timestamp_second"] = when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if when else None
            if self.projection is not None:
                event["_raw_xml"] = self.cached.raw_strings[i]
                projected = {}
                for field, canonical in self.projection:
                    value = _field_value(event, canonical)
                    if value is not _MISSING:
                        projected[field] = value
                projected["event_ref"] = event["event_ref"]
                if self.precision == "both":
                    projected["timestamp_second"] = event["timestamp_second"]
                event = projected
            yield event
        if _cache_key(self.path) != self.source:
            raise ValueError("EVTX source changed during query; retry the query")


def _prepare_evtx_query(
    evtx_path: str | Path,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_ids: Optional[Sequence[int]] = None,
    contains: Optional[Sequence[str]] = None,
    not_contains: Optional[Sequence[str]] = None,
    provider: Optional[str] = None,
    fields: Optional[Sequence[str]] = None,
    compact: bool = False,
    timestamp_precision: str = "full",
    max_scan: int = MAX_SCAN_EVENTS,
    where: Optional[dict[str, dict[str, Any]]] = None,
    where_case_sensitive: bool = True,
):
    from .evtx_predicates import compile_where, validate_where

    validate_where(where, where_case_sensitive)
    check_evtx_available()
    _validate_integer(max_scan, "max_scan", 1)
    if type(compact) is not bool:
        raise ValueError("compact must be a boolean")
    if timestamp_precision not in ("full", "both"):
        raise ValueError("timestamp_precision must be 'full' or 'both'")
    start_time, end_time = _validate_times(start_time, end_time)
    path = Path(evtx_path)
    source = _cache_key(path)
    query_ref = _digest({"source": source, "start": start_time.isoformat() if start_time else None,
                         "end": end_time.isoformat() if end_time else None,
                         "ids": sorted(set(event_ids)) if event_ids else None,
                         "contains": sorted(set(contains)) if contains else None,
                         "not_contains": sorted(set(not_contains)) if not_contains else None,
                         "provider": provider, "fields": fields, "compact": compact,
                         "precision": timestamp_precision, "order": "file-record-v1", "max_scan": max_scan,
                         "where": where or {}, "where_case_sensitive": where_case_sensitive})
    cached = _get_cached(path, max_scan)
    if _cache_key(path) != source:
        raise ValueError("EVTX source changed during scan; retry the query")
    projection = _resolve_fields(fields, cached, compact)
    predicate = compile_where(where, where_case_sensitive, cached)
    diagnostics = {"time_filter_errors": 0}
    matched = [i for i in _filtered_indices(cached, start_time, end_time, event_ids, contains, not_contains, provider, diagnostics)
               if predicate(cached.events[i])]
    metadata = {
        "total_matched": len(matched), "query_ref": query_ref,
        "source": {"path": source[0], "size_bytes": source[1], "mtime_ns": source[2]},
        "scan_complete": cached.scan_complete,
        "scan_limit_hit": not cached.scan_complete and cached.scanned_records == max_scan,
        "scanned_records": cached.scanned_records, "parse_errors": cached.parse_errors,
        "time_filter_errors": diagnostics["time_filter_errors"],
        "total_matched_exact": cached.scan_complete and cached.parse_errors == 0 and diagnostics["time_filter_errors"] == 0,
        "result_set_complete": cached.scan_complete and cached.parse_errors == 0 and diagnostics["time_filter_errors"] == 0,
    }
    if _cache_key(path) != source:
        raise ValueError("EVTX source changed during query; retry the query")
    return _PreparedEvtxQuery(path, source, cached, matched, projection, timestamp_precision, metadata)


def prepare_evtx_query(
    evtx_path: str | Path,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_ids: Optional[Sequence[int]] = None,
    contains: Optional[Sequence[str]] = None,
    not_contains: Optional[Sequence[str]] = None,
    provider: Optional[str] = None,
    fields: Optional[Sequence[str]] = None,
    compact: bool = False,
    timestamp_precision: str = "full",
    max_scan: int = MAX_SCAN_EVENTS,
    where: Optional[dict[str, dict[str, Any]]] = None,
    where_case_sensitive: bool = True,
):
    """Return scope metadata and a lazy projected iterator after one filter pass.

    result_set_complete describes the prepared scope, not whether a caller has
    consumed every row. Callers must track their own output/export caps.
    """
    prepared = _prepare_evtx_query(
        evtx_path, start_time, end_time, event_ids, contains, not_contains, provider,
        fields, compact, timestamp_precision, max_scan, where, where_case_sensitive,
    )
    return dict(prepared.metadata), prepared.rows()


def get_evtx_events(
    evtx_path: str | Path,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    event_ids: Optional[Sequence[int]] = None,
    contains: Optional[Sequence[str]] = None,
    not_contains: Optional[Sequence[str]] = None,
    provider: Optional[str] = None,
    limit: int = MAX_EVTX_RESULTS,
    offset: int = 0,
    fields: Optional[Sequence[str]] = None,
    compact: bool = False,
    timestamp_precision: str = "full",
    cursor: Optional[str] = None,
    max_scan: int = MAX_SCAN_EVENTS,
    where: Optional[dict[str, dict[str, Any]]] = None,
    where_case_sensitive: bool = True,
) -> dict[str, Any]:
    """Query a bounded scan in file-record order, preserving original timestamps.

    timestamp_precision="both" adds timestamp_second as YYYY-MM-DD HH:MM:SS
    in UTC. Datetime bounds must include a timezone.

    Explicit dotted data fields may be absent in heterogeneous records. Bare
    aliases must resolve uniquely across the scanned source. Counts are exact
    only after EOF with no parser errors. A scan cap requires a new query with
    a larger max_scan; page continuations traverse only the current scan scope.
    """
    _validate_integer(limit, "limit", 1)
    _validate_integer(offset, "offset", 0)
    prepared = _prepare_evtx_query(
        evtx_path, start_time, end_time, event_ids, contains, not_contains, provider,
        fields, compact, timestamp_precision, max_scan, where, where_case_sensitive,
    )
    query_ref = prepared.metadata["query_ref"]
    offset = _cursor_offset(cursor, query_ref, offset)
    results = list(prepared.rows(offset, limit))
    return _page_metadata(prepared.metadata, results, offset, limit)


def _cursor_offset(cursor, query_ref, offset):
    if cursor is None:
        return offset
    decoded = _decode_token(cursor, "cursor")
    if set(decoded) != {"v", "q", "o"} or decoded["q"] != query_ref:
        raise ValueError("Cursor source or query changed; restart without a cursor")
    _validate_integer(decoded["o"], "cursor offset", 0)
    if offset not in (0, decoded["o"]):
        raise ValueError("offset conflicts with cursor")
    return decoded["o"]


def _page_metadata(metadata, results, offset, limit):
    more = offset + len(results) < metadata["total_matched"]
    next_offset = offset + len(results) if more else None
    return {
        **metadata, "events": results, "returned": len(results),
        "offset": offset, "limit": limit,
        "truncated": more or not metadata["scan_complete"],
        "next_offset": next_offset,
        "next_cursor": make_evtx_cursor(metadata["query_ref"], next_offset) if next_offset is not None else None,
        "result_set_complete": metadata["total_matched_exact"] and not more,
    }


def get_evtx_event(evtx_path: str | Path, event_ref: str, include_raw: bool = False) -> dict[str, Any]:
    """Return a normalized event within the first 1,000,000 physical records.

    Backend raw text is included only when include_raw is explicitly true.
    """
    check_evtx_available()
    if type(include_raw) is not bool:
        raise ValueError("include_raw must be a boolean")
    path = Path(evtx_path)
    source = _cache_key(path)
    decoded = _decode_token(event_ref, "event_ref")
    if set(decoded) != {"v", "s", "r"} or decoded["s"] != _digest(source):
        raise ValueError("event_ref belongs to a different or changed source")
    _validate_integer(decoded["r"], "event_ref record", 1)
    ordinal = decoded["r"]
    if ordinal > 1_000_000:
        raise ValueError("event_ref record exceeds the detail lookup limit of 1000000")
    # Prefer an existing scan; on a cache miss, stop at the referenced record.
    cached = next((entry for key, entry in reversed(_evtx_cache.items())
                   if key[:-2] == source and key[-1] == EVTX_RUST_AVAILABLE
                   and ordinal in entry.ordinals), None)
    if cached is None:
        cached = _get_cached(path, ordinal)
    try:
        index = cached.ordinals.index(ordinal)
    except ValueError as exc:
        raise ValueError("event_ref does not identify a readable record") from exc
    if _cache_key(path) != source:
        raise ValueError("EVTX source changed during lookup; retry the query")
    event = copy.deepcopy(cached.events[index])
    event["event_ref"] = event_ref
    if include_raw:
        event["_raw_xml"] = cached.raw_strings[index]
    return event


def list_evtx_files(
    directory: str | Path,
    recursive: bool = True,
) -> list[dict[str, Any]]:
    """
    List all EVTX files in a directory.
    
    Args:
        directory: Directory to search
        recursive: Search subdirectories
        
    Returns:
        List of file info dictionaries
    """
    directory = Path(directory)
    if not directory.exists():
        raise FileNotFoundError(f"Directory not found: {directory}")
    
    pattern = "**/*.evtx" if recursive else "*.evtx"
    files = []
    
    for evtx_path in directory.glob(pattern):
        try:
            stat = evtx_path.stat()
            files.append({
                "path": str(evtx_path),
                "name": evtx_path.name,
                "size_bytes": stat.st_size,
                "size_human": _human_readable_size(stat.st_size),
                "modified": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            })
        except OSError:
            continue
    
    return sorted(files, key=lambda x: x["name"])


def get_evtx_stats(evtx_path: str | Path) -> dict[str, Any]:
    """
    Get statistics about an EVTX file.
    
    Args:
        evtx_path: Path to the .evtx file
        
    Returns:
        Statistics dictionary
    """
    check_evtx_available()
    
    evtx_path = Path(evtx_path)
    if not evtx_path.exists():
        raise FileNotFoundError(f"EVTX file not found: {evtx_path}")
    
    stats = {
        "path": str(evtx_path),
        "name": evtx_path.name,
        "size_bytes": evtx_path.stat().st_size,
        "total_events": 0,
        "event_id_counts": {},
        "time_range": {"earliest": None, "latest": None},
        "providers": set(),
    }
    
    earliest = None
    latest = None
    
    for event in iter_evtx_events(evtx_path, max_scan=MAX_SCAN_EVENTS):
        stats["total_events"] += 1
        
        # Count event IDs
        event_id = event.get("EventID")
        if event_id:
            stats["event_id_counts"][event_id] = stats["event_id_counts"].get(event_id, 0) + 1
        
        # Track providers
        provider = event.get("Provider")
        if provider:
            stats["providers"].add(provider)
        
        # Track time range
        time_created = parse_evtx_timestamp(event.get("TimeCreated", ""))
        if time_created:
            if earliest is None or time_created < earliest:
                earliest = time_created
            if latest is None or time_created > latest:
                latest = time_created
    
    # Convert sets to lists for JSON serialization
    stats["providers"] = sorted(stats["providers"])
    
    # Sort event ID counts by count descending
    stats["event_id_counts"] = dict(
        sorted(stats["event_id_counts"].items(), key=lambda x: x[1], reverse=True)
    )
    
    if earliest:
        stats["time_range"]["earliest"] = earliest.isoformat()
    if latest:
        stats["time_range"]["latest"] = latest.isoformat()
    
    return stats


def search_security_events(
    evtx_path: str | Path,
    event_type: str,
    limit: int = MAX_EVTX_RESULTS,
    offset: int = 0,
    *,
    fields: Optional[Sequence[str]] = None,
    compact: bool = False,
    timestamp_precision: str = "full",
    cursor: Optional[str] = None,
    max_scan: int = MAX_SCAN_EVENTS,
    where: Optional[dict[str, dict[str, Any]]] = None,
    where_case_sensitive: bool = True,
) -> dict[str, Any]:
    """
    Search for specific security event types.

    Args:
        evtx_path: Path to Security.evtx file
        event_type: Type of events to search for:
            - "logon": Successful logons (4624)
            - "failed_logon": Failed logons (4625)
            - "logoff": Logoffs (4634)
            - "process_creation": Process creation (4688)
            - "service_installed": Service installations (4697, 7045)
            - "account_created": Account creation (4720)
            - "account_modified": Account modifications (4738)
            - "privilege_use": Special privilege use (4672)
            - "log_cleared": Audit log cleared (1102, 104)
            - "scheduled_task": Scheduled task events (4698-4702)
            - "kerberos": Kerberos events (4768-4771)
        limit: Maximum results
        offset: Number of matching events to skip (for pagination)

    Returns:
        Dict with events list and metadata (total_matched, returned, truncated)
    """
    event_type_map = {
        "logon": [4624],
        "failed_logon": [4625],
        "logoff": [4634],
        "process_creation": [4688],
        "service_installed": [4697, 7045],
        "account_created": [4720],
        "account_modified": [4738],
        "privilege_use": [4672],
        "log_cleared": [1102, 104],
        "scheduled_task": [4698, 4699, 4700, 4701, 4702],
        "kerberos": [4768, 4769, 4770, 4771],
        "lateral_movement": [4624, 4648, 4778, 4779],
        "credential_access": [4768, 4769, 4771, 4776],
    }

    event_ids = event_type_map.get(event_type.lower())
    if not event_ids:
        available = ", ".join(event_type_map.keys())
        raise ValueError(f"Unknown event type: {event_type}. Available: {available}")

    return get_evtx_events(
        evtx_path, event_ids=event_ids, limit=limit, offset=offset, fields=fields,
        compact=compact, timestamp_precision=timestamp_precision, cursor=cursor, max_scan=max_scan,
        where=where, where_case_sensitive=where_case_sensitive,
    )


def evtx_attack_summary(
    evtx_path: str | Path,
    event_type: str = "process_creation",
    contains: Optional[Sequence[str]] = None,
    not_contains: Optional[Sequence[str]] = None,
    limit: int = 500,
) -> dict[str, Any]:
    """
    Return a compact, TSV-formatted summary of security events.

    Unlike evtx_security_search which returns full JSON per event, this returns
    one tab-separated line per event with only the attack-relevant columns.
    Designed for rapid triage — fits an entire attack chain in a single call.

    Supported event_type values and their columns:
        process_creation: Timestamp | User | ParentProcess | CommandLine
        logon:            Timestamp | User | SourceIP | LogonType
        account_created:  Timestamp | NewUser | CreatedBy
        scheduled_task:   Timestamp | TaskName | Action | EventID
        service_installed: Timestamp | ServiceName | ImagePath | ServiceType
    """
    # Map event types to Event IDs and field extractors
    type_config: dict[str, dict[str, Any]] = {
        "process_creation": {
            "event_ids": [4688],
            "header": "Timestamp\tUser\tParentProcess\tCommandLine",
            "fields": lambda ed: (
                ed.get("TargetUserName") or ed.get("SubjectUserName", "?"),
                _basename(ed.get("ParentProcessName", "?")),
                ed.get("CommandLine", "?"),
            ),
        },
        "logon": {
            "event_ids": [4624],
            "header": "Timestamp\tUser\tSourceIP\tLogonType",
            "fields": lambda ed: (
                ed.get("TargetUserName", "?"),
                ed.get("IpAddress", "?"),
                ed.get("LogonType", "?"),
            ),
        },
        "account_created": {
            "event_ids": [4720],
            "header": "Timestamp\tNewUser\tCreatedBy",
            "fields": lambda ed: (
                ed.get("TargetUserName", "?"),
                ed.get("SubjectUserName", "?"),
            ),
        },
        "scheduled_task": {
            "event_ids": [4698, 4699, 4700, 4701, 4702],
            "header": "Timestamp\tTaskName\tAction\tEventID",
            "fields": lambda ed: (
                ed.get("TaskName", "?"),
                (ed.get("TaskContent") or ed.get("Data_0") or "")[:120],
            ),
            "include_event_id": True,
        },
        "service_installed": {
            "event_ids": [4697, 7045],
            "header": "Timestamp\tServiceName\tImagePath\tServiceType",
            "fields": lambda ed: (
                ed.get("ServiceName", "?"),
                ed.get("ImagePath", ed.get("ServiceFileName", "?")),
                ed.get("ServiceType", "?"),
            ),
        },
    }

    config = type_config.get(event_type.lower())
    if not config:
        available = ", ".join(type_config.keys())
        raise ValueError(f"Unknown event type: {event_type}. Available: {available}")

    lines = [config["header"]]
    total = 0

    for event in iter_evtx_events(
        evtx_path,
        event_ids=config["event_ids"],
        contains=contains,
        not_contains=not_contains,
    ):
        total += 1
        if total > limit:
            break

        ts = event.get("TimeCreated", "?")
        ed = event.get("EventData", {})
        cols = config["fields"](ed)

        if config.get("include_event_id"):
            cols = (*cols, str(event.get("EventID", "?")))

        lines.append(f"{ts}\t" + "\t".join(str(c) for c in cols))

    return {
        "format": "tsv",
        "event_type": event_type,
        "total_events": min(total, limit),
        "truncated": total > limit,
        "data": "\n".join(lines),
    }


def _basename(path: str) -> str:
    """Extract filename from a Windows path."""
    if not path or path == "?":
        return path
    return path.rsplit("\\", 1)[-1]


def get_event_id_description(event_id: int, channel: str = "Security") -> str:
    """Get human-readable description for an Event ID"""
    channel_events = IMPORTANT_EVENT_IDS.get(channel, {})
    return channel_events.get(event_id, f"Event ID {event_id}")


def _human_readable_size(size_bytes: int) -> str:
    """Convert bytes to human readable string"""
    for unit in ["B", "KB", "MB", "GB"]:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
