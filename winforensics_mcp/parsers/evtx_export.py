"""Persist complete EVTX query rows independently of an MCP preview budget."""
from __future__ import annotations

from contextlib import suppress
import copy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Callable, Sequence
import uuid

from . import evtx_parser


def _integer(value: int, name: str, minimum: int, maximum: int) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer between {minimum} and {maximum}")


def _source_identity(path: Path) -> tuple:
    stat = path.stat()
    if not path.is_file():
        raise ValueError("evtx_path must be a regular file")
    # Device/inode and ctime also detect replacement even if size and mtime were
    # deliberately preserved. Public source metadata uses portable fields.
    return (str(path.resolve()), stat.st_size, stat.st_mtime_ns,
            stat.st_dev, stat.st_ino, stat.st_ctime_ns)


def _assert_unchanged(path: Path, identity: tuple) -> None:
    if _source_identity(path) != identity:
        raise ValueError("EVTX source changed during export; no export was published")


def _remove_owned_file(path: Path, identity: tuple[int, int] | None) -> None:
    if identity is None:
        return
    with suppress(OSError):
        candidate = path.stat(follow_symlinks=False)
        if (candidate.st_dev, candidate.st_ino) == identity:
            path.unlink()


def _publish_without_overwrite(
    temporary: Path, directory: Path, result: dict[str, Any],
    validate_result: Callable[[dict[str, Any]], None] | None,
    publication_candidates: list[Path],
) -> Path:
    # link() is atomic and fails if the target exists, including a symlink.
    # Both paths are in the same directory/filesystem. Do not use replace().
    for _ in range(10):
        destination = directory / f"evtx-export-{uuid.uuid4().hex}.jsonl"
        # The caller retains ownership information even if interruption occurs
        # between this helper returning and its result being assigned.
        publication_candidates.append(destination)
        result["path"] = str(destination)
        if validate_result is not None:
            validate_result(copy.deepcopy(result))
        try:
            os.link(temporary, destination)
            return destination
        except FileExistsError:
            continue
        except BaseException:
            # link() may have completed before an interruption is delivered,
            # including before this helper can return the path to its caller.
            # Remove only a hardlink to our own temporary inode; a collision or
            # unrelated file must never be unlinked by error cleanup.
            with suppress(OSError):
                owned = temporary.stat()
                _remove_owned_file(destination, (owned.st_dev, owned.st_ino))
            raise
    raise FileExistsError("Could not allocate a unique EVTX export filename")


def export_evtx_events(
    evtx_path: str | Path,
    output_dir: str | Path,
    *,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    event_ids: Sequence[int] | None = None,
    contains: Sequence[str] | None = None,
    not_contains: Sequence[str] | None = None,
    provider: str | None = None,
    where: dict[str, dict[str, Any]] | None = None,
    where_case_sensitive: bool = True,
    fields: Sequence[str] | None = None,
    compact: bool = False,
    timestamp_precision: str = "full",
    max_scan: int = 100000,
    max_rows: int | None = None,
    preview_rows: int = 10,
    validate_result: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Write JSONL from the selected scan, with an independent bounded preview.

    A successful return means the named file was atomically published. Inspect
    export_complete: parse/time-filter errors, a scan cap, or an export row cap prevent an
    exhaustive-evidence claim. max_rows=None exports all matches in max_scan.
    The parser retains its scan cache and matched indexes; this writer keeps
    one projected record and at most preview_rows additional records in memory.
    """
    _integer(max_scan, "max_scan", 1, 1_000_000)
    _integer(preview_rows, "preview_rows", 0, 100)
    if max_rows is not None:
        _integer(max_rows, "max_rows", 1, 1_000_000)
    source_path = Path(evtx_path).absolute()
    identity = _source_identity(source_path)
    options = {
        "start_time": start_time, "end_time": end_time,
        "event_ids": event_ids, "contains": contains, "not_contains": not_contains,
        "provider": provider, "where": where, "where_case_sensitive": where_case_sensitive,
        "fields": fields, "compact": compact, "timestamp_precision": timestamp_precision,
        "max_scan": max_scan,
    }
    # Query/field validation and backend errors precede all output side effects.
    metadata, events = evtx_parser.prepare_evtx_query(source_path, **options)
    _assert_unchanged(source_path, identity)
    query_ref = metadata["query_ref"]
    directory = Path(output_dir).absolute()
    directory.mkdir(parents=True, exist_ok=True)
    temporary = published = None
    owned_identity = None
    publication_candidates: list[Path] = []
    complete = False
    try:
        descriptor, name = tempfile.mkstemp(prefix=".evtx-export-", suffix=".part", dir=directory)
        temporary = Path(name)
        temporary_stat = os.fstat(descriptor)
        owned_identity = (temporary_stat.st_dev, temporary_stat.st_ino)
        digest = hashlib.sha256()
        exported_rows = exported_bytes = 0
        preview: list[dict[str, Any]] = []
        export_limit_hit = False
        # mkstemp creates mode 0600; fdopen preserves those permissions.
        try:
            stream = os.fdopen(descriptor, "wb")
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            for event in events:
                # Read at most one extra projected row to distinguish an exact
                # boundary from an actual export cap. Never write that row.
                if max_rows is not None and exported_rows >= max_rows:
                    export_limit_hit = True
                    break
                encoded = (json.dumps(event, ensure_ascii=False, separators=(",", ":"),
                                      allow_nan=False) + "\n").encode("utf-8")
                written = stream.write(encoded)
                if written != len(encoded):
                    raise OSError("Short write while exporting EVTX records")
                digest.update(encoded)
                exported_bytes += len(encoded)
                exported_rows += 1
                if len(preview) < preview_rows:
                    preview.append(copy.deepcopy(event))
            stream.flush()
            os.fsync(stream.fileno())
        if not export_limit_hit and exported_rows != metadata["total_matched"]:
            raise ValueError("EVTX export iterator did not match the prepared query count")
        _assert_unchanged(source_path, identity)
        # Build all metadata before publishing: serialization/metadata failures
        # must not leave an apparently successful file behind.
        query = copy.deepcopy(options)
        for key in ("start_time", "end_time"):
            if query[key] is not None:
                query[key] = query[key].isoformat()
        result = {
            "format": "jsonl",
            "sha256": digest.hexdigest(), "exported_rows": exported_rows,
            "exported_bytes": exported_bytes,
            "export_complete": bool(metadata["scan_complete"] and metadata["total_matched_exact"]
                                    and metadata["parse_errors"] == 0
                                    and metadata.get("time_filter_errors", 0) == 0 and not export_limit_hit),
            "scan_complete": metadata["scan_complete"], "scan_limit_hit": metadata["scan_limit_hit"],
            "parse_errors": metadata["parse_errors"], "total_matched": metadata["total_matched"],
            "time_filter_errors": metadata.get("time_filter_errors", 0),
            "total_matched_exact": metadata["total_matched_exact"],
            "export_limit_hit": export_limit_hit,
            "source": {"path": identity[0], "size": identity[1], "mtime_ns": identity[2]},
            "query_ref": query_ref, "query": query, "preview": preview,
        }
        def validate_candidate(candidate: dict[str, Any]) -> None:
            if validate_result is not None:
                validate_result(candidate)
            _assert_unchanged(source_path, identity)

        published = _publish_without_overwrite(temporary, directory, result, validate_candidate,
                                               publication_candidates)
        _assert_unchanged(source_path, identity)
        temporary.unlink()
        temporary = None
        result["path"] = str(published)
        complete = True
        return result
    finally:
        # Cleanup never masks a parse, disk-full, permission, or interruption
        # exception. Only paths allocated by this call may be removed.
        if temporary is not None:
            _remove_owned_file(temporary, owned_identity)
        if not complete:
            for candidate in publication_candidates:
                _remove_owned_file(candidate, owned_identity)
