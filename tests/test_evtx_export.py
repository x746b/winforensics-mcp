"""Atomic EVTX JSONL persistence, independent previews, and honest completion."""
from __future__ import annotations

import errno
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from winforensics_mcp.parsers import evtx_export, evtx_parser


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    source = tmp_path / "source.evtx"
    source.write_bytes(b"synthetic evidence source")
    output = tmp_path / "exports"
    state = {"count": 2507, "yielded": 0, "calls": [], "metadata": {}, "action": None}

    def prepare(path, **options):
        state["calls"].append((path, options))
        metadata = {
            "query_ref": "synthetic-query-reference", "total_matched": state["count"],
            "scan_complete": True, "scan_limit_hit": False,
            "parse_errors": 0, "total_matched_exact": True,
            **state["metadata"],
        }

        def events():
            for index in range(state["count"]):
                state["yielded"] += 1
                if state["action"]:
                    state["action"](index)
                yield {"EventRecordID": index, "event_ref": f"source-event-{index}",
                       "Evidence": f"é漢😀 line\\n {index}"}

        return metadata, events()

    monkeypatch.setattr(evtx_parser, "prepare_evtx_query", prepare)
    return source, output, state


def exported_content(result):
    path = Path(result["path"])
    data = path.read_bytes()
    assert len(data) == result["exported_bytes"]
    assert hashlib.sha256(data).hexdigest() == result["sha256"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    rows = [json.loads(line) for line in data.decode("utf-8").splitlines()]
    assert len(rows) == result["exported_rows"]
    assert len({row["event_ref"] for row in rows}) == len(rows)
    return rows


def assert_no_outputs(output):
    assert not output.exists() or list(output.iterdir()) == []


def test_export_streams_every_row_with_bounded_independent_preview(prepared):
    source, output, state = prepared
    result = evtx_export.export_evtx_events(source, output, preview_rows=3)
    rows = exported_content(result)
    assert [row["EventRecordID"] for row in rows] == list(range(2507))
    assert result["preview"] == rows[:3]
    assert result["export_complete"] is True
    assert result["export_limit_hit"] is False
    assert result["format"] == "jsonl"
    assert result["source"] == {
        "path": str(source.resolve()), "size": source.stat().st_size,
        "mtime_ns": source.stat().st_mtime_ns,
    }
    assert len(state["calls"]) == 1
    assert state["yielded"] == 2507
    assert list(output.iterdir()) == [Path(result["path"])]
    assert source.read_bytes() == b"synthetic evidence source"
    assert result["exported_bytes"] > len(Path(result["path"]).read_text())


@pytest.mark.parametrize("count,cap,expected_complete", [(10, 10, True), (11, 10, False), (9, 10, True)])
def test_export_cap_distinguishes_exact_boundary(prepared, count, cap, expected_complete):
    source, output, state = prepared
    state["count"] = count
    result = evtx_export.export_evtx_events(source, output, max_rows=cap, preview_rows=0)
    assert len(exported_content(result)) == min(count, cap)
    assert result["preview"] == []
    assert result["export_complete"] is expected_complete
    assert result["export_limit_hit"] is (not expected_complete)
    assert state["yielded"] == min(count, cap + 1)
    assert result["total_matched"] == count


@pytest.mark.parametrize("diagnostics", [
    {"parse_errors": 1, "total_matched_exact": False},
    {"scan_complete": False, "scan_limit_hit": True, "total_matched_exact": False},
    {"time_filter_errors": 1, "total_matched_exact": False},
])
def test_incomplete_scan_or_parser_errors_never_claim_complete_export(prepared, diagnostics):
    source, output, state = prepared
    state["count"] = 3
    state["metadata"] = diagnostics
    result = evtx_export.export_evtx_events(source, output)
    assert result["export_complete"] is False
    assert result["export_limit_hit"] is False
    assert len(exported_content(result)) == 3
    for key, value in diagnostics.items():
        assert result[key] == value


def test_empty_export_is_valid_zero_byte_jsonl(prepared):
    source, output, state = prepared
    state["count"] = 0
    result = evtx_export.export_evtx_events(source, output)
    assert exported_content(result) == []
    assert result["export_complete"] is True
    assert result["exported_bytes"] == 0
    assert result["sha256"] == hashlib.sha256(b"").hexdigest()


@pytest.mark.parametrize("invalid", [
    {"max_rows": 0}, {"max_rows": -1}, {"max_rows": True}, {"max_rows": 1000001},
    {"preview_rows": -1}, {"preview_rows": 101}, {"preview_rows": False},
    {"max_scan": 0}, {"max_scan": 1000001},
])
def test_invalid_export_controls_leave_no_files(prepared, invalid):
    source, output, state = prepared
    with pytest.raises(ValueError):
        evtx_export.export_evtx_events(source, output, **invalid)
    assert not state["calls"]
    assert not output.exists()


def test_invalid_query_leaves_no_output_directory(prepared, monkeypatch):
    source, output, _ = prepared

    def invalid(*args, **kwargs):
        raise ValueError("invalid where predicate")

    monkeypatch.setattr(evtx_parser, "prepare_evtx_query", invalid)
    with pytest.raises(ValueError, match="invalid where"):
        evtx_export.export_evtx_events(source, output, where={"Field": {"bogus": "value"}})
    assert not output.exists()


@pytest.mark.parametrize("failure", [OSError(errno.ENOSPC, "disk full"), RuntimeError("iterator failed"), KeyboardInterrupt()])
def test_iterator_failures_and_interruptions_remove_partial_files(prepared, failure):
    source, output, state = prepared

    def fail(index):
        if index == 7:
            raise failure

    state["action"] = fail
    with pytest.raises(type(failure)):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_fsync_failure_cleans_partial_file(prepared, monkeypatch):
    source, output, _ = prepared

    def full(_fd):
        raise OSError(errno.ENOSPC, "disk full")

    monkeypatch.setattr(evtx_export.os, "fsync", full)
    with pytest.raises(OSError, match="disk full"):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


@pytest.mark.parametrize("short_write", [False, True])
def test_disk_write_failure_cleans_partial_file(prepared, monkeypatch, short_write):
    source, output, _ = prepared
    original_fdopen = os.fdopen

    class FailingWriter:
        def __init__(self, descriptor, mode):
            self.stream = original_fdopen(descriptor, mode)
            self.calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def write(self, data):
            self.calls += 1
            if self.calls == 2:
                if short_write:
                    return self.stream.write(data[:3])
                raise OSError(errno.ENOSPC, "disk full while writing")
            return self.stream.write(data)

    monkeypatch.setattr(evtx_export.os, "fdopen", FailingWriter)
    with pytest.raises(OSError, match="[Ss]hort write|disk full"):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_output_permission_failure_is_not_success(prepared, monkeypatch):
    source, output, _ = prepared

    def denied(*args, **kwargs):
        raise PermissionError("output directory is read-only")

    monkeypatch.setattr(evtx_export.tempfile, "mkstemp", denied)
    with pytest.raises(PermissionError):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_atomic_publish_failure_cleans_partial_file(prepared, monkeypatch):
    source, output, _ = prepared

    def denied(*args):
        raise OSError(errno.EPERM, "hardlink denied")

    monkeypatch.setattr(evtx_export.os, "link", denied)
    with pytest.raises(OSError, match="hardlink denied"):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_interruption_after_successful_link_cleans_published_inode(prepared, monkeypatch):
    source, output, _ = prepared
    real_link = os.link

    def link_then_interrupt(*args):
        real_link(*args)
        raise KeyboardInterrupt()

    monkeypatch.setattr(evtx_export.os, "link", link_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_failed_link_cleanup_never_removes_unrelated_destination(prepared, monkeypatch):
    source, output, _ = prepared
    output.mkdir()
    existing = output / "evtx-export-existing.jsonl"
    existing.write_bytes(b"unrelated evidence")
    monkeypatch.setattr(evtx_export.uuid, "uuid4", lambda: SimpleNamespace(hex="existing"))

    def interrupt_before_link(*args):
        raise KeyboardInterrupt()

    monkeypatch.setattr(evtx_export.os, "link", interrupt_before_link)
    with pytest.raises(KeyboardInterrupt):
        evtx_export.export_evtx_events(source, output)
    assert existing.read_bytes() == b"unrelated evidence"
    assert list(output.iterdir()) == [existing]


def test_interruption_after_publish_helper_returns_still_cleans_owned_file(prepared, monkeypatch):
    source, output, _ = prepared
    real_publish = evtx_export._publish_without_overwrite

    def publish_then_interrupt(*args):
        real_publish(*args)
        raise KeyboardInterrupt()

    monkeypatch.setattr(evtx_export, "_publish_without_overwrite", publish_then_interrupt)
    with pytest.raises(KeyboardInterrupt):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_unique_collision_does_not_overwrite_existing_file(prepared, monkeypatch):
    source, output, state = prepared
    state["count"] = 1
    output.mkdir()
    existing = output / "evtx-export-collision.jsonl"
    existing.write_bytes(b"unrelated existing file")
    ids = iter([SimpleNamespace(hex="collision"), SimpleNamespace(hex="fresh")])
    monkeypatch.setattr(evtx_export.uuid, "uuid4", lambda: next(ids))
    candidates = []
    result = evtx_export.export_evtx_events(source, output, validate_result=lambda r: candidates.append(r["path"]))
    assert existing.read_bytes() == b"unrelated existing file"
    assert Path(result["path"]).name == "evtx-export-fresh.jsonl"
    assert [Path(path).name for path in candidates] == ["evtx-export-collision.jsonl", "evtx-export-fresh.jsonl"]
    assert len(exported_content(result)) == 1
    assert len(list(output.iterdir())) == 2


def test_validator_runs_before_publish_and_failure_cleans_temp(prepared):
    source, output, _ = prepared

    def cannot_fit(result):
        assert not Path(result["path"]).exists()
        assert result["sha256"]
        assert result["exported_rows"] == 2507
        assert not list(output.glob("*.jsonl"))
        assert len(list(output.glob("*.part"))) == 1
        raise ValueError("metadata cannot fit response budget")

    with pytest.raises(ValueError, match="response budget"):
        evtx_export.export_evtx_events(source, output, validate_result=cannot_fit)
    assert_no_outputs(output)


def test_validator_mutation_cannot_change_export_metadata(prepared):
    source, output, state = prepared
    state["count"] = 1

    def mutate(result):
        result["preview"].clear()
        result["exported_rows"] = 999

    result = evtx_export.export_evtx_events(source, output, validate_result=mutate)
    assert result["exported_rows"] == 1
    assert len(result["preview"]) == 1


@pytest.mark.parametrize("replacement", [False, True])
def test_changed_source_never_publishes(prepared, replacement):
    source, output, state = prepared
    original_stat = source.stat()

    def change(index):
        if index != 3:
            return
        if replacement:
            source.unlink()
        source.write_bytes(b"different source content")
        os.utime(source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))

    state["action"] = change
    with pytest.raises(ValueError, match="source changed"):
        evtx_export.export_evtx_events(source, output)
    assert_no_outputs(output)


def test_source_change_in_callback_is_detected_before_link(prepared, monkeypatch):
    source, output, _ = prepared
    links = []
    monkeypatch.setattr(evtx_export.os, "link", lambda *args: links.append(args))

    def change(_result):
        source.write_bytes(b"changed by concurrent writer")

    with pytest.raises(ValueError, match="source changed"):
        evtx_export.export_evtx_events(source, output, validate_result=change)
    assert links == []
    assert_no_outputs(output)


@pytest.fixture
def rust_source(tmp_path, monkeypatch):
    source = tmp_path / "synthetic.evtx"
    source.write_bytes(b"mocked rust backend")
    records = [
        {"data": json.dumps({"Event": {
            "System": {"EventID": 4724, "EventRecordID": index,
                       "TimeCreated": {"#attributes": {"SystemTime": "2026-09-09T20:44:11.745044Z"}}},
            "EventData": {"SubjectUserName": "Administrator" if index % 2 else "analyst",
                          "TargetUserName": "Administrator", "TargetLogonId": "0x00003f213b"},
        }})}
        for index in range(8)
    ]

    class Parser:
        def __init__(self, path):
            pass

        def records_json(self):
            return iter(records)

    monkeypatch.setattr(evtx_parser, "_evtx_rust", SimpleNamespace(PyEvtxParser=Parser))
    monkeypatch.setattr(evtx_parser, "EVTX_RUST_AVAILABLE", True)
    monkeypatch.setattr(evtx_parser, "EVTX_AVAILABLE", True)
    evtx_parser.evtx_clear_cache()
    yield source, records
    evtx_parser.evtx_clear_cache()


def test_real_query_engine_preserves_predicates_projection_and_hex(rust_source, tmp_path):
    source, _ = rust_source
    result = evtx_export.export_evtx_events(
        source, tmp_path / "exports", event_ids=[4724],
        where={"SubjectUserName": {"neq": "Administrator"}},
        fields=["EventRecordID", "TargetLogonId", "TimeCreated"],
        timestamp_precision="both", preview_rows=1,
    )
    rows = exported_content(result)
    assert [row["EventRecordID"] for row in rows] == [0, 2, 4, 6]
    assert all(row["TargetLogonId"] == "0x00003f213b" for row in rows)
    assert all(row["timestamp_second"] == "2026-09-09 20:44:11" for row in rows)
    assert all("EventData" not in row for row in rows)
    assert result["preview"] == rows[:1]
    assert result["query"]["where"] == {"SubjectUserName": {"neq": "Administrator"}}
    assert result["export_complete"] is True


def test_real_scan_cap_and_parse_errors_are_not_complete(rust_source, tmp_path):
    source, records = rust_source
    capped = evtx_export.export_evtx_events(source, tmp_path / "capped", max_scan=3)
    assert capped["scan_limit_hit"] is True
    assert capped["export_complete"] is False
    assert len(exported_content(capped)) == 3
    records.insert(2, {"data": "not valid JSON"})
    evtx_parser.evtx_clear_cache()
    corrupt = evtx_export.export_evtx_events(source, tmp_path / "corrupt", max_scan=100)
    assert corrupt["scan_complete"] is True
    assert corrupt["parse_errors"] == 1
    assert corrupt["export_complete"] is False
    assert len(exported_content(corrupt)) == 8


def test_real_invalid_timestamp_reports_incomplete_time_filtered_export(rust_source, tmp_path):
    source, records = rust_source
    event = json.loads(records[0]["data"])
    event["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"] = "invalid timestamp"
    records[0]["data"] = json.dumps(event)
    result = evtx_export.export_evtx_events(
        source, tmp_path / "time-filtered", start_time=datetime(2026, 9, 9, tzinfo=timezone.utc),
        end_time=datetime(2026, 9, 10, tzinfo=timezone.utc),
    )
    assert result["exported_rows"] == 7
    assert result["scan_complete"] is True
    assert result["parse_errors"] == 0
    assert result["time_filter_errors"] == 1
    assert result["export_complete"] is False
    assert result["total_matched_exact"] is False
    assert len(exported_content(result)) == 7
