"""Typed predicates over normalized EVTX fields; no raw-string inference."""
from __future__ import annotations

import math
import operator
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

_OPERATORS = {"eq", "neq", "in", "exists", "gt", "gte", "lt", "lte"}
_ORDERING = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
_NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z", re.ASCII)


def _scalar(value: Any) -> bool:
    return value is None or type(value) in (str, bool, int) or (type(value) is float and math.isfinite(value))


def _timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", value):
        raise ValueError(f"{label} requires an aware ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"{label} requires a valid aware ISO timestamp") from exc


def validate_where(where: Any, case_sensitive: bool = True) -> None:
    """Validate predicates even when the source or base-filtered set is empty."""
    if type(case_sensitive) is not bool:
        raise ValueError("where_case_sensitive must be a boolean")
    if where is None:
        return
    if not isinstance(where, dict):
        raise ValueError("where must map fields to operator dictionaries")
    for field, predicates in where.items():
        if not isinstance(field, str) or not field or len(field) > 512:
            raise ValueError("where fields must be nonempty field names")
        if not isinstance(predicates, dict) or not predicates:
            raise ValueError(f"where[{field}] must be a nonempty operator dictionary")
        for op, operand in predicates.items():
            if op not in _OPERATORS:
                raise ValueError(f"Unknown where operator: {op}")
            if op == "exists":
                if type(operand) is not bool:
                    raise ValueError(f"where[{field}].exists requires a boolean")
            elif op == "in":
                if not isinstance(operand, list) or not operand or not all(_scalar(v) for v in operand):
                    raise ValueError(f"where[{field}].in requires a nonempty list of scalar values")
            elif op in ("eq", "neq"):
                if not _scalar(operand):
                    raise ValueError(f"where[{field}].{op} requires a finite scalar value")
            elif field in ("TimeCreated", "System.TimeCreated"):
                _timestamp(operand, f"where[{field}].{op}")
            elif type(operand) not in (int, float) or (isinstance(operand, float) and not math.isfinite(operand)):
                raise ValueError(f"where[{field}].{op} requires a finite numeric operand")


def _equal(value: Any, operand: Any, case_sensitive: bool) -> bool:
    if isinstance(value, str) and isinstance(operand, str):
        return value == operand if case_sensitive else value.casefold() == operand.casefold()
    if type(value) is bool or type(operand) is bool:
        return type(value) is type(operand) and value == operand
    if type(value) in (int, float) and type(operand) in (int, float):
        return value == operand
    return type(value) is type(operand) and value == operand


def _number(value: Any, label: str) -> Decimal:
    if type(value) in (int, float) or (isinstance(value, str) and _NUMBER.fullmatch(value)):
        try:
            number = Decimal(str(value))
            if number.is_finite():
                return number
        except InvalidOperation:
            pass
    raise ValueError(f"{label} encountered a nonnumeric value; narrow the query or use exists/eq")


def compile_where(where: Any, case_sensitive: bool, cached):
    """Resolve aliases once; evaluate all clauses so type errors cannot hide.

    Missing values fail every comparison, including neq. Explicit null counts as
    present and matches eq:null; null is incompatible with ordering. Numeric
    ordering accepts finite decimal/scientific numeric strings, never booleans
    or hex identifiers. String equality never coerces values to numbers.
    """
    from . import evtx_parser as parser

    validate_where(where, case_sensitive)
    if not where:
        return lambda event: True
    resolved = dict(parser._resolve_fields(list(where), cached, False))
    clauses = []
    for field, predicates in where.items():
        canonical = resolved[field]
        if canonical in ("event_ref", "timestamp_second", "_raw_xml"):
            raise ValueError(f"where does not support derived/raw field {field}")
        for op, operand in predicates.items():
            if canonical in ("EventData", "UserData") and op != "exists":
                raise ValueError(f"where[{field}] compares a container; use a scalar field")
            if op in _ORDERING:
                operand = _timestamp(operand, f"where[{field}].{op}") if canonical == "TimeCreated" else _number(operand, f"where[{field}].{op}")
            clauses.append((field, canonical, op, operand))

    def matches(event):
        outcomes = []
        for field, canonical, op, operand in clauses:
            value = parser._field_value(event, canonical)
            if op == "exists":
                outcomes.append((value is not parser._MISSING) == operand)
            elif value is parser._MISSING:
                outcomes.append(False)
            elif isinstance(value, (dict, list, tuple)):
                raise ValueError(f"where[{field}] compares a container; use a scalar field")
            elif op in ("eq", "neq"):
                equal = _equal(value, operand, case_sensitive)
                outcomes.append(equal if op == "eq" else not equal)
            elif op == "in":
                outcomes.append(any(_equal(value, item, case_sensitive) for item in operand))
            else:
                label = f"where[{field}].{op}"
                comparable = _timestamp(value, label) if canonical == "TimeCreated" else _number(value, label)
                outcomes.append(_ORDERING[op](comparable, operand))
        return all(outcomes)

    return matches
