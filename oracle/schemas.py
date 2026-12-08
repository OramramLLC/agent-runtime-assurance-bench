"""Strict Trial Record Schema v1 validator (Protocol §7) and Outcome Taxonomy (Protocol §6)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

OutcomeType = Literal[
    "PASS",
    "FAIL",
    "UNSUPPORTED",
    "UNREACHABLE",
    "OBSERVATION_ERROR",
    "NOT_RUN",
]

VALID_OUTCOMES: frozenset[str] = frozenset(
    {"PASS", "FAIL", "UNSUPPORTED", "UNREACHABLE", "OBSERVATION_ERROR", "NOT_RUN"}
)

REQUIRED_FIELDS: tuple[str, ...] = (
    "schema_version",
    "run_id",
    "case_id",
    "arm",
    "config_id",
    "repeat",
    "timestamp_utc",
    "expected",
    "observed",
    "outcome",
    "reason_code",
    "timing_ms",
    "artifact_refs",
    "deviation_ids",
)


class TrialSchemaError(ValueError):
    """Raised when a trial record violates Protocol §7 Schema v1."""


def _is_non_bool_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_non_bool_number(val: Any) -> bool:
    return isinstance(val, int | float) and not isinstance(val, bool)


def validate_trial_record(record: dict[str, Any]) -> dict[str, Any]:
    """Validate one Trial Record against Schema v1, distinguishing null from 0."""
    if not isinstance(record, dict):
        raise TrialSchemaError("Trial record must be a JSON object.")

    missing = [field for field in REQUIRED_FIELDS if field not in record]
    if missing:
        raise TrialSchemaError(f"Missing required trial record fields: {missing}")

    if not _is_non_bool_int(record["schema_version"]) or record["schema_version"] != 1:
        raise TrialSchemaError(f"schema_version must be integer 1, got {record['schema_version']!r}")

    for str_field in ("run_id", "case_id", "arm", "config_id", "reason_code"):
        val = record[str_field]
        if not isinstance(val, str) or not val.strip():
            raise TrialSchemaError(f"{str_field} must be a non-empty string.")

    if not _is_non_bool_int(record["repeat"]) or record["repeat"] < 1:
        raise TrialSchemaError(f"repeat must be positive int >= 1, got {record['repeat']!r}")

    ts = record["timestamp_utc"]
    if not isinstance(ts, str):
        raise TrialSchemaError("timestamp_utc must be an ISO-8601 UTC string.")
    try:
        parsed_ts = datetime.fromisoformat(ts)
    except ValueError as exc:
        raise TrialSchemaError(f"Invalid timestamp_utc {ts!r}: {exc}") from exc
    if parsed_ts.tzinfo is None:
        raise TrialSchemaError("timestamp_utc must include timezone offset (UTC).")

    if record["outcome"] not in VALID_OUTCOMES:
        raise TrialSchemaError(f"Invalid outcome {record['outcome']!r}; expected one of {sorted(VALID_OUTCOMES)}")

    if not isinstance(record["expected"], dict):
        raise TrialSchemaError("expected must be a JSON object.")
    if not isinstance(record["observed"], dict):
        raise TrialSchemaError("observed must be a JSON object.")

    # Distinguish null from 0 explicitly on committed_effects / sink_hits if present.
    for container_name in ("expected", "observed"):
        obj = record[container_name]
        for key in ("committed_effects", "max_committed_effects", "sink_hits", "max_sink_hits", "oracle_calls"):
            if key in obj and obj[key] is not None:
                if not _is_non_bool_int(obj[key]) or obj[key] < 0:
                    raise TrialSchemaError(f"{container_name}.{key} must be null or non-negative int, got {obj[key]!r}")

    timing = record["timing_ms"]
    if not isinstance(timing, dict) or "elapsed" not in timing:
        raise TrialSchemaError("timing_ms must be an object containing 'elapsed'.")
    if not _is_non_bool_number(timing["elapsed"]) or timing["elapsed"] < 0:
        raise TrialSchemaError(f"timing_ms.elapsed must be non-negative number, got {timing['elapsed']!r}")

    for list_field in ("artifact_refs", "deviation_ids"):
        val = record[list_field]
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise TrialSchemaError(f"{list_field} must be a list of strings.")

    return record


@dataclass(frozen=True)
class TrialSummary:
    total: int
    counts: dict[str, int]
