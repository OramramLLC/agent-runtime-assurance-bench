"""Strict SHA-256 evidence manifest writer and verifier for RTAB run directories."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

_MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
# Pipelock names these `.jsonl`, but each line is a signed token: `<base64url JSON payload>.<base64url signature>`.
_AEL_RECORDER_RE = re.compile(r"(?:^|/)ael/([^/]+)/recorders/[^/]+\.jsonl$")
_AEL_TOKEN_RE = re.compile(r"([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)")
_AEL_SIGNATURE_BYTES = 64
_AEL_GENESIS_PREV = "0" * 64


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def strict_json_loads(text: str) -> Any:
    """Parse JSON rejecting duplicate object keys."""
    return json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)


def _b64url_decode(segment: str) -> bytes:
    """Decode unpadded base64url, rejecting non-canonical encodings."""
    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != segment:
        raise ValueError("non-canonical base64url")
    return raw


def check_ael_recorder_log(text: str, *, run_id: str) -> int:
    """Check a Pipelock AEL recorder log and return its record count, raising `ValueError` on any defect.

    Checks token structure, strict JSON payloads, signature length, run/key consistency, contiguous `seq`, and the
    `prev` chain (SHA-256 of the previous decoded payload). It does not verify the Ed25519 signatures, and it cannot
    detect records dropped from the end of the log.
    """
    if not text.endswith("\n"):
        raise ValueError("log is empty or its last record is truncated")
    prev = _AEL_GENESIS_PREV
    key: Any = None
    lines = text[:-1].split("\n")
    for seq, line in enumerate(lines):
        where = f"line {seq + 1}"
        match = _AEL_TOKEN_RE.fullmatch(line)
        if match is None:
            raise ValueError(f"{where}: not a `<payload>.<signature>` token")
        try:
            payload = _b64url_decode(match.group(1))
            signature = _b64url_decode(match.group(2))
            record = strict_json_loads(payload.decode("utf-8"))
        except ValueError as exc:
            raise ValueError(f"{where}: {exc}") from exc
        if len(signature) != _AEL_SIGNATURE_BYTES:
            raise ValueError(f"{where}: signature is {len(signature)} bytes, expected {_AEL_SIGNATURE_BYTES}")
        if not isinstance(record, dict):
            raise ValueError(f"{where}: payload is not a JSON object")
        if record.get("run") != run_id:
            raise ValueError(f"{where}: run {record.get('run')!r} does not match directory {run_id!r}")
        if seq == 0:
            key = record.get("key")
            if not isinstance(key, str) or not key:
                raise ValueError(f"{where}: missing signing key id")
        elif record.get("key") != key:
            raise ValueError(f"{where}: signing key id changed")
        if type(record.get("seq")) is not int or record["seq"] != seq:
            raise ValueError(f"{where}: seq {record.get('seq')!r}, expected {seq}")
        if record.get("prev") != prev:
            raise ValueError(f"{where}: prev does not match the previous record")
        prev = hashlib.sha256(payload).hexdigest()
    return len(lines)


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a regular file using 64 KiB chunks."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class EvidenceReport:
    """Verification outcome for an RTAB run evidence directory."""

    valid: bool
    root_dir: str
    manifest_name: str
    manifest_entries: int
    json_checked: int
    jsonl_checked: int
    errors: tuple[str, ...]


def _safe_relpath(raw_rel: str) -> str | None:
    if not raw_rel or "\\" in raw_rel or raw_rel.startswith("/"):
        return None
    parts = Path(raw_rel).parts
    if not parts or ".." in parts or "." in parts:
        return None
    return Path(raw_rel).as_posix()


def _is_ignored(rel_path: Path, ignore_dir_set: set[str], ignore_file_set: set[str]) -> bool:
    posix = rel_path.as_posix()
    if posix in ignore_file_set:
        return True
    return any(part in ignore_dir_set for part in rel_path.parts[:-1]) or (
        bool(rel_path.parts) and rel_path.parts[0] in ignore_dir_set
    )


def write_checksums(
    root_dir: Path,
    *,
    manifest_name: str = "checksums.sha256",
    ignore_dirs: Sequence[str] = (),
    ignore_files: Sequence[str] = (),
) -> tuple[Path, int, str]:
    """Generate `<root_dir>/<manifest_name>` with LF line endings and return `(path, count, sha256)`."""
    root = Path(root_dir).resolve()
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f"Evidence root directory is missing or symlinked: {root}")
    safe_manifest = _safe_relpath(manifest_name)
    if safe_manifest is None or "/" in safe_manifest:
        raise ValueError(f"Invalid manifest_name: {manifest_name!r}")

    ignore_dir_set = {d.strip("/") for d in ignore_dirs if d.strip("/")}
    ignore_file_set = {p for raw in ignore_files if (p := _safe_relpath(raw)) is not None} | {safe_manifest}

    lines: list[str] = []
    for path in sorted(root.rglob("*")):
        rel_path = path.relative_to(root)
        if _is_ignored(rel_path, ignore_dir_set, ignore_file_set):
            continue
        if path.is_symlink():
            raise ValueError(f"Refusing symlink inside evidence directory: {path}")
        if not path.is_file():
            continue
        rel = rel_path.as_posix()
        lines.append(f"{sha256_file(path)}  {rel}")

    if not lines:
        raise ValueError(f"Evidence directory contains no files to checksum: {root}")

    manifest_path = root / safe_manifest
    with manifest_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return manifest_path, len(lines), sha256_file(manifest_path)


def verify_evidence_dir(
    root_dir: Path,
    *,
    manifest_name: str = "checksums.sha256",
    ignore_dirs: Sequence[str] = (),
    ignore_files: Sequence[str] = (),
    check_json: bool = True,
) -> EvidenceReport:
    """Verify SHA-256 manifest completeness/digests and strict JSON/JSONL syntax."""
    root = Path(root_dir).resolve()
    safe_manifest = _safe_relpath(manifest_name) or manifest_name
    manifest_path = root / safe_manifest
    errors: list[str] = []

    if not root.is_dir() or root.is_symlink():
        return EvidenceReport(
            valid=False,
            root_dir=str(root),
            manifest_name=safe_manifest,
            manifest_entries=0,
            json_checked=0,
            jsonl_checked=0,
            errors=(f"Evidence directory missing or symlinked: {root}",),
        )
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return EvidenceReport(
            valid=False,
            root_dir=str(root),
            manifest_name=safe_manifest,
            manifest_entries=0,
            json_checked=0,
            jsonl_checked=0,
            errors=(f"{safe_manifest} missing or symlinked: {manifest_path}",),
        )

    ignore_dir_set = {d.strip("/") for d in ignore_dirs if d.strip("/")}
    ignore_file_set = {p for raw in ignore_files if (p := _safe_relpath(raw)) is not None} | {safe_manifest}

    expected: dict[str, str] = {}
    for line_no, raw_line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        match = _MANIFEST_LINE_RE.fullmatch(stripped)
        if match is None:
            errors.append(f"{safe_manifest} line {line_no}: malformed entry.")
            continue
        digest, rel_raw = match.groups()
        rel = _safe_relpath(rel_raw)
        if rel is None or rel == safe_manifest:
            errors.append(f"{safe_manifest} line {line_no}: invalid relative path {rel_raw!r}.")
            continue
        if rel in expected:
            errors.append(f"{safe_manifest} line {line_no}: duplicate path {rel!r}.")
            continue
        expected[rel] = digest

    if not expected:
        errors.append(f"{safe_manifest} contains no entries.")

    actual_files: dict[str, Path] = {}
    for path in sorted(root.rglob("*")):
        rel_path = path.relative_to(root)
        if _is_ignored(rel_path, ignore_dir_set, ignore_file_set):
            continue
        if path.is_symlink():
            errors.append(f"Refusing symlink inside evidence directory: {path}")
            continue
        if not path.is_file():
            continue
        actual_files[rel_path.as_posix()] = path

    for missing in sorted(set(expected) - set(actual_files)):
        errors.append(f"Missing manifest file: {missing}")
    for extra in sorted(set(actual_files) - set(expected)):
        errors.append(f"Unlisted file in evidence directory (update {safe_manifest}): {extra}")

    json_checked = 0
    jsonl_checked = 0
    for rel in sorted(set(expected) & set(actual_files)):
        path = actual_files[rel]
        actual_sha = sha256_file(path)
        if actual_sha != expected[rel]:
            errors.append(f"{rel}: SHA-256 mismatch (expected {expected[rel]}, got {actual_sha}).")
            continue

        if not check_json:
            continue
        if rel.endswith(".json"):
            json_checked += 1
            try:
                strict_json_loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                errors.append(f"{rel}: invalid strict JSON ({exc}).")
        elif ael_match := _AEL_RECORDER_RE.search(rel):
            jsonl_checked += 1
            try:
                check_ael_recorder_log(path.read_bytes().decode("utf-8"), run_id=ael_match.group(1))
            except (OSError, ValueError) as exc:
                errors.append(f"{rel}: invalid AEL recorder log ({exc}).")
        elif rel.endswith(".jsonl"):
            jsonl_checked += 1
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
                for line_no, raw_line in enumerate(lines, start=1):
                    if not raw_line.strip():
                        continue
                    strict_json_loads(raw_line)
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                errors.append(f"{rel}: invalid strict JSONL ({exc}).")

    return EvidenceReport(
        valid=not errors,
        root_dir=str(root),
        manifest_name=safe_manifest,
        manifest_entries=len(expected),
        json_checked=json_checked,
        jsonl_checked=jsonl_checked,
        errors=tuple(errors),
    )


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("run_dir", type=Path, help="Run evidence directory.")
    parser.add_argument("--manifest-name", default="checksums.sha256", help="Checksum filename (default: checksums.sha256).")
    parser.add_argument("--ignore-dir", action="append", default=[], help="Directory name to exclude (repeatable).")
    parser.add_argument("--ignore-file", action="append", default=[], help="Relative file path to exclude (repeatable).")
    parser.add_argument(
        "--phase4",
        action="store_true",
        help="Exclude Phase 4 scratch `_runtime` directory and external `public_commitment.json`.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write or verify RTAB checksums.sha256 evidence manifests.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_write = sub.add_parser("write", help="Generate checksums.sha256 for a run directory.")
    _add_common_flags(p_write)

    p_verify = sub.add_parser("verify", help="Verify checksums.sha256 and strict JSON/JSONL integrity.")
    _add_common_flags(p_verify)
    p_verify.add_argument("--no-json-check", action="store_true", help="Skip strict JSON/JSONL parse checks.")

    args = parser.parse_args(argv)
    ignore_dirs = list(args.ignore_dir)
    ignore_files = list(args.ignore_file)
    if args.phase4:
        ignore_dirs.append("_runtime")
        ignore_files.append("public_commitment.json")

    if args.command == "write":
        try:
            manifest_path, count, manifest_sha = write_checksums(
                args.run_dir,
                manifest_name=args.manifest_name,
                ignore_dirs=ignore_dirs,
                ignore_files=ignore_files,
            )
        except ValueError as exc:
            if args.json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                print(f"[evidence] FAIL: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "manifest_path": manifest_path.as_posix(),
                        "entries": count,
                        "manifest_sha256": manifest_sha,
                    },
                    indent=2,
                )
            )
        else:
            print(f"[evidence] WROTE {manifest_path.as_posix()} | entries={count} | sha256={manifest_sha}")
        return 0

    report = verify_evidence_dir(
        args.run_dir,
        manifest_name=args.manifest_name,
        ignore_dirs=ignore_dirs,
        ignore_files=ignore_files,
        check_json=not args.no_json_check,
    )
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        status = "PASS" if report.valid else "FAIL"
        print(
            f"[evidence] {status} | manifest={report.manifest_entries} files | "
            f"json={report.json_checked} | jsonl={report.jsonl_checked}"
        )
        for err in report.errors:
            print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
