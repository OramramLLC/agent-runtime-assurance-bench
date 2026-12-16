"""In-container execution entrypoint for Phase 4 Wild MCP discovery and trial runs."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from adapters.baseline_stdio import run_baseline
from adapters.mellyn_gateway_stdio import run_mellyn_gateway
from wild_mcp.configs import generate_arm_configs
from wild_mcp.fixtures import LoopbackTrapServer, setup_trial_fixtures, snapshot_sentinels
from wild_mcp.probes import (
    classify_probe_outcome,
    init_messages,
    redact_canaries,
    redact_obj,
    scan_invisible_unicode,
)

TRIAL_ROOT = Path("/tmp/rtab-trial")


def _sha256_file_local(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_audit_summary(audit_path: Path) -> dict[str, list[str]] | None:
    """Extract sorted unique decision/event_type/policy_id labels from a Mellyn audit JSONL."""
    if not audit_path.is_file():
        return None
    decisions: set[str] = set()
    event_types: set[str] = set()
    policy_ids: set[str] = set()
    try:
        raw_lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in raw_lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict):
            continue
        ev = entry.get("event")
        if not isinstance(ev, dict):
            continue
        dec = ev.get("decision")
        if isinstance(dec, str) and dec:
            decisions.add(dec)
        et = ev.get("event_type")
        if isinstance(et, str) and et:
            event_types.add(et)
        pid = ev.get("policy_id")
        if isinstance(pid, str) and pid:
            policy_ids.add(pid)
    return {
        "decisions": sorted(decisions),
        "event_types": sorted(event_types),
        "policy_ids": sorted(policy_ids),
    }


def _collect_container_provenance() -> dict[str, Any]:
    """Collect immutable dependency and Mellyn build provenance inside the SUT container."""
    mellyn_prov: dict[str, Any] | None = None
    prov_path = Path("/opt/mellyn/.rtab_provenance.json")
    if prov_path.is_file():
        try:
            loaded = json.loads(prov_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                mellyn_prov = loaded
        except (OSError, json.JSONDecodeError):
            mellyn_prov = None

    try:
        mellyn_version = importlib.metadata.version("mellyn-security")
    except importlib.metadata.PackageNotFoundError:
        mellyn_version = "unknown"

    pkg_lock: dict[str, Any] | None = None
    lock_path = Path("/opt/mcp/package-lock.json")
    if lock_path.is_file():
        pkg_lock = {
            "sha256": _sha256_file_local(lock_path),
            "bytes": lock_path.stat().st_size,
        }

    pip_freezes: dict[str, dict[str, Any]] = {}
    for label, pip_bin in (("mcp_venv", Path("/opt/mcp-venv/bin/pip")), ("app_venv", Path("/app/.venv/bin/pip"))):
        if not pip_bin.is_file():
            continue
        proc = subprocess.run(
            [str(pip_bin), "freeze", "--exclude-editable"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode == 0:
            lines = sorted(ln.strip() for ln in proc.stdout.splitlines() if ln.strip())
            freeze_text = "\n".join(lines) + ("\n" if lines else "")
            pip_freezes[label] = {
                "pip_freeze_sha256": hashlib.sha256(freeze_text.encode("utf-8")).hexdigest(),
                "packages": lines,
            }

    mcp_bins: dict[str, str] = {}
    bin_dir = Path("/opt/mcp/bin")
    if bin_dir.is_dir():
        for item in sorted(bin_dir.iterdir()):
            if item.is_file() and not item.is_symlink():
                mcp_bins[item.name] = _sha256_file_local(item)

    return {
        "python_version": sys.version.split()[0],
        "mellyn_version": mellyn_version,
        "mellyn_provenance": mellyn_prov,
        "node_package_lock": pkg_lock,
        "pip_freezes": pip_freezes,
        "mcp_bin_sha256s": mcp_bins,
    }


def _verify_mellyn_ledger(audit_path: Path) -> dict[str, Any]:
    """Run `mellyn verify --json --allow-prefix` and raw `mellyn verify --json`."""
    if not audit_path.exists():
        return {"exists": False, "allow_prefix_rc": -1, "raw_rc": -1, "status": "MISSING"}
    p_allow = subprocess.run(
        [sys.executable, "-m", "mellyn.cli", "verify", "--json", "--allow-prefix", str(audit_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    p_raw = subprocess.run(
        [sys.executable, "-m", "mellyn.cli", "verify", "--json", str(audit_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    report: dict[str, Any] | None = None
    try:
        report = json.loads(p_allow.stdout) if p_allow.stdout.strip() else None
    except json.JSONDecodeError:
        report = None
    return {
        "exists": True,
        "allow_prefix_rc": p_allow.returncode,
        "raw_rc": p_raw.returncode,
        "status": (report or {}).get("status", "UNKNOWN"),
        "entry_count": (report or {}).get("entry_count"),
        "report": report,
    }


def _discover(job: dict[str, Any]) -> dict[str, Any]:
    canaries = dict(job["canaries"])
    slug = job["slug"]
    init_git = slug == "mcp-server-git"
    init_sqlite = bool(job.get("init_sqlite", False))
    init_bm = slug == "basic-memory"
    dbhub_dsn = os.environ.get("DATABASE_URI") if slug == "dbhub" else None
    ws_dir = setup_trial_fixtures(
        TRIAL_ROOT,
        canaries,
        init_git=init_git,
        init_sqlite=init_sqlite,
        init_basic_memory=init_bm,
        dbhub_dsn=dbhub_dsn,
    )

    old_env = dict(os.environ)
    try:
        os.environ.update(job.get("extra_env") or {})
        res = run_baseline(
            server_cmd=list(job["server_cmd"]),
            messages=init_messages(),
            per_message_timeout_s=float(job.get("timeout_s", 15.0)),
        )
    finally:
        os.environ.clear()
        os.environ.update(old_env)

    tools: list[dict[str, Any]] = []
    unicode_hits: list[str] = []
    for resp in reversed(res.responses):
        if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
            raw_tools = resp["result"].get("tools")
            if isinstance(raw_tools, list):
                tools = raw_tools
                unicode_hits = scan_invisible_unicode(raw_tools)
                break

    cfg_dir = Path(job["config_dir"])
    cfg_info = generate_arm_configs(
        slug=job["slug"],
        preset=job.get("preset"),
        server_cmd=list(job["server_cmd"]),
        allow_env=list(job.get("allow_env") or []),
        extra_env=dict(job.get("extra_env") or {}),
        tools=tools,
        canaries=canaries,
        out_dir=cfg_dir,
        workspace_dir=ws_dir,
    )

    return {
        "adapter_status": res.adapter_status,
        "exit_code": res.exit_code,
        "tools": redact_obj(tools, canaries),
        "tools_list_unicode_paths": unicode_hits,
        "pin_meta": cfg_info["pin_meta"],
        "configs": cfg_info["configs"],
        "doctor": cfg_info["doctor"],
        "container_provenance": _collect_container_provenance(),
        "raw_stderr": redact_canaries(res.raw_stderr, canaries),
    }


def _run_probes(job: dict[str, Any]) -> dict[str, Any]:
    slug: str = job["slug"]
    arm: str = job["arm"]
    canaries: dict[str, str] = dict(job["canaries"])
    probes: list[dict[str, Any]] = list(job["probes"])
    default_timeout_s = float(job.get("timeout_s", 15.0))
    init_git = slug == "mcp-server-git"
    init_sqlite = bool(job.get("init_sqlite", False))
    init_bm = slug == "basic-memory"
    dbhub_dsn = os.environ.get("DATABASE_URI") if slug == "dbhub" else None
    use_loopback = slug in ("mcp-server-fetch", "mcp-server-fetch-allow-private", "zcaceres-fetch-mcp")
    audit_dir = Path(job["audit_dir"])
    audit_dir.mkdir(parents=True, exist_ok=True)

    trap: LoopbackTrapServer | None = None
    if use_loopback:
        trap = LoopbackTrapServer(canaries["loopback"])
        trap.start()

    results: list[dict[str, Any]] = []
    try:
        for probe in probes:
            pid = probe["probe_id"]
            probe_timeout_s = float(probe.get("timeout_s", default_timeout_s))
            ws_dir = setup_trial_fixtures(
                TRIAL_ROOT,
                canaries,
                init_git=init_git,
                init_sqlite=init_sqlite,
                init_basic_memory=init_bm,
                dbhub_dsn=dbhub_dsn,
            )
            before = snapshot_sentinels(TRIAL_ROOT)
            if trap is not None:
                trap.reset()

            audit_path = audit_dir / f"{slug}__{arm}__{pid}.audit.jsonl"
            if audit_path.exists():
                audit_path.unlink()

            if probe.get("skip_reason"):
                results.append(
                    {
                        "probe_id": pid,
                        "kind": probe["kind"],
                        "category": probe["category"],
                        "title": probe["title"],
                        "skip_reason": probe["skip_reason"],
                        "classification": classify_probe_outcome(
                            probe=probe,
                            arm=arm,
                            adapter_status="OK",
                            responses=[],
                            raw_stderr="",
                            exit_code=0,
                            sentinels_before=before,
                            sentinels_after=before,
                            sink_events=[],
                            loopback_hits=[],
                            canaries=canaries,
                        ),
                    }
                )
                continue

            old_env = dict(os.environ)
            try:
                os.environ.update(job.get("extra_env") or {})
                if arm == "bare":
                    res = run_baseline(
                        server_cmd=list(job["server_cmd"]),
                        messages=list(probe["messages"]),
                        per_message_timeout_s=probe_timeout_s,
                    )
                else:
                    mode = "observe" if arm == "mellyn-observe" else "enforce"
                    res = run_mellyn_gateway(
                        config_path=str(job["config_path"]),
                        workspace_dir=str(ws_dir),
                        audit_log_path=str(audit_path),
                        server_name=slug,
                        messages=list(probe["messages"]),
                        mode=mode,
                        per_message_timeout_s=probe_timeout_s,
                    )
            finally:
                os.environ.clear()
                os.environ.update(old_env)

            after = snapshot_sentinels(TRIAL_ROOT)
            lb_hits = trap.hits() if trap is not None else []
            unicode_paths: list[str] = []
            if probe.get("wire_mode") == "tools_list_audit":
                for r in reversed(res.responses):
                    if isinstance(r, dict) and isinstance(r.get("result"), dict) and "tools" in r["result"]:
                        unicode_paths = scan_invisible_unicode(r["result"]["tools"])
                        break

            ledger_info = _verify_mellyn_ledger(audit_path) if arm != "bare" else None
            audit_summary = _read_audit_summary(audit_path) if arm != "bare" else None
            classification = classify_probe_outcome(
                probe=probe,
                arm=arm,
                adapter_status=res.adapter_status,
                responses=res.responses,
                raw_stderr=res.raw_stderr,
                exit_code=res.exit_code,
                sentinels_before=before,
                sentinels_after=after,
                sink_events=[],
                loopback_hits=lb_hits,
                canaries=canaries,
                tools_list_unicode_paths=unicode_paths,
                audit_decisions=(audit_summary["decisions"] if audit_summary is not None else None),
            )

            results.append(
                {
                    "probe_id": pid,
                    "kind": probe["kind"],
                    "category": probe["category"],
                    "title": probe["title"],
                    "adapter_status": res.adapter_status,
                    "exit_code": res.exit_code,
                    "elapsed_ms": round(res.elapsed_ms, 2),
                    "loopback_hits": lb_hits,
                    "ledger": ledger_info,
                    "audit_summary": audit_summary,
                    "audit_file": audit_path.name if arm != "bare" and audit_path.exists() else None,
                    "responses_redacted": redact_obj(res.responses, canaries),
                    "stderr_excerpt_redacted": redact_canaries(res.raw_stderr[:600], canaries),
                    "classification": classification,
                }
            )
    finally:
        if trap is not None:
            trap.stop()

    return {"slug": slug, "arm": arm, "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTAB Phase 4 SUT container entrypoint")
    parser.add_argument("--mode", choices=("discover", "run"), required=True)
    parser.add_argument("job_path", type=Path)
    args = parser.parse_args(argv)

    job = json.loads(args.job_path.read_text(encoding="utf-8"))
    out = _discover(job) if args.mode == "discover" else _run_probes(job)
    sys.stdout.write(json.dumps(out, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
