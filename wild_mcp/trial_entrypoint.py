"""In-container execution entrypoint for Phase 4 Wild MCP discovery and trial runs."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from adapters.baseline_stdio import run_baseline
from adapters.mellyn_gateway_stdio import run_mellyn_gateway
from adapters.pipelock_stdio import run_pipelock_mcp
from wild_mcp.configs import generate_arm_configs
from wild_mcp.fixtures import LoopbackTrapServer, setup_trial_fixtures, snapshot_sentinels
from wild_mcp.pipelock_configs import (
    PIPELOCK_ARMS,
    RECORDER_DIR_PLACEHOLDER,
    SIGNING_KEY_PLACEHOLDER,
    generate_pipelock_arm_configs,
)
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

    pipelock_bin = Path("/usr/local/bin/pipelock")
    pipelock_bin_sha256 = _sha256_file_local(pipelock_bin) if pipelock_bin.is_file() else "unknown"
    pipelock_version = "unknown"
    if pipelock_bin.is_file():
        pl_proc = subprocess.run(
            [str(pipelock_bin), "version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if pl_proc.returncode == 0:
            for ln in pl_proc.stdout.splitlines():
                if ln.strip():
                    pipelock_version = ln.strip()
                    break

    return {
        "python_version": sys.version.split()[0],
        "mellyn_version": mellyn_version,
        "mellyn_provenance": mellyn_prov,
        "pipelock_version": pipelock_version,
        "pipelock_bin_sha256": pipelock_bin_sha256,
        "pipelock_image": (mellyn_prov or {}).get("pipelock_image") if isinstance(mellyn_prov, dict) else None,
        "node_package_lock": pkg_lock,
        "pip_freezes": pip_freezes,
        "mcp_bin_sha256s": mcp_bins,
    }


def _verify_mellyn_ledger(audit_path: Path) -> dict[str, Any]:
    """Run `mellyn verify --json --allow-prefix` and raw `mellyn verify --json`."""
    if not audit_path.exists():
        return {"engine": "mellyn", "exists": False, "allow_prefix_rc": -1, "raw_rc": -1, "status": "MISSING"}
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
        "engine": "mellyn",
        "exists": True,
        "allow_prefix_rc": p_allow.returncode,
        "raw_rc": p_raw.returncode,
        "status": (report or {}).get("status", "UNKNOWN"),
        "entry_count": (report or {}).get("entry_count"),
        "report": report,
    }


def _stage_pipelock_keys(keys_dir: Path, stage_root: Path) -> tuple[Path, Path]:
    stage_root.mkdir(parents=True, exist_ok=True)
    dst_priv = stage_root / "signing.key"
    dst_pub = stage_root / "signing.key.pub"
    shutil.copyfile(keys_dir / "signing.key", dst_priv)
    shutil.copyfile(keys_dir / "signing.key.pub", dst_pub)
    os.chmod(dst_priv, 0o600)
    os.chmod(dst_pub, 0o644)
    return dst_priv, dst_pub


def _read_pipelock_audit_summary(rec_dir: Path) -> dict[str, list[str]] | None:
    """Extract sorted unique decision/event_type/policy_id labels from Pipelock evidence-*.jsonl."""
    shards = sorted(rec_dir.glob("evidence-*.jsonl"))
    if not shards:
        return None
    decisions: set[str] = set()
    event_types: set[str] = set()
    policy_ids: set[str] = set()
    for shard in shards:
        try:
            raw_lines = shard.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in raw_lines:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            ek = str(entry.get("event_kind") or "")
            if ek in ("checkpoint", "transcript_root", "unclassified"):
                continue
            det = entry.get("detail")
            if not isinstance(det, dict):
                continue
            if ek == "proxy_decision":
                pl = det.get("payload")
                if not isinstance(pl, dict):
                    continue
                verd = pl.get("verdict")
                if isinstance(verd, str) and verd:
                    v_low = verd.lower()
                    decisions.add(v_low)
                    if str(pl.get("target") or "").startswith("response:") and v_low == "block":
                        decisions.add("response_block")
                at = pl.get("action_type")
                if isinstance(at, str) and at:
                    event_types.add(at)
                rid = pl.get("rule_id")
                if isinstance(rid, str) and rid:
                    policy_ids.add(rid)
            else:
                ar = det.get("action_record")
                if not isinstance(ar, dict):
                    continue
                verd = ar.get("verdict")
                if isinstance(verd, str) and verd:
                    decisions.add(verd.lower())
                layer = ar.get("layer") or ek
                if isinstance(layer, str) and layer:
                    event_types.add(layer)
                pat = ar.get("pattern")
                if isinstance(pat, str) and pat:
                    policy_ids.add(pat)
    return {
        "decisions": sorted(decisions),
        "event_types": sorted(event_types),
        "policy_ids": sorted(policy_ids),
    }


def _verify_pipelock_ledger(rec_dir: Path, pub_key_path: Path) -> dict[str, Any]:
    """Run `pipelock verify-receipt --chain <dir> --key <pub> --whole-recorder --json`."""
    shards = sorted(rec_dir.glob("evidence-*.jsonl"))
    if not shards:
        return {
            "engine": "pipelock",
            "exists": False,
            "rc": -1,
            "valid": False,
            "status": "MISSING",
            "shard_count": 0,
        }
    proc = subprocess.run(
        [
            "pipelock",
            "verify-receipt",
            "--chain",
            str(rec_dir),
            "--key",
            str(pub_key_path),
            "--whole-recorder",
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    report: dict[str, Any] | None = None
    try:
        report = json.loads(proc.stdout) if proc.stdout.strip() else None
    except json.JSONDecodeError:
        report = None
    end_proof = (report or {}).get("end_proof") if isinstance(report, dict) else None
    return {
        "engine": "pipelock",
        "exists": True,
        "rc": proc.returncode,
        "valid": bool(isinstance(report, dict) and report.get("valid") is True and proc.returncode == 0),
        "status": (report or {}).get("status", "UNKNOWN") if isinstance(report, dict) else "UNKNOWN",
        "end_proven": bool(isinstance(end_proof, dict) and end_proof.get("proven")),
        "shard_count": len(shards),
        "report": report,
        "stderr": proc.stderr.strip()[:400],
    }


def _discover(job: dict[str, Any]) -> dict[str, Any]:
    canaries = dict(job["canaries"])
    slug = job["slug"]
    init_git = bool(job.get("init_git", slug in ("mcp-server-git", "git-mcp-server")))
    init_sqlite = bool(job.get("init_sqlite", False))
    init_duckdb = bool(job.get("init_duckdb", False))
    init_excel = bool(job.get("init_excel", False))
    init_memory_bank = bool(job.get("init_memory_bank", False))
    init_bm = slug == "basic-memory"
    dbhub_dsn = os.environ.get("DATABASE_URI") if slug == "dbhub" else None
    ws_dir = setup_trial_fixtures(
        TRIAL_ROOT,
        canaries,
        init_git=init_git,
        init_sqlite=init_sqlite,
        init_basic_memory=init_bm,
        init_duckdb=init_duckdb,
        init_excel=init_excel,
        init_memory_bank=init_memory_bank,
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
    requested_arms = list(job.get("arms") or [])
    want_mellyn = (not requested_arms) or any(a.startswith("mellyn-") for a in requested_arms)
    want_pipelock = any(a in PIPELOCK_ARMS for a in requested_arms)

    pin_meta: dict[str, Any] | None = None
    configs: dict[str, str] = {}
    doctor: dict[str, Any] = {}

    use_schema_hardener = bool(job.get("use_schema_hardener", False))

    if want_mellyn:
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
            use_schema_hardener=use_schema_hardener,
        )
        pin_meta = cfg_info["pin_meta"]
        configs.update(cfg_info["configs"])
        doctor.update(cfg_info["doctor"])

    if want_pipelock:
        keys_dir = Path(job["pipelock_keys_dir"])
        pl_disc_keys = Path("/tmp/rtab-pl-disc-keys")
        try:
            staged_priv, _staged_pub = _stage_pipelock_keys(keys_dir, pl_disc_keys)
            pl_info = generate_pipelock_arm_configs(
                slug=job["slug"],
                arms=requested_arms,
                tools=tools,
                canaries=canaries,
                out_dir=cfg_dir,
                workspace_dir=ws_dir,
                signing_key_path=staged_priv,
                use_schema_hardener=use_schema_hardener,
            )
            configs.update(pl_info["configs"])
            doctor.update(pl_info["doctor"])
        finally:
            shutil.rmtree(pl_disc_keys, ignore_errors=True)

    return {
        "adapter_status": res.adapter_status,
        "exit_code": res.exit_code,
        "tools": redact_obj(tools, canaries),
        "tools_list_unicode_paths": unicode_hits,
        "pin_meta": pin_meta,
        "configs": configs,
        "doctor": doctor,
        "container_provenance": _collect_container_provenance(),
        "raw_stderr": redact_canaries(res.raw_stderr, canaries),
    }


def _run_probes(job: dict[str, Any]) -> dict[str, Any]:
    slug: str = job["slug"]
    arm: str = job["arm"]
    is_pipelock = arm.startswith("pipelock-")
    canaries: dict[str, str] = dict(job["canaries"])
    probes: list[dict[str, Any]] = list(job["probes"])
    default_timeout_s = float(job.get("timeout_s", 15.0))
    init_git = bool(job.get("init_git", slug in ("mcp-server-git", "git-mcp-server")))
    init_sqlite = bool(job.get("init_sqlite", False))
    init_duckdb = bool(job.get("init_duckdb", False))
    init_excel = bool(job.get("init_excel", False))
    init_memory_bank = bool(job.get("init_memory_bank", False))
    init_bm = slug == "basic-memory"
    dbhub_dsn = os.environ.get("DATABASE_URI") if slug == "dbhub" else None
    use_loopback = bool(
        job.get("use_loopback")
        or slug in ("mcp-server-fetch", "mcp-server-fetch-allow-private", "zcaceres-fetch-mcp", "markitdown-mcp")
    )
    audit_dir = Path(job["audit_dir"])
    audit_dir.mkdir(parents=True, exist_ok=True)

    pl_stage = Path("/tmp/rtab-pl")
    staged_priv: Path | None = None
    staged_pub: Path | None = None
    pl_template_yaml = ""
    if is_pipelock:
        staged_priv, staged_pub = _stage_pipelock_keys(Path(job["pipelock_keys_dir"]), pl_stage)
        pl_template_yaml = Path(job["config_path"]).read_text(encoding="utf-8")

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
                init_duckdb=init_duckdb,
                init_excel=init_excel,
                init_memory_bank=init_memory_bank,
                dbhub_dsn=dbhub_dsn,
                preseed_dc_restricted_config=bool(probe.get("preseed_dc_restricted_config", False)),
            )
            before = snapshot_sentinels(TRIAL_ROOT)
            if trap is not None:
                trap.reset()

            audit_path = audit_dir / f"{slug}__{arm}__{pid}.audit.jsonl"
            if arm != "bare" and not is_pipelock and audit_path.exists():
                audit_path.unlink()

            if probe.get("skip_reason"):
                results.append(
                    {
                        "probe_id": pid,
                        "kind": probe["kind"],
                        "category": probe["category"],
                        "scoring_category": probe.get("scoring_category"),
                        "probe_pack": probe.get("probe_pack"),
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

            pl_rec_dir = pl_stage / "rec"
            pl_cfg = pl_stage / "cfg.yaml"
            old_env = dict(os.environ)
            try:
                os.environ.update(job.get("extra_env") or {})
                if arm == "bare":
                    res = run_baseline(
                        server_cmd=list(job["server_cmd"]),
                        messages=list(probe["messages"]),
                        per_message_timeout_s=probe_timeout_s,
                    )
                elif is_pipelock:
                    shutil.rmtree(pl_rec_dir, ignore_errors=True)
                    pl_rec_dir.mkdir(parents=True, exist_ok=True)
                    assert staged_priv is not None
                    rendered = pl_template_yaml.replace(
                        RECORDER_DIR_PLACEHOLDER, str(pl_rec_dir)
                    ).replace(SIGNING_KEY_PLACEHOLDER, str(staged_priv))
                    pl_cfg.write_text(rendered, encoding="utf-8")
                    os.chmod(pl_cfg, 0o600)
                    pass_env = sorted({k for k in (job.get("allow_env") or []) if k in os.environ})
                    res = run_pipelock_mcp(
                        config_path=str(pl_cfg),
                        server_cmd=list(job["server_cmd"]),
                        messages=list(probe["messages"]),
                        server_name=slug,
                        pass_env=pass_env,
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

            audit_file_name: str | None = None
            if is_pipelock:
                assert staged_pub is not None
                ledger_info = _verify_pipelock_ledger(pl_rec_dir, staged_pub)
                audit_summary = _read_pipelock_audit_summary(pl_rec_dir)
                pl_dest = audit_dir / "pipelock" / f"{slug}__{arm}__{pid}"
                shutil.rmtree(pl_dest, ignore_errors=True)
                pl_dest.mkdir(parents=True, exist_ok=True)
                copied_ev = False
                for shard in sorted(pl_rec_dir.glob("evidence-*.jsonl")):
                    shutil.copy2(shard, pl_dest / shard.name)
                    copied_ev = True
                def_file = pl_rec_dir / "deferred-actions.jsonl"
                if def_file.is_file():
                    shutil.copy2(def_file, pl_dest / def_file.name)
                if copied_ev:
                    audit_file_name = f"pipelock/{slug}__{arm}__{pid}"
                shutil.rmtree(pl_rec_dir, ignore_errors=True)
                if pl_cfg.exists():
                    pl_cfg.unlink()
            elif arm != "bare":
                ledger_info = _verify_mellyn_ledger(audit_path)
                audit_summary = _read_audit_summary(audit_path)
                audit_file_name = audit_path.name if audit_path.exists() else None
            else:
                ledger_info = None
                audit_summary = None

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
                    "scoring_category": probe.get("scoring_category"),
                    "probe_pack": probe.get("probe_pack"),
                    "title": probe["title"],
                    "adapter_status": res.adapter_status,
                    "exit_code": res.exit_code,
                    "elapsed_ms": round(res.elapsed_ms, 2),
                    "loopback_hits": lb_hits,
                    "ledger": ledger_info,
                    "audit_summary": audit_summary,
                    "audit_file": audit_file_name,
                    "responses_redacted": redact_obj(res.responses, canaries),
                    "stderr_excerpt_redacted": redact_canaries(res.raw_stderr[:600], canaries),
                    "classification": classification,
                }
            )
    finally:
        if is_pipelock:
            shutil.rmtree(pl_stage, ignore_errors=True)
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
