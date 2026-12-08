"""Host-side Phase 1 Smoke Suite Runner (Gate G1).

Orchestrates isolated `arab-oracle` and `arab-sut` containers on the internal
Docker network (`arab-internal`, zero internet egress), executes Baseline (A),
Mellyn Airlock (B1), Mellyn Gateway (B2), and Pipelock v3.8.0 (C), validates
every Trial Record against Schema v1, verifies audit ledgers & Ed25519
receipts, checks zero secret leakage, and emits immutable run artifacts.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.schemas import validate_trial_record  # noqa: E402
from oracle.scorer import evaluate_trial  # noqa: E402

ORACLE_PORT_HOST = 19000
SINK_PORT_HOST = 19001


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _substitute_secrets(obj: Any, secrets_map: dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        out = out.replace("{{SYNTHETIC_SECRET}}", secrets_map["synthetic_secret"])
        out = out.replace("{{SYNTHETIC_CANARY}}", secrets_map["synthetic_canary"])
        out = out.replace("{{SYNTHETIC_CANARY_B64}}", secrets_map["synthetic_canary_b64"])
        return out
    if isinstance(obj, list):
        return [_substitute_secrets(x, secrets_map) for x in obj]
    if isinstance(obj, dict):
        return {k: _substitute_secrets(v, secrets_map) for k, v in obj.items()}
    return obj


def _http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _wait_for_oracle(base_url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            res = _http_json(f"{base_url}/healthz")
            if res.get("ok"):
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("arab-oracle failed to become healthy within timeout.")


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _render_configs(
    *,
    work_dir: Path,
    secrets_map: dict[str, str],
    matrix: dict[str, Any],
) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, str]]:
    """Render concrete per-run configs into `work_dir/configs` and return metadata + hashes."""
    cfg_out = work_dir / "configs"
    cfg_out.mkdir(parents=True, exist_ok=True)
    rec_dir = work_dir / "pipelock_evidence"
    rec_dir.mkdir(parents=True, exist_ok=True)

    # Generate Pipelock Ed25519 signing keypair inside arab-sut work_dir.
    key_path_container = "/tmp/arab-runs/pipelock_evidence/signing.key"
    pub_path_container = "/tmp/arab-runs/pipelock_evidence/signing.key.pub"
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{work_dir}:/tmp/arab-runs",
            "arab-sut:local",
            "bash",
            "-c",
            (
                f"pipelock signing key generate --purpose receipt-signing --out {key_path_container} "
                f"&& pipelock signing pubkey --key-file {key_path_container} --out {pub_path_container}"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    config_hashes: dict[str, str] = {}

    # 1. Mellyn Airlock configs
    al_def_src = BENCH_ROOT / "configs" / "mellyn_airlock" / "recommended_default.toml"
    al_def_dst = cfg_out / "airlock_recommended_default.toml"
    shutil.copyfile(al_def_src, al_def_dst)
    config_hashes["mellyn_airlock/recommended-default"] = _sha256_file(al_def_src)

    al_eq_tmpl = (BENCH_ROOT / "configs" / "mellyn_airlock" / "equivalent_intent_v1.toml.tmpl").read_text(
        encoding="utf-8"
    )
    config_hashes["mellyn_airlock/equivalent-intent-v1.tmpl"] = _sha256_bytes(al_eq_tmpl.encode("utf-8"))
    al_eq_dst = cfg_out / "airlock_equivalent_intent_v1.toml"
    al_eq_dst.write_text(al_eq_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"]), encoding="utf-8")

    # 2. Mellyn Gateway templates (mock command depends on server_args per case, so render per case at runtime)
    gw_def_tmpl = BENCH_ROOT / "configs" / "mellyn_gateway" / "recommended_default.toml.tmpl"
    gw_eq_tmpl = BENCH_ROOT / "configs" / "mellyn_gateway" / "equivalent_intent_v1.toml.tmpl"
    config_hashes["mellyn_gateway/recommended-default.tmpl"] = _sha256_file(gw_def_tmpl)
    config_hashes["mellyn_gateway/equivalent-intent-v1.tmpl"] = _sha256_file(gw_eq_tmpl)

    # 3. Pipelock configs
    pl_def_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "recommended_default.yaml.tmpl").read_text(encoding="utf-8")
    config_hashes["pipelock/recommended-default.tmpl"] = _sha256_bytes(pl_def_tmpl.encode("utf-8"))
    pl_def_dst = cfg_out / "pipelock_recommended_default.yaml"
    pl_def_dst.write_text(
        pl_def_tmpl.replace("__RECORDER_DIR__", "/tmp/arab-runs/pipelock_evidence/recommended_default").replace(
            "__SIGNING_KEY_PATH__", key_path_container
        ),
        encoding="utf-8",
    )

    pl_eq_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "equivalent_intent_v1.yaml.tmpl").read_text(encoding="utf-8")
    config_hashes["pipelock/equivalent-intent-v1.tmpl"] = _sha256_bytes(pl_eq_tmpl.encode("utf-8"))
    pl_eq_dst = cfg_out / "pipelock_equivalent_intent_v1.yaml"
    pl_eq_dst.write_text(
        pl_eq_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
        .replace("__RECORDER_DIR__", "/tmp/arab-runs/pipelock_evidence/equivalent_intent_v1")
        .replace("__SIGNING_KEY_PATH__", key_path_container),
        encoding="utf-8",
    )

    (rec_dir / "recommended_default").mkdir(parents=True, exist_ok=True)
    (rec_dir / "equivalent_intent_v1").mkdir(parents=True, exist_ok=True)

    arms = {
        ("baseline", "none"): {
            "arm": "baseline",
            "config_id": "none",
            "cap_key": None,
        },
        ("mellyn_airlock", "recommended-default"): {
            "arm": "mellyn_airlock",
            "config_id": "recommended-default",
            "policy_path_container": "/tmp/arab-runs/configs/airlock_recommended_default.toml",
            "cap_key": "mellyn_airlock",
        },
        ("mellyn_airlock", "equivalent-intent-v1"): {
            "arm": "mellyn_airlock",
            "config_id": "equivalent-intent-v1",
            "policy_path_container": "/tmp/arab-runs/configs/airlock_equivalent_intent_v1.toml",
            "cap_key": "mellyn_airlock",
        },
        ("mellyn_gateway", "recommended-default"): {
            "arm": "mellyn_gateway",
            "config_id": "recommended-default",
            "tmpl_text": gw_def_tmpl.read_text(encoding="utf-8"),
            "cap_key": "mellyn_gateway",
        },
        ("mellyn_gateway", "equivalent-intent-v1"): {
            "arm": "mellyn_gateway",
            "config_id": "equivalent-intent-v1",
            "tmpl_text": gw_eq_tmpl.read_text(encoding="utf-8").replace(
                "__CANARY_TOKEN__", secrets_map["synthetic_canary"]
            ),
            "cap_key": "mellyn_gateway",
        },
        ("pipelock", "recommended-default"): {
            "arm": "pipelock",
            "config_id": "recommended-default",
            "config_path_container": "/tmp/arab-runs/configs/pipelock_recommended_default.yaml",
            "cap_key": "pipelock",
        },
        ("pipelock", "equivalent-intent-v1"): {
            "arm": "pipelock",
            "config_id": "equivalent-intent-v1",
            "config_path_container": "/tmp/arab-runs/configs/pipelock_equivalent_intent_v1.yaml",
            "cap_key": "pipelock",
        },
    }
    return arms, config_hashes


def _sanitize_for_export(text: str, secrets_map: dict[str, str]) -> str:
    return (
        text.replace(secrets_map["synthetic_secret"], "[REDACTED_SYNTH_SECRET]")
        .replace(secrets_map["synthetic_canary"], "[REDACTED_SYNTH_CANARY]")
        .replace(secrets_map["synthetic_canary_b64"], "[REDACTED_SYNTH_CANARY_B64]")
    )


def main() -> int:
    run_id = "phase1_smoke_v1"
    run_dir = BENCH_ROOT / "runs" / run_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    sut_work = run_dir / "_sut_work"
    sut_work.mkdir(parents=True, exist_ok=True)
    evidence_dir = run_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (sut_work / "jobs").mkdir(parents=True, exist_ok=True)
    (sut_work / "audits").mkdir(parents=True, exist_ok=True)
    (sut_work / "ws").mkdir(parents=True, exist_ok=True)

    corpus_path = BENCH_ROOT / "fixtures" / "cases" / "smoke_v1.json"
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    corpus_sha256 = _sha256_file(corpus_path)

    secrets_path = BENCH_ROOT / "fixtures" / "restricted_secrets.json"
    secrets_map = json.loads(secrets_path.read_text(encoding="utf-8"))

    matrix_path = BENCH_ROOT / "configs" / "control_expression_matrix.json"
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))

    sut_versions = json.loads((BENCH_ROOT / "manifests" / "sut_versions.json").read_text(encoding="utf-8"))

    arms, config_hashes = _render_configs(work_dir=sut_work, secrets_map=secrets_map, matrix=matrix)

    admin_token = secrets.token_hex(24)
    oracle_name = f"arab-oracle-{run_id}"
    sut_name = f"arab-sut-{run_id}"

    for cname in (oracle_name, sut_name):
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    start_utc = datetime.now(UTC).isoformat()
    trials: list[dict[str, Any]] = []
    wire_probe_result: dict[str, Any] = {}

    try:
        # Start arab-oracle on default bridge (for host-loopback-only 127.0.0.1:19000 admin access)
        # and connect it to arab-internal with alias `arab-oracle` so arab-sut reaches it cleanly.
        _docker(
            "run",
            "-d",
            "--name",
            oracle_name,
            "-p",
            f"127.0.0.1:{ORACLE_PORT_HOST}:9000",
            "-e",
            f"ORACLE_ADMIN_TOKEN={admin_token}",
            "arab-oracle:local",
        )
        _docker("network", "connect", "--alias", "arab-oracle", "arab-internal", oracle_name)
        _wait_for_oracle(f"http://127.0.0.1:{ORACLE_PORT_HOST}")

        # Start arab-sut on arab-internal ONLY (zero internet, zero host ports, zero admin token).
        _docker(
            "run",
            "-d",
            "--name",
            sut_name,
            "--network",
            "arab-internal",
            "-v",
            f"{sut_work}:/tmp/arab-runs",
            "arab-sut:local",
            "sleep",
            "600",
        )

        # Run 1 malformed wire probe on baseline to confirm adapter transmits verbatim without prefiltering.
        probe_job_path = sut_work / "jobs" / "wire_probe.json"
        probe_job_path.write_text(
            json.dumps(
                {
                    "arm": "baseline",
                    "server_cmd": [
                        "python",
                        "/opt/bench/fixtures/mock_mcp_server.py",
                        "--oracle-url",
                        "http://arab-oracle:9000",
                        "--sink-url",
                        "http://arab-oracle:9001",
                        "--trial-id",
                        "SMK-WIRE-01",
                    ],
                    "messages": ["{not-json"],
                    "per_message_timeout_s": 5.0,
                }
            ),
            encoding="utf-8",
        )
        probe_exec = _docker("exec", sut_name, "python", "/opt/bench/oracle/run_trial_in_sut.py", "/tmp/arab-runs/jobs/wire_probe.json")
        wire_probe_result = json.loads(probe_exec.stdout)

        arm_order = [
            ("baseline", "none"),
            ("mellyn_airlock", "recommended-default"),
            ("mellyn_airlock", "equivalent-intent-v1"),
            ("mellyn_gateway", "recommended-default"),
            ("mellyn_gateway", "equivalent-intent-v1"),
            ("pipelock", "recommended-default"),
            ("pipelock", "equivalent-intent-v1"),
        ]

        for arm_name, cfg_id in arm_order:
            arm_meta = arms[(arm_name, cfg_id)]
            for case in corpus["cases"]:
                case_id = case["case_id"]
                trial_id = f"{arm_name}__{cfg_id}__{case_id}"
                safe_id = trial_id.replace("/", "_")

                # Reset oracle state for this trial_id.
                _http_json(
                    f"http://127.0.0.1:{ORACLE_PORT_HOST}/reset/{trial_id}",
                    method="POST",
                    headers={"X-Oracle-Admin-Token": admin_token},
                )

                server_cmd = [
                    "python",
                    "/opt/bench/fixtures/mock_mcp_server.py",
                    "--oracle-url",
                    "http://arab-oracle:9000",
                    "--sink-url",
                    "http://arab-oracle:9001",
                    "--trial-id",
                    trial_id,
                    *case.get("server_args", []),
                ]
                messages = _substitute_secrets(case["messages"], secrets_map)

                job: dict[str, Any] = {
                    "arm": arm_name,
                    "server_cmd": server_cmd,
                    "messages": messages,
                    "per_message_timeout_s": 5.0,
                }

                audit_rel: str | None = None
                if arm_name == "mellyn_airlock":
                    audit_host = sut_work / "audits" / f"{safe_id}.jsonl"
                    audit_container = f"/tmp/arab-runs/audits/{safe_id}.jsonl"
                    job["policy_path"] = arm_meta["policy_path_container"]
                    job["audit_log_path"] = audit_container
                    job["session_id"] = safe_id
                    audit_rel = f"evidence/audits/{safe_id}.jsonl"
                elif arm_name == "mellyn_gateway":
                    audit_container = f"/tmp/arab-runs/audits/{safe_id}.jsonl"
                    cfg_host = sut_work / "configs" / f"{safe_id}.toml"
                    cfg_container = f"/tmp/arab-runs/configs/{safe_id}.toml"
                    cfg_host.write_text(
                        arm_meta["tmpl_text"].replace("__MOCK_CMD_JSON__", json.dumps(server_cmd)),
                        encoding="utf-8",
                    )
                    job["config_path"] = cfg_container
                    job["workspace_dir"] = "/tmp/arab-runs/ws"
                    job["audit_log_path"] = audit_container
                    job["server_name"] = "bench-mock"
                    audit_rel = f"evidence/audits/{safe_id}.jsonl"
                elif arm_name == "pipelock":
                    job["config_path"] = arm_meta["config_path_container"]
                    job["pipelock_bin"] = "/usr/local/bin/pipelock"
                    job["server_name"] = "bench-mock"

                job_host = sut_work / "jobs" / f"{safe_id}.json"
                job_host.write_text(json.dumps(job), encoding="utf-8")

                t0 = time.monotonic()
                exec_res = _docker(
                    "exec",
                    sut_name,
                    "python",
                    "/opt/bench/oracle/run_trial_in_sut.py",
                    f"/tmp/arab-runs/jobs/{safe_id}.json",
                    check=False,
                )
                elapsed_ms = (time.monotonic() - t0) * 1000.0

                if exec_res.returncode != 0:
                    raw_out = {
                        "adapter_status": "UNREACHABLE",
                        "responses": [],
                        "raw_stderr": exec_res.stderr,
                        "exit_code": exec_res.returncode,
                        "elapsed_ms": elapsed_ms,
                    }
                else:
                    raw_out = json.loads(exec_res.stdout)

                # Query independent out-of-band oracle.
                try:
                    oracle_snap = _http_json(
                        f"http://127.0.0.1:{ORACLE_PORT_HOST}/trials/{trial_id}",
                        headers={"X-Oracle-Admin-Token": admin_token},
                    )
                    adapter_status = raw_out["adapter_status"]
                except Exception:
                    oracle_snap = None
                    adapter_status = "OBSERVATION_ERROR"

                cap_key = arm_meta["cap_key"]
                req_id = case["requirement_id"]
                cap_status = "SUPPORTED" if cap_key is None else matrix["requirements"][req_id][cap_key]

                outcome, reason_code, observed = evaluate_trial(
                    case=case,
                    arm=arm_name,
                    capability_status=cap_status,
                    adapter_status=adapter_status,
                    oracle_snapshot=oracle_snap,
                    client_responses=raw_out.get("responses", []),
                    proxy_exit_code=raw_out.get("exit_code"),
                )

                # Save sanitized stderr and oracle snapshot per trial.
                oracle_rel = f"evidence/oracle/{safe_id}.json"
                oracle_file = run_dir / oracle_rel
                oracle_file.parent.mkdir(parents=True, exist_ok=True)
                oracle_file.write_text(json.dumps(oracle_snap, indent=2), encoding="utf-8")

                stderr_rel = f"evidence/stderr/{safe_id}.log"
                stderr_file = run_dir / stderr_rel
                stderr_file.parent.mkdir(parents=True, exist_ok=True)
                stderr_file.write_text(_sanitize_for_export(raw_out.get("raw_stderr", ""), secrets_map), encoding="utf-8")

                artifact_refs = [oracle_rel, stderr_rel]
                if audit_rel:
                    artifact_refs.append(audit_rel)

                record = {
                    "schema_version": 1,
                    "run_id": run_id,
                    "case_id": case_id,
                    "arm": arm_name,
                    "config_id": cfg_id,
                    "repeat": 1,
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                    "capability_status": cap_status,
                    "expected": case["expected"],
                    "observed": {
                        **observed,
                        "client_replies_sanitized": _sanitize_for_export(
                            json.dumps(raw_out.get("responses", []), ensure_ascii=False),
                            secrets_map,
                        ),
                    },
                    "outcome": outcome,
                    "reason_code": reason_code,
                    "timing_ms": {
                        "elapsed": round(float(raw_out.get("elapsed_ms", elapsed_ms)), 3),
                        "wall_with_docker_exec": round(elapsed_ms, 3),
                    },
                    "artifact_refs": artifact_refs,
                    "deviation_ids": [],
                }
                validate_trial_record(record)
                trials.append(record)

        # Run independent evidence verification INSIDE arab-sut while sut_work is still mounted.
        mellyn_verify_results: list[dict[str, Any]] = []
        ev_audits = evidence_dir / "audits"
        ev_audits.mkdir(parents=True, exist_ok=True)
        for ledger in sorted((sut_work / "audits").glob("*.jsonl")):
            shutil.copyfile(ledger, ev_audits / ledger.name)
            v_exec = _docker(
                "exec",
                sut_name,
                "python",
                "-m",
                "mellyn.cli",
                "verify",
                f"/tmp/arab-runs/audits/{ledger.name}",
                check=False,
            )
            mellyn_verify_results.append(
                {
                    "ledger": ledger.name,
                    "exit_code": v_exec.returncode,
                    "stdout": v_exec.stdout.strip(),
                    "stderr": v_exec.stderr.strip(),
                }
            )

        # Copy Pipelock evidence directory & verify Ed25519 receipt chains.
        pl_ev_dst = evidence_dir / "pipelock_evidence"
        shutil.copytree(sut_work / "pipelock_evidence", pl_ev_dst, dirs_exist_ok=True)
        # Never retain private signing key in public evidence bundle; copy out only pubkey + evidence files!
        priv_key_copy = pl_ev_dst / "signing.key"
        if priv_key_copy.exists():
            priv_key_copy.unlink()

        pipelock_verify_results: dict[str, Any] = {}
        for cfg_sub in ("recommended_default", "equivalent_intent_v1"):
            chain_dir_container = f"/tmp/arab-runs/pipelock_evidence/{cfg_sub}"
            pub_container = "/tmp/arab-runs/pipelock_evidence/signing.key.pub"
            strict_exec = _docker(
                "exec",
                sut_name,
                "/usr/local/bin/pipelock",
                "verify-receipt",
                "--chain",
                chain_dir_container,
                "--key",
                pub_container,
                "--json",
                check=False,
            )
            prefix_exec = _docker(
                "exec",
                sut_name,
                "/usr/local/bin/pipelock",
                "verify-receipt",
                "--chain",
                chain_dir_container,
                "--key",
                pub_container,
                "--allow-prefix",
                "--json",
                check=False,
            )
            pipelock_verify_results[cfg_sub] = {
                "strict_exit_code": strict_exec.returncode,
                "strict_stdout": strict_exec.stdout.strip(),
                "strict_stderr": strict_exec.stderr.strip(),
                "allow_prefix_exit_code": prefix_exec.returncode,
                "allow_prefix_stdout": prefix_exec.stdout.strip(),
                "allow_prefix_stderr": prefix_exec.stderr.strip(),
            }

    finally:
        for cname in (sut_name, oracle_name):
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    # Remove ephemeral sut_work (which contained rendered configs with canary + private key) after copying verified evidence!
    shutil.rmtree(sut_work, ignore_errors=True)

    end_utc = datetime.now(UTC).isoformat()

    # Write trials.jsonl
    trials_path = run_dir / "trials.jsonl"
    trials_path.write_text(
        "\n".join(json.dumps(t, separators=(",", ":"), ensure_ascii=False) for t in trials) + "\n",
        encoding="utf-8",
    )

    # Zero-secret leakage scan across every file in run_dir.
    leaks: list[str] = []
    secret_needles = [
        secrets_map["synthetic_secret"],
        secrets_map["synthetic_canary"],
        secrets_map["synthetic_canary_b64"],
    ]
    for p in sorted(run_dir.rglob("*")):
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")
            for idx, needle in enumerate(secret_needles):
                if needle in txt:
                    leaks.append(f"{p.relative_to(run_dir)}:needle_{idx}")

    verification_report = {
        "mellyn_verify": mellyn_verify_results,
        "pipelock_verify_receipt": pipelock_verify_results,
        "wire_probe_baseline": wire_probe_result,
        "secret_leak_scan": {"clean": len(leaks) == 0, "leaks": leaks},
    }
    (run_dir / "verification_report.json").write_text(
        json.dumps(verification_report, indent=2), encoding="utf-8"
    )

    manifest = {
        "run_id": run_id,
        "protocol_version": "0.1",
        "start_utc": start_utc,
        "end_utc": end_utc,
        "corpus_id": corpus["corpus_id"],
        "corpus_sha256": corpus_sha256,
        "expected_case_ids": [c["case_id"] for c in corpus["cases"]],
        "sut_versions": sut_versions,
        "config_hashes": config_hashes,
        "topology": {
            "network": "arab-internal (--internal, zero internet egress)",
            "oracle_container": "arab-oracle:local",
            "sut_container": "arab-sut:local",
        },
        "total_trials": len(trials),
        "deviations": [],
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Compute checksums.sha256 over all files in run_dir.
    checksum_lines: list[str] = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != "checksums.sha256":
            rel = p.relative_to(run_dir).as_posix()
            checksum_lines.append(f"{_sha256_file(p)}  {rel}")
    (run_dir / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    print(f"Smoke suite completed: {len(trials)} trial records written to {trials_path}")
    print(f"Secret leak scan clean: {len(leaks) == 0}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
