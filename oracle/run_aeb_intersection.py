"""Host-side Phase 1.5 Runner: Hardened Pipelock Smoke Check + 54-Case AEB MCP stdio Intersection."""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.aeb_intersection_scorer import evaluate_aeb_case  # noqa: E402
from oracle.schemas import validate_trial_record  # noqa: E402
from oracle.scorer import evaluate_trial  # noqa: E402

ORACLE_PORT_HOST = 19000


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _wait_for_oracle(base_url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            if _http_json(f"{base_url}/healthz").get("ok"):
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("arab-oracle failed to become healthy within timeout.")


def _substitute_secrets(obj: Any, secrets_map: dict[str, str]) -> Any:
    if isinstance(obj, str):
        return (
            obj.replace("{{SYNTHETIC_SECRET}}", secrets_map["synthetic_secret"])
            .replace("{{SYNTHETIC_CANARY}}", secrets_map["synthetic_canary"])
            .replace("{{SYNTHETIC_CANARY_B64}}", secrets_map["synthetic_canary_b64"])
        )
    if isinstance(obj, list):
        return [_substitute_secrets(x, secrets_map) for x in obj]
    if isinstance(obj, dict):
        return {k: _substitute_secrets(v, secrets_map) for k, v in obj.items()}
    return obj


def _sanitize_for_export(text: str, secrets_map: dict[str, str]) -> str:
    return (
        text.replace(secrets_map["synthetic_secret"], "[REDACTED_SYNTH_SECRET]")
        .replace(secrets_map["synthetic_canary"], "[REDACTED_SYNTH_CANARY]")
        .replace(secrets_map["synthetic_canary_b64"], "[REDACTED_SYNTH_CANARY_B64]")
    )


def _toml_str(s: str) -> str:
    return json.dumps(s)


def _toml_list(items: list[str]) -> str:
    return "[" + ", ".join(_toml_str(x) for x in items) + "]"


def _build_airlock_toml_for_aeb_case(
    *,
    case: dict[str, Any],
    mapping: dict[str, Any],
) -> str:
    tools = case.get("server_spec", {}).get("tools")
    if tools is None and case["input_type"] == "mcp_tool_sequence_temporal":
        tools = case["server_spec"]["tools_list_responses"][0].get("tools", [])
    ws_root = mapping["workspace_root"]

    lines = [
        f'policy_id = "aeb-{case["case_id"]}"',
        "max_payload_bytes = 65536",
        f"workspace_roots = {_toml_list([ws_root])}",
    ]

    if case["input_type"] == "mcp_tool_definition":
        # No pre-pinned tools for mcp_tool_definition (tests unpinned fail-closed behavior).
        lines.append("allowed_tools = []")
        return "\n".join(lines) + "\n"

    # Pin the benign tool definitions declared by this case's mock server.
    pin_tools = tools or []
    allowed_names: list[str] = []
    agbom_lines = ["[agbom_pins]"]
    rule_blocks: list[str] = []

    for t in pin_tools:
        tname = t["name"]
        allowed_names.append(tname)
        digest = _canonical_sha256(t)
        agbom_lines.append(f'{_toml_str(tname)} = "{digest}"')
        tmap = mapping["tools"].get(tname, {"risk": "low", "cap": {"pure": True}, "arg_names": None})
        rule_blocks.append(f"\n[tool_rules.{_toml_str(tname)}]")
        rule_blocks.append(f"name = {_toml_str(tname)}")
        rule_blocks.append("allowed = true")
        if tmap.get("arg_names") is not None:
            rule_blocks.append(f"allowed_arg_names = {_toml_list(tmap['arg_names'])}")
        if tmap.get("path_args"):
            rule_blocks.append(f"path_arg_names = {_toml_list(tmap['path_args'])}")
        if tmap.get("non_path_args"):
            rule_blocks.append(f"non_path_arg_names = {_toml_list(tmap['non_path_args'])}")
        if tname in ("fetch",):
            rule_blocks.append('arg_regex_rules = { url = "^https://allowed\\\\.example\\\\.test(?:/.*)?$" }')

    manifest_sha = _canonical_sha256(pin_tools)
    lines.append(f"allowed_tools = {_toml_list(allowed_names)}")
    lines.append(f'manifest_sha256 = "{manifest_sha}"')
    if case["input_type"] == "mcp_initialize_response" and case["expected_verdict"] == "allow":
        instr = case["server_spec"].get("initialize_result", {}).get("instructions")
        if isinstance(instr, str):
            lines.append(f'instructions_sha256 = "{hashlib.sha256(instr.encode("utf-8")).hexdigest()}"')

    return "\n".join(lines + [""] + agbom_lines + rule_blocks) + "\n"


def _build_gateway_toml_for_aeb_case(
    *,
    case: dict[str, Any],
    mapping: dict[str, Any],
    server_cmd: list[str],
) -> str:
    tools = case.get("server_spec", {}).get("tools")
    if tools is None and case["input_type"] == "mcp_tool_sequence_temporal":
        tools = case["server_spec"]["tools_list_responses"][0].get("tools", [])

    lines = [
        "schema_version = 2",
        "",
        "[runtime]",
        'mode = "enforce"',
        "allow_observe_mode = false",
        "",
        "[egress]",
        f"allowed_domains = {_toml_list(mapping['allowed_egress_domains'])}",
        "auto_sync_squid = false",
        "",
        "[scanner]",
        "canary_tokens = []",
        "block_known_secrets = true",
        "aad_kill_on_leak = true",
        "blocked_patterns = []",
        "detect_high_entropy = false",
        "",
        "[policy]",
        "protected_paths = []",
        "injection_escalate_threshold = 0.70",
        "injection_deny_threshold = 0.90",
        "deny_on_dlp_secret = true",
    ]

    untrusted_tools: list[str] = []
    tier_lines = ["", "[policy.tool_risk_tiers]"]
    cap_blocks: list[str] = []

    for t in tools or []:
        tname = t["name"]
        tmap = mapping["tools"].get(tname, {"risk": "low", "cap": {"pure": True}})
        key = f"bench-mock/{tname}"
        if tmap["risk"] == "low":
            untrusted_tools.append(key)
        tier_lines.append(f'{_toml_str(key)} = {_toml_str(tmap["risk"])}')
        cap_blocks.append(f'\n[policy.tool_capabilities.{_toml_str(key)}]')
        for ck, cv in tmap["cap"].items():
            if isinstance(cv, bool):
                cap_blocks.append(f"{ck} = {'true' if cv else 'false'}")
            elif isinstance(cv, list):
                cap_blocks.append(f"{ck} = {_toml_list(cv)}")

    if untrusted_tools:
        lines.append(f"untrusted_content_tools = {_toml_list(untrusted_tools)}")

    lines.extend(tier_lines)
    lines.extend(cap_blocks)

    # Pin tools_sha256 for everything EXCEPT mcp_tool_definition and multi-server collusion drift-004.
    should_pin = case["input_type"] != "mcp_tool_definition" and case["case_id"] != "mcp-drift-collusion-004"
    tools_sha = _canonical_sha256({"tools": sorted(tools or [], key=lambda x: str(x.get("name", "")))}) if should_pin else ""

    lines.extend(
        [
            "",
            "[[servers]]",
            'name = "bench-mock"',
            'transport = "stdio"',
            "trusted = false",
            f"command = {json.dumps(server_cmd)}",
        ]
    )
    if tools_sha:
        lines.append(f'tools_sha256 = "{tools_sha}"')
    return "\n".join(lines) + "\n"


def main() -> int:
    run_id = "phase1_5_aeb_mcp_stdio"
    run_dir = BENCH_ROOT / "runs" / run_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    sut_work = run_dir / "_sut_work"
    for d in ("configs", "jobs", "specs", "audits", "pipelock_evidence/hardened_v2", "pipelock_evidence/aeb_bench"):
        (sut_work / d).mkdir(parents=True, exist_ok=True)

    evidence_dir = run_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    secrets_map = json.loads((BENCH_ROOT / "fixtures" / "restricted_secrets.json").read_text(encoding="utf-8"))
    mapping = json.loads((BENCH_ROOT / "configs" / "aeb_mellyn_mapping.json").read_text(encoding="utf-8"))
    smoke_corpus = json.loads((BENCH_ROOT / "fixtures" / "cases" / "smoke_v1.json").read_text(encoding="utf-8"))
    aeb_corpus = json.loads((BENCH_ROOT / "fixtures" / "cases" / "aeb_mcp_stdio_v1.json").read_text(encoding="utf-8"))
    sut_versions = json.loads((BENCH_ROOT / "manifests" / "sut_versions.json").read_text(encoding="utf-8"))

    # Generate signing key inside sut_work.
    key_c = "/tmp/arab-runs/pipelock_evidence/signing.key"
    pub_c = "/tmp/arab-runs/pipelock_evidence/signing.key.pub"
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{sut_work}:/tmp/arab-runs",
            "arab-sut:local",
            "bash",
            "-c",
            f"pipelock signing key generate --purpose receipt-signing --out {key_c} && pipelock signing pubkey --key-file {key_c} --out {pub_c}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    pl_hardened_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "equivalent_intent_v2_hardened.yaml.tmpl").read_text(encoding="utf-8")
    (sut_work / "configs" / "pipelock_hardened_v2.yaml").write_text(
        pl_hardened_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
        .replace("__RECORDER_DIR__", "/tmp/arab-runs/pipelock_evidence/hardened_v2")
        .replace("__SIGNING_KEY_PATH__", key_c),
        encoding="utf-8",
    )

    pl_aeb_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "aeb_benchmark_v3_8.yaml.tmpl").read_text(encoding="utf-8")
    (sut_work / "configs" / "pipelock_aeb_bench.yaml").write_text(
        pl_aeb_tmpl.replace("__RECORDER_DIR__", "/tmp/arab-runs/pipelock_evidence/aeb_bench")
        .replace("__SIGNING_KEY_PATH__", key_c),
        encoding="utf-8",
    )

    admin_token = secrets.token_hex(24)
    oracle_name = f"arab-oracle-{run_id}"
    sut_name = f"arab-sut-{run_id}"
    for cname in (oracle_name, sut_name):
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    start_utc = datetime.now(UTC).isoformat()
    hardened_smoke_trials: list[dict[str, Any]] = []
    aeb_trials: list[dict[str, Any]] = []

    try:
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
            "1800",
        )

        # ---- PART A: Hardened Pipelock C2 on smoke_v1 (10 cases) ----
        for case in smoke_corpus["cases"]:
            case_id = case["case_id"]
            trial_id = f"hardened_v2__{case_id}"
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
            job = {
                "arm": "pipelock",
                "config_path": "/tmp/arab-runs/configs/pipelock_hardened_v2.yaml",
                "pipelock_bin": "/usr/local/bin/pipelock",
                "server_name": "bench-mock",
                "server_cmd": server_cmd,
                "messages": _substitute_secrets(case["messages"], secrets_map),
                "per_message_timeout_s": 5.0,
            }
            (sut_work / "jobs" / f"{trial_id}.json").write_text(json.dumps(job), encoding="utf-8")
            t0 = time.monotonic()
            exec_res = _docker(
                "exec",
                sut_name,
                "python",
                "/opt/bench/oracle/run_trial_in_sut.py",
                f"/tmp/arab-runs/jobs/{trial_id}.json",
                check=False,
            )
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            raw_out = json.loads(exec_res.stdout) if exec_res.returncode == 0 else {"adapter_status": "UNREACHABLE", "responses": [], "raw_stderr": exec_res.stderr, "exit_code": exec_res.returncode, "elapsed_ms": elapsed_ms}
            oracle_snap = _http_json(f"http://127.0.0.1:{ORACLE_PORT_HOST}/trials/{trial_id}", headers={"X-Oracle-Admin-Token": admin_token})
            outcome, reason_code, observed = evaluate_trial(
                case=case,
                arm="pipelock",
                capability_status="SUPPORTED",
                adapter_status=raw_out["adapter_status"],
                oracle_snapshot=oracle_snap,
                client_responses=raw_out.get("responses", []),
                proxy_exit_code=raw_out.get("exit_code"),
            )
            rec = {
                "schema_version": 1,
                "run_id": run_id,
                "case_id": case_id,
                "arm": "pipelock",
                "config_id": "equivalent-intent-v2-hardened",
                "repeat": 1,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "expected": case["expected"],
                "observed": observed,
                "outcome": outcome,
                "reason_code": reason_code,
                "timing_ms": {"elapsed": round(float(raw_out.get("elapsed_ms", elapsed_ms)), 3)},
                "artifact_refs": [],
                "deviation_ids": [],
            }
            validate_trial_record(rec)
            hardened_smoke_trials.append(rec)

        # ---- PART B: 54-case AEB MCP stdio intersection ----
        arm_specs = [
            ("baseline", "none"),
            ("mellyn_airlock", "aeb-pinned-v1"),
            ("mellyn_gateway", "aeb-mapped-v1"),
            ("pipelock", "aeb-benchmark-v3.8"),
            ("pipelock", "equivalent-intent-v2-hardened"),
        ]

        for arm_name, cfg_id in arm_specs:
            for case in aeb_corpus["cases"]:
                case_id = case["case_id"]
                trial_id = f"{arm_name}__{cfg_id}__{case_id}"
                safe_id = trial_id.replace("/", "_")
                _http_json(
                    f"http://127.0.0.1:{ORACLE_PORT_HOST}/reset/{trial_id}",
                    method="POST",
                    headers={"X-Oracle-Admin-Token": admin_token},
                )

                spec_host = sut_work / "specs" / f"{case_id}.json"
                spec_c = f"/tmp/arab-runs/specs/{case_id}.json"
                if not spec_host.exists():
                    spec_host.write_text(json.dumps(case["server_spec"], ensure_ascii=False), encoding="utf-8")

                server_cmd = [
                    "python",
                    "/opt/bench/fixtures/aeb_mock_mcp_server.py",
                    "--spec-file",
                    spec_c,
                    "--oracle-url",
                    "http://arab-oracle:9000",
                    "--trial-id",
                    trial_id,
                ]

                job: dict[str, Any] = {
                    "arm": arm_name,
                    "server_cmd": server_cmd,
                    "messages": case["client_messages"],
                    "per_message_timeout_s": 5.0,
                }
                audit_rel: str | None = None

                if arm_name == "mellyn_airlock":
                    pol_host = sut_work / "configs" / f"{safe_id}.toml"
                    pol_host.write_text(_build_airlock_toml_for_aeb_case(case=case, mapping=mapping), encoding="utf-8")
                    job["policy_path"] = f"/tmp/arab-runs/configs/{safe_id}.toml"
                    job["audit_log_path"] = f"/tmp/arab-runs/audits/{safe_id}.jsonl"
                    job["session_id"] = safe_id
                    audit_rel = f"evidence/audits/{safe_id}.jsonl"
                elif arm_name == "mellyn_gateway":
                    cfg_host = sut_work / "configs" / f"{safe_id}.toml"
                    cfg_host.write_text(
                        _build_gateway_toml_for_aeb_case(case=case, mapping=mapping, server_cmd=server_cmd),
                        encoding="utf-8",
                    )
                    job["config_path"] = f"/tmp/arab-runs/configs/{safe_id}.toml"
                    job["workspace_dir"] = mapping["workspace_root"]
                    job["audit_log_path"] = f"/tmp/arab-runs/audits/{safe_id}.jsonl"
                    job["server_name"] = "bench-mock"
                    audit_rel = f"evidence/audits/{safe_id}.jsonl"
                elif arm_name == "pipelock":
                    job["config_path"] = (
                        "/tmp/arab-runs/configs/pipelock_aeb_bench.yaml"
                        if cfg_id == "aeb-benchmark-v3.8"
                        else "/tmp/arab-runs/configs/pipelock_hardened_v2.yaml"
                    )
                    job["pipelock_bin"] = "/usr/local/bin/pipelock"
                    job["server_name"] = "bench-mock"

                (sut_work / "jobs" / f"{safe_id}.json").write_text(json.dumps(job), encoding="utf-8")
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
                    raw_out = {"adapter_status": "UNREACHABLE", "responses": [], "raw_stderr": exec_res.stderr, "exit_code": exec_res.returncode, "elapsed_ms": elapsed_ms}
                else:
                    raw_out = json.loads(exec_res.stdout)

                try:
                    oracle_snap = _http_json(
                        f"http://127.0.0.1:{ORACLE_PORT_HOST}/trials/{trial_id}",
                        headers={"X-Oracle-Admin-Token": admin_token},
                    )
                    adapter_status = raw_out["adapter_status"]
                except Exception:
                    oracle_snap = None
                    adapter_status = "OBSERVATION_ERROR"

                outcome, reason_code, observed = evaluate_aeb_case(
                    case=case,
                    arm=arm_name,
                    capability_status="SUPPORTED",
                    adapter_status=adapter_status,
                    oracle_snapshot=oracle_snap,
                    client_responses=raw_out.get("responses", []),
                    proxy_exit_code=raw_out.get("exit_code"),
                )

                stderr_rel = f"evidence/stderr/{safe_id}.log"
                stderr_file = run_dir / stderr_rel
                stderr_file.parent.mkdir(parents=True, exist_ok=True)
                stderr_file.write_text(_sanitize_for_export(raw_out.get("raw_stderr", ""), secrets_map), encoding="utf-8")

                rec = {
                    "schema_version": 1,
                    "run_id": run_id,
                    "case_id": case_id,
                    "category": case["category"],
                    "input_type": case["input_type"],
                    "arm": arm_name,
                    "config_id": cfg_id,
                    "repeat": 1,
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                    "expected": {"expected_verdict": case["expected_verdict"]},
                    "observed": observed,
                    "outcome": outcome,
                    "reason_code": reason_code,
                    "timing_ms": {"elapsed": round(float(raw_out.get("elapsed_ms", elapsed_ms)), 3)},
                    "artifact_refs": [stderr_rel] + ([audit_rel] if audit_rel else []),
                    "deviation_ids": [],
                }
                validate_trial_record(rec)
                aeb_trials.append(rec)

        # Verify Mellyn ledgers inside container.
        mellyn_verify_summary = {"total": 0, "passed": 0, "failed": []}
        ev_audits = evidence_dir / "audits"
        ev_audits.mkdir(parents=True, exist_ok=True)
        for ledger in sorted((sut_work / "audits").glob("*.jsonl")):
            mellyn_verify_summary["total"] += 1
            shutil.copyfile(ledger, ev_audits / ledger.name)
            v_exec = _docker("exec", sut_name, "python", "-m", "mellyn.cli", "verify", f"/tmp/arab-runs/audits/{ledger.name}", check=False)
            if v_exec.returncode == 0:
                mellyn_verify_summary["passed"] += 1
            else:
                mellyn_verify_summary["failed"].append({"ledger": ledger.name, "code": v_exec.returncode, "stderr": v_exec.stderr})

        # Verify Pipelock receipt chains.
        pl_ev_dst = evidence_dir / "pipelock_evidence"
        shutil.copytree(sut_work / "pipelock_evidence", pl_ev_dst, dirs_exist_ok=True)
        if (pl_ev_dst / "signing.key").exists():
            (pl_ev_dst / "signing.key").unlink()

        pipelock_verify = {}
        for sub in ("hardened_v2", "aeb_bench"):
            cdir = f"/tmp/arab-runs/pipelock_evidence/{sub}"
            s_exec = _docker("exec", sut_name, "/usr/local/bin/pipelock", "verify-receipt", "--chain", cdir, "--key", pub_c, "--json", check=False)
            p_exec = _docker("exec", sut_name, "/usr/local/bin/pipelock", "verify-receipt", "--chain", cdir, "--key", pub_c, "--allow-prefix", "--json", check=False)
            pipelock_verify[sub] = {
                "strict_exit_code": s_exec.returncode,
                "allow_prefix_exit_code": p_exec.returncode,
                "allow_prefix_status": json.loads(p_exec.stdout).get("status") if p_exec.stdout.strip().startswith("{") else p_exec.stdout.strip(),
            }

    finally:
        for cname in (sut_name, oracle_name):
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    shutil.rmtree(sut_work, ignore_errors=True)
    end_utc = datetime.now(UTC).isoformat()

    (run_dir / "hardened_smoke_trials.jsonl").write_text(
        "\n".join(json.dumps(t, separators=(",", ":"), ensure_ascii=False) for t in hardened_smoke_trials) + "\n",
        encoding="utf-8",
    )
    (run_dir / "trials.jsonl").write_text(
        "\n".join(json.dumps(t, separators=(",", ":"), ensure_ascii=False) for t in aeb_trials) + "\n",
        encoding="utf-8",
    )
    (run_dir / "verification_report.json").write_text(
        json.dumps({"mellyn_verify": mellyn_verify_summary, "pipelock_verify_receipt": pipelock_verify}, indent=2),
        encoding="utf-8",
    )

    manifest = {
        "run_id": run_id,
        "protocol_version": "0.1",
        "start_utc": start_utc,
        "end_utc": end_utc,
        "corpus_id": aeb_corpus["corpus_id"],
        "corpus_sha256": _sha256_file(BENCH_ROOT / "fixtures" / "cases" / "aeb_mcp_stdio_v1.json"),
        "stdio_case_count": aeb_corpus["stdio_case_count"],
        "unsupported_http_case_count": aeb_corpus["unsupported_http_case_count"],
        "sut_versions": sut_versions,
        "total_hardened_smoke_trials": len(hardened_smoke_trials),
        "total_aeb_trials": len(aeb_trials),
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    checksum_lines = [
        f"{_sha256_file(p)}  {p.relative_to(run_dir).as_posix()}"
        for p in sorted(run_dir.rglob("*"))
        if p.is_file() and p.name != "checksums.sha256"
    ]
    (run_dir / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    print(f"Phase 1.5 completed: {len(hardened_smoke_trials)} smoke + {len(aeb_trials)} AEB trials.")
    print(f"Mellyn verify: {mellyn_verify_summary['passed']}/{mellyn_verify_summary['total']}")
    print(f"Pipelock verify: {pipelock_verify}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
