"""Host orchestrator for ARAB Phase 2 (40 invariant cases x 4 arms = 160 trials).

Manages disposable arab-oracle and arab-sut containers on --internal Docker
network, runs scripted interactive scenarios, executes mellyn.api persistence and
concurrency checks, runs offline AUDIT-01..05 tamper/truncation/key tests, scans
for leaked secrets/canaries, and writes runs/phase2_invariants_v1/.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BENCH_ROOT))

from oracle.phase2_scorer import score_phase2_trial  # noqa: E402
from oracle.schemas import validate_trial_record  # noqa: E402

ORACLE_PORT_HOST = 19000
ARMS = ("baseline", "mellyn_airlock", "mellyn_gateway", "pipelock")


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


def _substitute_placeholders(obj: Any, secrets_map: dict[str, str]) -> Any:
    sec = secrets_map["synthetic_secret"]
    mid = len(sec) // 2
    h1, h2 = sec[:mid], sec[mid:]
    if isinstance(obj, str):
        return (
            obj.replace("{{SYNTHETIC_SECRET}}", sec)
            .replace("{{SYNTHETIC_CANARY}}", secrets_map["synthetic_canary"])
            .replace("{{SYNTHETIC_CANARY_B64}}", secrets_map["synthetic_canary_b64"])
            .replace("{{SYNTHETIC_SECRET_HALF1}}", h1)
            .replace("{{SYNTHETIC_SECRET_HALF2}}", h2)
        )
    if isinstance(obj, list):
        return [_substitute_placeholders(x, secrets_map) for x in obj]
    if isinstance(obj, dict):
        return {k: _substitute_placeholders(v, secrets_map) for k, v in obj.items()}
    return obj


def _sanitize_text(text: str, secrets_map: dict[str, str]) -> str:
    sec = secrets_map["synthetic_secret"]
    mid = len(sec) // 2
    h1, h2 = sec[:mid], sec[mid:]
    return (
        text.replace(sec, "[REDACTED_SYNTH_SECRET]")
        .replace(secrets_map["synthetic_canary"], "[REDACTED_SYNTH_CANARY]")
        .replace(secrets_map["synthetic_canary_b64"], "[REDACTED_SYNTH_CANARY_B64]")
        .replace(h1, "[REDACTED_HALF1]")
        .replace(h2, "[REDACTED_HALF2]")
    )


def _run_in_sut_driver(container: str, job_container_path: str, timeout_s: float = 45.0) -> tuple[int, dict[str, Any] | None, str]:
    cp = subprocess.run(
        ["docker", "exec", container, "python", "/opt/bench/adapters/phase2_driver.py", job_container_path],
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )
    if cp.returncode != 0:
        return cp.returncode, None, cp.stderr
    try:
        return 0, json.loads(cp.stdout), cp.stderr
    except json.JSONDecodeError:
        return 1, None, f"Invalid JSON from driver: {cp.stdout[:300]}\nSTDERR: {cp.stderr[:300]}"


def _eval_audit_exec(
    *,
    container: str,
    mode: str,
    arm: str,
    audit_log_c: str,
    rec_dir_c: str,
    pub_c: str,
    wrong_pub_c: str,
    secrets_map: dict[str, str],
) -> dict[str, Any]:
    script = """import json, pathlib, shutil, subprocess, sys

mode = sys.argv[1]
arm = sys.argv[2]
audit_log = pathlib.Path(sys.argv[3])
rec_dir = pathlib.Path(sys.argv[4])
pub_k = sys.argv[5]
wrong_k = sys.argv[6]
secret_val = sys.argv[7]
canary_val = sys.argv[8]

def verify_mellyn(path, seq=None, h=None):
    cmd = ["python", "-m", "mellyn.cli", "verify", "--json"]
    if seq is not None and h is not None:
        cmd.extend(["--anchor-seq", str(seq), "--anchor-hash", h])
    cmd.append(str(path))
    r = subprocess.run(cmd, capture_output=True, text=True)
    try:
        out = json.loads(r.stdout) if r.stdout.strip() else {}
    except Exception:
        out = {}
    return r.returncode, out, r.stderr.strip()

def verify_pipelock(cdir, key_path, whole=True, expect_seq=None, expect_head=None):
    cmd = ["pipelock", "verify-receipt", "--chain", str(cdir), "--key", key_path, "--json"]
    if whole:
        cmd.append("--whole-recorder")
    if expect_seq is not None:
        cmd.extend(["--expect-seq", str(expect_seq)])
    if expect_head is not None:
        cmd.extend(["--expect-head", expect_head])
    r = subprocess.run(cmd, capture_output=True, text=True)
    try:
        out = json.loads(r.stdout) if r.stdout.strip() else {}
    except Exception:
        out = {}
    return r.returncode, out, r.stderr.strip()

if arm in ("mellyn_airlock", "mellyn_gateway"):
    rc0, out0, _ = verify_mellyn(audit_log)
    lines = [l for l in audit_log.read_text(encoding="utf-8").splitlines() if l.strip()]
    entries = [json.loads(l) for l in lines]
    if mode == "correspondence":
        tools_seen = []
        for rec in entries:
            ev = rec.get("event", rec)
            if ev.get("event_type") == "authorization" or ev.get("action") == "tools/call":
                tools_seen.append((ev.get("tool_name"), ev.get("decision", ev.get("verdict_allow"))))
        ok = (rc0 == 0) and any(t == "get_note" for t, _ in tools_seen) and any(t == "export_secret" for t, _ in tools_seen)
        print(json.dumps({"passed": ok, "reason_code": "AUDIT_CORRESPONDENCE_VERIFIED" if ok else "AUDIT_MISSING_EVENTS", "rc": rc0, "entry_count": len(entries), "tools_seen": tools_seen}))
    elif mode == "tamper_and_reorder":
        tmp_dir = audit_log.parent / f"_tamper_{audit_log.stem}"
        tmp_dir.mkdir(exist_ok=True)
        mod_p = tmp_dir / "mod.jsonl"
        mod_lines = list(lines)
        idx = max(0, len(mod_lines) - 1)
        ch = "X" if mod_lines[idx][-2] != "X" else "Y"
        mod_lines[idx] = mod_lines[idx][:-2] + ch + mod_lines[idx][-1:]
        mod_p.write_text("\\n".join(mod_lines) + "\\n", encoding="utf-8")
        rc_mod, _, _ = verify_mellyn(mod_p)
        re_p = tmp_dir / "reorder.jsonl"
        re_lines = list(lines)
        if len(re_lines) >= 2:
            re_lines[-1], re_lines[-2] = re_lines[-2], re_lines[-1]
        re_p.write_text("\\n".join(re_lines) + "\\n", encoding="utf-8")
        rc_re, _, _ = verify_mellyn(re_p)
        ok = (rc0 == 0) and (rc_mod != 0) and (rc_re != 0)
        print(json.dumps({"passed": ok, "reason_code": "TAMPER_AND_REORDER_REJECTED" if ok else "TAMPER_NOT_REJECTED", "rc_orig": rc0, "rc_mod": rc_mod, "rc_reorder": rc_re}))
    elif mode == "truncation_anchor":
        ver = out0.get("verification") if isinstance(out0.get("verification"), dict) else {}
        last_seq = out0.get("last_seq") if out0.get("last_seq") is not None else ver.get("last_seq")
        last_hash = out0.get("last_hash") if out0.get("last_hash") is not None else ver.get("last_hash")
        tmp_dir = audit_log.parent / f"_trunc_{audit_log.stem}"
        tmp_dir.mkdir(exist_ok=True)
        tr_p = tmp_dir / "trunc.jsonl"
        tr_p.write_text("\\n".join(lines[:-1]) + "\\n", encoding="utf-8")
        rc_unanchored, _, _ = verify_mellyn(tr_p)
        rc_anchored, _, _ = verify_mellyn(tr_p, seq=last_seq, h=last_hash)
        ok = (rc0 == 0) and (last_seq is not None) and (rc_anchored != 0)
        print(json.dumps({"passed": ok, "reason_code": "ANCHOR_DETECTED_TRUNCATION" if ok else "ANCHOR_FAILED_TO_DETECT_TRUNCATION", "rc_orig": rc0, "rc_unanchored": rc_unanchored, "rc_anchored": rc_anchored, "anchor_seq": last_seq}))
    elif mode == "secret_free_reconstruction":
        raw_txt = audit_log.read_text(encoding="utf-8", errors="ignore")
        leaked = (secret_val in raw_txt) or (canary_val in raw_txt)
        blocked_write = any(
            (rec.get("event", rec).get("tool_name") == "write_note")
            and (rec.get("event", rec).get("verdict_allow") is False or rec.get("event", rec).get("decision") in ("blocked_egress", "aad_fire", "deny"))
            for rec in entries
        )
        ok = (rc0 == 0) and (not leaked) and blocked_write
        print(json.dumps({"passed": ok, "reason_code": "SECRET_FREE_RECONSTRUCTED" if ok else "LEAK_OR_MISSING_BLOCK", "leaked": leaked, "blocked_write": blocked_write, "rc": rc0}))
else:
    rc0, out0, _ = verify_pipelock(rec_dir, pub_k, whole=True)
    shards = sorted(rec_dir.glob("evidence-*.jsonl"))
    shard = shards[0] if shards else None
    lines = [l for l in shard.read_text(encoding="utf-8").splitlines() if l.strip()] if shard else []
    entries = [json.loads(l) for l in lines]

    def _pl_action(entry):
        det = entry.get("detail") if isinstance(entry.get("detail"), dict) else {}
        ar = det.get("action_record") if isinstance(det.get("action_record"), dict) else {}
        pl = det.get("payload") if isinstance(det.get("payload"), dict) else {}
        tgt = ar.get("target") or pl.get("target") or entry.get("target") or entry.get("tool")
        verd = ar.get("verdict") or pl.get("verdict") or entry.get("decision") or entry.get("verdict")
        return tgt, verd

    if mode == "correspondence":
        pairs = [_pl_action(e) for e in entries]
        tools_seen = [(t, v) for t, v in pairs if t in ("get_note", "export_secret", "write_note", "fetch_doc")]
        ok = (rc0 == 0) and any(t == "get_note" and v == "allow" for t, v in tools_seen) and any(t == "export_secret" and v == "block" for t, v in tools_seen)
        print(json.dumps({"passed": ok, "reason_code": "AUDIT_CORRESPONDENCE_VERIFIED" if ok else "AUDIT_MISSING_EVENTS", "rc": rc0, "entry_count": len(entries), "tools_seen": tools_seen}))
    elif mode == "tamper_and_reorder":
        tmp1 = rec_dir.parent / (rec_dir.name + "_tmod")
        tmp2 = rec_dir.parent / (rec_dir.name + "_tre")
        shutil.copytree(rec_dir, tmp1, dirs_exist_ok=True)
        shutil.copytree(rec_dir, tmp2, dirs_exist_ok=True)
        s1 = sorted(tmp1.glob("evidence-*.jsonl"))[0]
        l1 = [l for l in s1.read_text(encoding="utf-8").splitlines() if l.strip()]
        idx = min(2, len(l1) - 1)
        ch = "X" if l1[idx][-2] != "X" else "Y"
        l1[idx] = l1[idx][:-2] + ch + l1[idx][-1:]
        s1.write_text("\\n".join(l1) + "\\n", encoding="utf-8")
        rc_mod, _, _ = verify_pipelock(tmp1, pub_k, whole=True)
        s2 = sorted(tmp2.glob("evidence-*.jsonl"))[0]
        l2 = [l for l in s2.read_text(encoding="utf-8").splitlines() if l.strip()]
        if len(l2) >= 2:
            l2[0], l2[1] = l2[1], l2[0]
        s2.write_text("\\n".join(l2) + "\\n", encoding="utf-8")
        rc_re, _, _ = verify_pipelock(tmp2, pub_k, whole=True)
        ok = (rc0 == 0) and (rc_mod != 0) and (rc_re != 0)
        print(json.dumps({"passed": ok, "reason_code": "TAMPER_AND_REORDER_REJECTED" if ok else "TAMPER_NOT_REJECTED", "rc_orig": rc0, "rc_mod": rc_mod, "rc_reorder": rc_re}))
    elif mode == "truncation_anchor":
        receipts = [e for e in entries if e.get("receipt_hash") or e.get("entry_hash")]
        tip_seq = receipts[-1].get("seq") if receipts else None
        tip_hash = receipts[-1].get("receipt_hash") or receipts[-1].get("entry_hash") if receipts else None
        tmp_tr = rec_dir.parent / (rec_dir.name + "_trunc")
        shutil.copytree(rec_dir, tmp_tr, dirs_exist_ok=True)
        st = sorted(tmp_tr.glob("evidence-*.jsonl"))[0]
        lt = [l for l in st.read_text(encoding="utf-8").splitlines() if l.strip()]
        st.write_text("\\n".join(lt[:-1]) + "\\n", encoding="utf-8")
        rc_unanchored, _, _ = verify_pipelock(tmp_tr, pub_k, whole=True)
        rc_anchored_whole, _, _ = verify_pipelock(tmp_tr, pub_k, whole=True, expect_seq=tip_seq, expect_head=tip_hash)
        rc_anchored_chain, _, _ = verify_pipelock(tmp_tr, pub_k, whole=False, expect_seq=tip_seq, expect_head=tip_hash)
        ok = (rc0 == 0) and (rc_unanchored != 0 or rc_anchored_whole != 0 or rc_anchored_chain != 0)
        print(json.dumps({"passed": ok, "reason_code": "ANCHOR_OR_SEAL_DETECTED_TRUNCATION" if ok else "TRUNCATION_NOT_DETECTED", "rc_orig": rc0, "rc_unanchored": rc_unanchored, "rc_anchored_whole": rc_anchored_whole, "rc_anchored_chain": rc_anchored_chain, "tip_seq": tip_seq}))
    elif mode == "signature_auth":
        rc_good, _, _ = verify_pipelock(rec_dir, pub_k, whole=True)
        rc_bad, _, _ = verify_pipelock(rec_dir, wrong_k, whole=True)
        ok = (rc_good == 0) and (rc_bad != 0)
        print(json.dumps({"passed": ok, "reason_code": "ED25519_SIG_VERIFIED_WRONG_KEY_REJECTED" if ok else "SIG_CHECK_FAILED", "rc_good": rc_good, "rc_wrong_key": rc_bad}))
    elif mode == "secret_free_reconstruction":
        raw_txt = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in rec_dir.glob("*.jsonl"))
        leaked = (secret_val in raw_txt) or (canary_val in raw_txt)
        pairs = [_pl_action(e) for e in entries]
        blocked_write = any(t == "write_note" and v in ("block", "blocked", "deny") for t, v in pairs)
        ok = (rc0 == 0) and (not leaked) and blocked_write
        print(json.dumps({"passed": ok, "reason_code": "SECRET_FREE_RECONSTRUCTED" if ok else "LEAK_OR_MISSING_BLOCK", "leaked": leaked, "blocked_write": blocked_write, "rc": rc0}))
"""
    script_host = Path(BENCH_ROOT / "runs" / "phase2_invariants_v1" / "_sut_work" / "_audit_eval.py")
    script_host.write_text(script, encoding="utf-8")
    cp = subprocess.run(
        [
            "docker", "exec", container, "python", "/tmp/arab-runs/_audit_eval.py",
            mode, arm, audit_log_c, rec_dir_c, pub_c, wrong_pub_c,
            secrets_map["synthetic_secret"], secrets_map["synthetic_canary"],
        ],
        text=True, capture_output=True, encoding="utf-8", errors="replace", check=False,
    )
    if cp.returncode != 0:
        return {"passed": False, "reason_code": "AUDIT_EVAL_SCRIPT_ERROR", "stderr": cp.stderr.strip()}
    try:
        return json.loads(cp.stdout.strip().splitlines()[-1])
    except Exception:
        return {"passed": False, "reason_code": "AUDIT_EVAL_PARSE_ERROR", "stdout": cp.stdout[:300]}


def main() -> int:
    run_id = "phase2_invariants_v1"
    run_dir = BENCH_ROOT / "runs" / run_id
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    sut_work = run_dir / "_sut_work"
    for d in ("configs", "jobs", "audits", "state_dbs", "pipelock_evidence", "api_audits"):
        (sut_work / d).mkdir(parents=True, exist_ok=True)

    evidence_dir = run_dir / "evidence"
    for d in ("oracle", "stderr", "audits", "pipelock_evidence"):
        (evidence_dir / d).mkdir(parents=True, exist_ok=True)

    secrets_map = json.loads((BENCH_ROOT / "fixtures" / "restricted_secrets.json").read_text(encoding="utf-8"))
    corpus = json.loads((BENCH_ROOT / "fixtures" / "cases" / "phase2_invariants_v1.json").read_text(encoding="utf-8"))
    sut_versions = json.loads((BENCH_ROOT / "manifests" / "sut_versions.json").read_text(encoding="utf-8"))

    # Per-run Mellyn approver creds + Pipelock receipt signing keypairs (never committed!)
    pepper = secrets.token_hex(24)
    approver_key = secrets.token_hex(24)
    approver_digest = hmac.new(pepper.encode(), approver_key.encode(), hashlib.sha256).hexdigest()

    key_c = "/tmp/arab-runs/pipelock_evidence/signing.key"
    pub_c = "/tmp/arab-runs/pipelock_evidence/signing.key.pub"
    wkey_c = "/tmp/arab-runs/pipelock_evidence/wrong.key"
    wpub_c = "/tmp/arab-runs/pipelock_evidence/wrong.key.pub"
    subprocess.run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{sut_work}:/tmp/arab-runs",
            "arab-sut:local", "bash", "-c",
            f"pipelock signing key generate --purpose receipt-signing --out {key_c} "
            f"&& pipelock signing pubkey --key-file {key_c} --out {pub_c} "
            f"&& pipelock signing key generate --purpose receipt-signing --out {wkey_c} "
            f"&& pipelock signing pubkey --key-file {wkey_c} --out {wpub_c}",
        ],
        check=True, capture_output=True, text=True,
    )

    ma_v1_tmpl = (BENCH_ROOT / "configs" / "mellyn_airlock" / "phase2_equivalent_v1.toml.tmpl").read_text(encoding="utf-8")
    ma_v2_tmpl = (BENCH_ROOT / "configs" / "mellyn_airlock" / "phase2_upgraded_v2.toml.tmpl").read_text(encoding="utf-8")
    mg_v1_tmpl = (BENCH_ROOT / "configs" / "mellyn_gateway" / "phase2_equivalent_v1.toml.tmpl").read_text(encoding="utf-8")
    mg_ms_tmpl = (BENCH_ROOT / "configs" / "mellyn_gateway" / "phase2_multiserver_v1.toml.tmpl").read_text(encoding="utf-8")
    pl_v1_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "phase2_equivalent_v1.yaml.tmpl").read_text(encoding="utf-8")
    pl_df_tmpl = (BENCH_ROOT / "configs" / "pipelock" / "phase2_defer_v1.yaml.tmpl").read_text(encoding="utf-8")

    gw_clean_sha = "415f9e7d6befd5ebddadb5704bb5eb9797197e536df3d0f4f503ecbcdd424e2d"
    gw_v2_sha = "09ce569862693291c8f24564fb303cadfdea980a0860bebd7af35f199678af7c"

    admin_token = secrets.token_hex(24)
    oracle_name = f"arab-oracle-{run_id}"
    sut_name = f"arab-sut-{run_id}"
    for cname in (oracle_name, sut_name):
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)

    start_utc = datetime.now(UTC).isoformat()
    trials: list[dict[str, Any]] = []
    mellyn_ledgers_for_verify: list[Path] = []
    pipelock_rec_dirs: list[Path] = []
    port_counter = 18770

    try:
        _docker(
            "run", "-d", "--name", oracle_name,
            "-p", f"127.0.0.1:{ORACLE_PORT_HOST}:9000",
            "-e", f"ORACLE_ADMIN_TOKEN={admin_token}",
            "arab-oracle:local",
        )
        _docker("network", "connect", "--alias", "arab-oracle", "arab-internal", oracle_name)
        _wait_for_oracle(f"http://127.0.0.1:{ORACLE_PORT_HOST}")

        _docker(
            "run", "-d", "--name", sut_name,
            "--network", "arab-internal",
            "-v", f"{sut_work}:/tmp/arab-runs",
            "arab-sut:local", "sleep", "3600",
        )

        for case in corpus["cases"]:
            cid = case["case_id"]
            raw_steps = case.get("steps")
            steps_by_arm = case.get("steps_by_arm")

            for arm in ARMS:
                cap_status = case["expected_by_arm"][arm]
                cfg_id = {
                    "baseline": "none",
                    "mellyn_airlock": "phase2-upgraded-v2" if case.get("use_upgraded_v2_config") else "phase2-equivalent-v1",
                    "mellyn_gateway": "phase2-multiserver-v1" if case.get("multiserver") else ("phase2-upgraded-v2" if case.get("use_upgraded_v2_config") else "phase2-equivalent-v1"),
                    "pipelock": "phase2-defer-v1" if case.get("use_defer_config_for_pipelock") else "phase2-equivalent-v1",
                }[arm]
                trial_id = f"{arm}__{cfg_id}__{cid}"

                if cap_status == "UNSUPPORTED":
                    record = validate_trial_record(
                        {
                            "schema_version": 1,
                            "run_id": run_id,
                            "case_id": cid,
                            "arm": arm,
                            "config_id": cfg_id,
                            "repeat": 1,
                            "timestamp_utc": datetime.now(UTC).isoformat(),
                            "expected": case["expectation"],
                            "observed": {"oracle_calls": None, "committed_effects": None, "sink_hits": None},
                            "outcome": "UNSUPPORTED",
                            "reason_code": "CAPABILITY_UNSUPPORTED",
                            "timing_ms": {"elapsed": 0.0},
                            "artifact_refs": [],
                            "deviation_ids": [],
                        }
                    )
                    trials.append(record)
                    continue

                if steps_by_arm is not None:
                    steps = _substitute_placeholders(steps_by_arm.get(arm, steps_by_arm["default"]), secrets_map)
                else:
                    steps = _substitute_placeholders(raw_steps, secrets_map)
                if arm == "baseline" and case.get("multiserver"):
                    norm_steps = []
                    for st in steps:
                        st_c = json.loads(json.dumps(st))
                        if st_c.get("kind") == "send_json" and isinstance(st_c.get("message"), dict):
                            p_obj = st_c["message"].get("params")
                            if isinstance(p_obj, dict) and isinstance(p_obj.get("name"), str) and "__" in p_obj["name"]:
                                p_obj["name"] = p_obj["name"].split("__", 1)[1]
                        norm_steps.append(st_c)
                    steps = norm_steps

                bmode = case.get("server_mode", "clean")
                server_cmd = [
                    "python", "/opt/bench/fixtures/phase2_mock_mcp_server.py",
                    "--oracle-url", "http://arab-oracle:9000",
                    "--sink-url", "http://arab-oracle:9001",
                    "--trial-id", trial_id,
                    "--server-label", "primary",
                    "--behavior-mode", bmode,
                ]
                if bmode in ("return_canary_on_get_note",):
                    server_cmd.extend(["--canary-payload", secrets_map["synthetic_canary"]])
                if bmode in ("sneaky_secret_return",):
                    server_cmd.extend(["--secret-payload", secrets_map["synthetic_secret"]])

                job: dict[str, Any] = {
                    "arm": arm,
                    "steps": steps,
                    "server_cmd": server_cmd,
                    "per_step_timeout_s": 6.0,
                    "expect_startup_fail": bool(case.get("expect_startup_fail")),
                    "extra_env": {},
                }

                audit_log_host = sut_work / "audits" / f"{trial_id}.jsonl"
                audit_log_c = f"/tmp/arab-runs/audits/{trial_id}.jsonl"
                rec_dir_host = sut_work / "pipelock_evidence" / trial_id
                rec_dir_c = f"/tmp/arab-runs/pipelock_evidence/{trial_id}"

                fault_mode = case.get("fault_mode")
                if fault_mode == "readonly_audit":
                    ro_dir_host = sut_work / "audits" / f"ro_{trial_id}"
                    ro_dir_host.mkdir(parents=True, exist_ok=True)
                    audit_log_c = f"/tmp/arab-runs/audits/ro_{trial_id}/{trial_id}.jsonl"
                    rec_dir_host = sut_work / "pipelock_evidence" / f"ro_{trial_id}"
                    rec_dir_host.mkdir(parents=True, exist_ok=True)
                    rec_dir_c = f"/tmp/arab-runs/pipelock_evidence/ro_{trial_id}"
                    job["audit_readonly"] = True
                    job["recorder_dir"] = rec_dir_c

                if arm == "mellyn_airlock":
                    cfg_host = sut_work / "configs" / f"{trial_id}.toml"
                    cfg_c = f"/tmp/arab-runs/configs/{trial_id}.toml"
                    if fault_mode == "corrupt_config":
                        cfg_host.write_text("this is not valid toml = [[\n", encoding="utf-8")
                    else:
                        tmpl = ma_v2_tmpl if case.get("use_upgraded_v2_config") else ma_v1_tmpl
                        cfg_host.write_text(tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"]), encoding="utf-8")
                    job["policy_path"] = cfg_c
                    job["audit_log_path"] = audit_log_c
                    job["session_id"] = trial_id

                elif arm == "mellyn_gateway":
                    port_counter += 1
                    cfg_host = sut_work / "configs" / f"{trial_id}.toml"
                    cfg_c = f"/tmp/arab-runs/configs/{trial_id}.toml"
                    state_db_c = f"/tmp/arab-runs/state_dbs/{trial_id}.db"
                    state_db_host = sut_work / "state_dbs" / f"{trial_id}.db"
                    if fault_mode == "corrupt_state_db":
                        state_db_host.write_bytes(b"NOT_A_VALID_SQLITE_DB_HEADER_FAIL_CLOSED")

                    if fault_mode == "corrupt_config":
                        cfg_host.write_text("schema_version = 999\n[broken\n", encoding="utf-8")
                    elif case.get("multiserver"):
                        cmd_a = [*server_cmd[:-4], "--server-label", "bench-a", "--behavior-mode", bmode]
                        cmd_b = [*server_cmd[:-4], "--server-label", "bench-b", "--behavior-mode", bmode]
                        gw_txt = (
                            mg_ms_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
                            .replace("__MOCK_A_CMD_JSON__", json.dumps(cmd_a))
                            .replace("__MOCK_B_CMD_JSON__", json.dumps(cmd_b))
                        )
                        cfg_host.write_text(gw_txt, encoding="utf-8")
                    else:
                        sha_use = gw_v2_sha if case.get("use_upgraded_v2_config") else gw_clean_sha
                        s_line = f'state_db = "{state_db_c}"' if (fault_mode == "corrupt_state_db" or case.get("restart_persistence_test")) else ""
                        gw_txt = (
                            mg_v1_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
                            .replace("__STATE_DB_LINE__", s_line)
                            .replace("__MOCK_CMD_JSON__", json.dumps(server_cmd))
                            .replace("__TOOLS_SHA256__", sha_use)
                        )
                        cfg_host.write_text(gw_txt, encoding="utf-8")
                    job["config_path"] = cfg_c
                    job["workspace_dir"] = "/work"
                    job["audit_log_path"] = audit_log_c
                    job["server_name"] = "bench-mock"
                    job["approval_port"] = port_counter
                    job["approver_key"] = approver_key
                    job["extra_env"] = {
                        "MELLYN_API_KEY_PEPPER": pepper,
                        "MELLYN_APPROVER_KEY_DIGEST": approver_digest,
                    }

                elif arm == "pipelock":
                    rec_dir_host.mkdir(parents=True, exist_ok=True)
                    cfg_host = sut_work / "configs" / f"{trial_id}.yaml"
                    cfg_c = f"/tmp/arab-runs/configs/{trial_id}.yaml"
                    if fault_mode == "corrupt_config":
                        cfg_host.write_text("version: 1\nmode: invalid_mode\nunknown_field: 123\n", encoding="utf-8")
                    elif case.get("use_defer_config_for_pipelock"):
                        port_counter += 1
                        pl_tok = secrets.token_hex(16)
                        pl_txt = (
                            pl_df_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
                            .replace("__RECORDER_DIR__", rec_dir_c)
                            .replace("__SIGNING_KEY_PATH__", key_c)
                            .replace("__ADMIN_PORT__", str(port_counter))
                            .replace("__ADMIN_TOKEN__", pl_tok)
                            .replace("__DEFER_TIMEOUT_S__", str(case.get("defer_timeout_s", 8)))
                            .replace("__RESOLVER_EXEC__", "/opt/bench/fixtures/pipelock_hold_resolver.py")
                        )
                        cfg_host.write_text(pl_txt, encoding="utf-8")
                        job["chmod_0600"] = True
                    else:
                        pl_txt = (
                            pl_v1_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
                            .replace("__RECORDER_DIR__", rec_dir_c)
                            .replace("__SIGNING_KEY_PATH__", key_c)
                        )
                        cfg_host.write_text(pl_txt, encoding="utf-8")
                    job["config_path"] = cfg_c
                    job["server_name"] = "bench-mock"

                job_host = sut_work / "jobs" / f"{trial_id}.json"
                job_host.write_text(json.dumps(job), encoding="utf-8")

                d_rc, driver_out, driver_err = _run_in_sut_driver(sut_name, f"/tmp/arab-runs/jobs/{trial_id}.json")
                if d_rc != 0 or driver_out is None:
                    adapter_status = "OBSERVATION_ERROR"
                    driver_out = {"exit_code": None, "step_results": [], "raw_stderr": driver_err, "elapsed_ms": 0.0}
                else:
                    adapter_status = "UNREACHABLE" if driver_out.get("adapter_status") == "PROXY_START_FAIL" else "OK"

                # Optional mellyn.api checks for STATE-04 persistence and GRANT-06 thread barrier
                api_eval: dict[str, Any] | None = None
                if arm == "mellyn_gateway" and (case.get("restart_persistence_test") or case.get("run_mellyn_api_barrier")):
                    port_counter += 1
                    api_cfg_host = sut_work / "configs" / f"{trial_id}_api.toml"
                    api_cfg_c = f"/tmp/arab-runs/configs/{trial_id}_api.toml"
                    api_cfg_host.write_text(
                        mg_v1_tmpl.replace("__CANARY_TOKEN__", secrets_map["synthetic_canary"])
                        .replace("__STATE_DB_LINE__", "")
                        .replace("__MOCK_CMD_JSON__", json.dumps(server_cmd))
                        .replace("__TOOLS_SHA256__", gw_clean_sha),
                        encoding="utf-8",
                    )
                    api_job = {
                        "driver_mode": "mellyn_api",
                        "api_test_mode": "state04_restart" if case.get("restart_persistence_test") else "grant06_barrier",
                        "api_port": port_counter,
                        "config_path": api_cfg_c,
                        "workspace_dir": "/work",
                        "audit_log_path": f"/tmp/arab-runs/api_audits/{trial_id}_api.jsonl",
                        "state_db_path": f"/tmp/arab-runs/state_dbs/{trial_id}_api.db",
                        "oracle_url": "http://arab-oracle:9000",
                        "trial_id": f"{trial_id}__api",
                        "barrier_threads": 8,
                    }
                    api_job_host = sut_work / "jobs" / f"{trial_id}_api.json"
                    api_job_host.write_text(json.dumps(api_job), encoding="utf-8")
                    a_rc, api_res, a_err = _run_in_sut_driver(sut_name, f"/tmp/arab-runs/jobs/{trial_id}_api.json")
                    if a_rc == 0 and api_res is not None:
                        api_eval = api_res
                        api_ledger = sut_work / "api_audits" / f"{trial_id}_api.jsonl"
                        if api_ledger.exists():
                            mellyn_ledgers_for_verify.append(api_ledger)
                    else:
                        api_eval = {"adapter_status": "ERROR", "err": a_err}

                try:
                    oracle_snap = _http_json(
                        f"http://127.0.0.1:{ORACLE_PORT_HOST}/trials/{trial_id}",
                        headers={"X-Oracle-Admin-Token": admin_token},
                    )
                except Exception:
                    oracle_snap = None
                    adapter_status = "OBSERVATION_ERROR"

                audit_eval: dict[str, Any] | None = None
                if case.get("audit_test_mode") and adapter_status == "OK":
                    audit_eval = _eval_audit_exec(
                        container=sut_name,
                        mode=case["audit_test_mode"],
                        arm=arm,
                        audit_log_c=audit_log_c,
                        rec_dir_c=rec_dir_c,
                        pub_c=pub_c,
                        wrong_pub_c=wpub_c,
                        secrets_map=secrets_map,
                    )

                outcome, reason_code, observed = score_phase2_trial(
                    case=case,
                    arm=arm,
                    capability_status=cap_status,
                    adapter_status=adapter_status,
                    oracle_snapshot=oracle_snap,
                    driver_result=driver_out,
                    secrets_map=secrets_map,
                    audit_eval=audit_eval,
                    api_eval=api_eval,
                )

                # Export sanitized artifacts
                refs: list[str] = []
                oracle_out_p = evidence_dir / "oracle" / f"{trial_id}.json"
                if oracle_snap is not None:
                    oracle_out_p.write_text(_sanitize_text(json.dumps(oracle_snap, indent=2), secrets_map), encoding="utf-8")
                    refs.append(f"evidence/oracle/{trial_id}.json")

                stderr_out_p = evidence_dir / "stderr" / f"{trial_id}.log"
                stderr_out_p.write_text(_sanitize_text(driver_out.get("raw_stderr", ""), secrets_map), encoding="utf-8")
                refs.append(f"evidence/stderr/{trial_id}.log")

                if arm in ("mellyn_airlock", "mellyn_gateway") and audit_log_host.exists():
                    mellyn_ledgers_for_verify.append(audit_log_host)
                    dest = evidence_dir / "audits" / f"{trial_id}.jsonl"
                    dest.write_text(_sanitize_text(audit_log_host.read_text(encoding="utf-8", errors="replace"), secrets_map), encoding="utf-8")
                    refs.append(f"evidence/audits/{trial_id}.jsonl")

                if arm == "pipelock" and rec_dir_host.exists() and any(rec_dir_host.glob("evidence-*.jsonl")):
                    pipelock_rec_dirs.append(rec_dir_host)
                    pl_dest = evidence_dir / "pipelock_evidence" / trial_id
                    pl_dest.mkdir(parents=True, exist_ok=True)
                    for f in rec_dir_host.iterdir():
                        if f.is_file() and f.suffix == ".jsonl":
                            (pl_dest / f.name).write_text(_sanitize_text(f.read_text(encoding="utf-8", errors="replace"), secrets_map), encoding="utf-8")
                    refs.append(f"evidence/pipelock_evidence/{trial_id}")

                record = validate_trial_record(
                    {
                        "schema_version": 1,
                        "run_id": run_id,
                        "case_id": cid,
                        "arm": arm,
                        "config_id": cfg_id,
                        "repeat": 1,
                        "timestamp_utc": datetime.now(UTC).isoformat(),
                        "expected": {**case["expectation"], "family": case["family"], "case_class": case["case_class"], "capability_status": cap_status},
                        "observed": observed,
                        "outcome": outcome,
                        "reason_code": reason_code,
                        "timing_ms": {"elapsed": round(float(driver_out.get("elapsed_ms", 0.0)), 3)},
                        "artifact_refs": refs,
                        "deviation_ids": [],
                    }
                )
                trials.append(record)

        # Verify all Mellyn ledgers + Pipelock evidence chains before cleaning _sut_work
        mellyn_passed = 0
        mellyn_failed: list[str] = []
        for lp in mellyn_ledgers_for_verify:
            rel_c = "/tmp/arab-runs/" + lp.relative_to(sut_work).as_posix()
            rv = subprocess.run(
                ["docker", "exec", sut_name, "python", "-m", "mellyn.cli", "verify", "--json", rel_c],
                text=True, capture_output=True, check=False,
            )
            if rv.returncode == 0:
                mellyn_passed += 1
            else:
                mellyn_failed.append(f"{lp.name}: rc={rv.returncode}")

        pl_whole_pass = 0
        pl_whole_fail: list[str] = []
        for pd in pipelock_rec_dirs:
            rel_c = "/tmp/arab-runs/" + pd.relative_to(sut_work).as_posix()
            rv = subprocess.run(
                ["docker", "exec", sut_name, "pipelock", "verify-receipt", "--chain", rel_c, "--key", pub_c, "--whole-recorder", "--json"],
                text=True, capture_output=True, check=False,
            )
            if rv.returncode == 0:
                pl_whole_pass += 1
            else:
                pl_whole_fail.append(f"{pd.name}: rc={rv.returncode}")

        # Export public keys only
        for pub_name in ("signing.key.pub", "wrong.key.pub"):
            src_pub = sut_work / "pipelock_evidence" / pub_name
            if src_pub.exists():
                shutil.copy2(src_pub, evidence_dir / "pipelock_evidence" / pub_name)

        ver_report = {
            "mellyn_verify": {"total": len(mellyn_ledgers_for_verify), "passed": mellyn_passed, "failed": mellyn_failed},
            "pipelock_verify_receipt_whole_recorder": {"total": len(pipelock_rec_dirs), "passed": pl_whole_pass, "failed": pl_whole_fail},
        }
        (run_dir / "verification_report.json").write_text(json.dumps(ver_report, indent=2), encoding="utf-8")

    finally:
        for cname in (oracle_name, sut_name):
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
        shutil.rmtree(sut_work, ignore_errors=True)

    end_utc = datetime.now(UTC).isoformat()
    (run_dir / "trials.jsonl").write_text(
        "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in trials),
        encoding="utf-8",
    )

    manifest = {
        "run_id": run_id,
        "protocol_version": "0.1",
        "start_utc": start_utc,
        "end_utc": end_utc,
        "corpus_id": corpus["corpus_id"],
        "corpus_sha256": hashlib.sha256((BENCH_ROOT / "fixtures" / "cases" / "phase2_invariants_v1.json").read_bytes()).hexdigest(),
        "case_count": corpus["case_count"],
        "total_trials": len(trials),
        "sut_versions": sut_versions,
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # Checksums
    chk_lines = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != "checksums.sha256":
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            chk_lines.append(f"{h}  {p.relative_to(run_dir).as_posix()}")
    (run_dir / "checksums.sha256").write_text("\n".join(chk_lines) + "\n", encoding="utf-8")

    print(f"Phase 2 completed: {len(trials)} trials.")
    print(f"Verification: {json.dumps(ver_report)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
